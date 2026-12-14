package gpuaws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"regexp"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
)

// The instance, not the queue or the project, owns this one-use slot. All
// placements sharing a workload account must share the protected namespace.
var instanceID = regexp.MustCompile("^i-[0-9a-f]{17}$")

func hostBinding(m Measurements) (string, []byte, error) {
	if !instanceID.MatchString(m.Host) || !m.ExclusiveHost || !accountID.MatchString(m.Account) ||
		!api.Label.MatchString(m.Region) || m.Job == "" || m.StartedMS <= 0 || m.StartedMS/1000 > m.At ||
		m.NoTask || m.Cluster == "" || m.ContainerInstance == "" || m.Task == "" || m.InitialFiles != 0 ||
		m.Workspace != api.Hash([]string{m.Host, m.Job, m.Correlation}) {
		return "", nil, drift
	}
	// Only the stable startup identity is signed. Refreshes, host loss and
	// draining change telemetry but cannot authorize another task on the host.
	identity := struct {
		Project, Queue, Placement, Controls, Account, Region, Host, Cluster, ContainerInstance, Task, Job, Correlation, Workspace string
		StartedMS                                                                                                                 int64
	}{m.Project, m.Queue, m.Placement, m.Controls, m.Account, m.Region, m.Host, m.Cluster, m.ContainerInstance, m.Task, m.Job, m.Correlation, m.Workspace, m.StartedMS}
	return "host-use/" + m.Account + "/" + m.Region + "/" + m.Host, api.Signed("host-use", identity), nil
}

// BindMeasurement seals a sample only after establishing independent,
// create-only host ownership. Never overwrite or compensate a failed claim.
// A lost create reply can be reconciled by an exact readback.
func (c ObserverConfig) BindMeasurement(ctx context.Context, store GPUStore, m Measurements, signer ed25519.PrivateKey, now int64) (string, []byte, error) {
	name, raw, err := c.Seal(m, signer, now)
	if err != nil || !m.ExclusiveHost || m.Job == "" || m.StartedMS == 0 {
		return name, raw, err
	}
	if c.Bucket != store.Bucket || c.ToolingAccount != store.Owner || !accountID.MatchString(store.Owner) || store.Owner == m.Account || store.Client == nil {
		return "", nil, drift
	}
	path, identity, err := hostBinding(m)
	if err != nil {
		return "", nil, err
	}
	expected := ed25519.Sign(signer, identity)
	j := GPUJournal{Store: store, Context: ctx}
	prior, err := j.Read(path)
	if errors.Is(err, fs.ErrNotExist) {
		if m.StoppedMS != 0 || m.Conflict || m.WriterClosedMS != 0 || m.TaskGoneMS != 0 || m.Event != "" {
			return "", nil, drift
		}
		_, _ = store.put(ctx, path, expected)
		prior, err = j.Read(path)
	}
	if err != nil {
		return "", nil, err
	}
	if !bytes.Equal(prior, expected) {
		return "", nil, drift
	}
	return name, raw, nil
}

func (a Auditor) checkHostBinding(ctx context.Context, m Measurements) error {
	path, identity, err := hostBinding(m)
	if err != nil {
		return err
	}
	sig, err := (GPUJournal{Store: a.Source, Context: ctx}).Read(path)
	if err != nil {
		return gpu.ErrVerifierUnavailable
	}
	if len(a.Observer) != ed25519.PublicKeySize || !ed25519.Verify(a.Observer, identity, sig) {
		return drift
	}
	return nil
}
