package gpuaws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
)

var errHost = errors.New("isolated GPU host bootstrap refused")

type hostPins struct {
	Observer                                     []byte
	GuardSHA, Controls, EnrollmentSHA, ConfigSHA string
}

type hostIdentity struct {
	Instance, Boot, Package string
}

type host struct {
	base     Installation
	profiles []api.Profile
	pins     hostPins
	id       hostIdentity
}

// The protected bootstrap channel carries a copy of the observer's signed
// running sample. It cannot authorize dispatch or override the job identity
// subsequently returned by Batch and the independent verifier.
func (h host) assignment(raw []byte, now int64) (Measurements, error) {
	var m Measurements
	var zero Measurements
	if len(raw) > 1<<20 || api.Decode(raw, &m) != nil || len(h.pins.Observer) != 32 {
		return zero, errHost
	}
	sig := m.Signature
	m.Signature = nil
	p, ok := h.base.Queues[m.Queue]
	if !ok || p.GuardChannel != isolatedHost || !ed25519.Verify(h.pins.Observer, api.Signed("measurement", m), sig) ||
		m.Project != h.base.Project || m.Account != h.base.Account || m.Region != h.base.Region ||
		m.Controls != h.pins.Controls || m.Placement != api.Hash(p) || m.Host != h.id.Instance ||
		!uuid.MatchString(m.Job) || !hashPattern.MatchString(m.Correlation) || m.At <= 0 || m.At > now ||
		p.startupExpired(m.StartedMS/1000, now) || m.StoppedMS != 0 || m.Conflict || m.Event != "" ||
		m.TaskGoneMS != 0 || m.WriterClosedMS != 0 || m.LossHost != "" || m.LossMS != 0 {
		return zero, errHost
	}
	// Apply the observer's complete shape checks as well as host binding.
	if m.Runtime == "" || m.Hardware == "" || m.DiskGiB <= 0 || (m.Market != "spot" && m.Market != "on-demand") {
		return zero, errHost
	}
	if _, _, err := hostBinding(m); err != nil {
		return zero, errHost
	}
	for _, a := range h.profiles {
		if a.Queue == m.Queue && a.Instance == m.Hardware && a.Market == m.Market && a.Runtime == m.Runtime && a.DiskGiB == m.DiskGiB {
			return m, nil
		}
	}
	return zero, errHost
}

func (h *host) validate(ctx context.Context, raw, policy []byte) error {
	i := h.base
	if api.Sum(raw) != h.pins.ConfigSHA || api.Sum(policy) != h.pins.EnrollmentSHA ||
		!hashPattern.MatchString(h.pins.Controls) || !hashPattern.MatchString(h.pins.GuardSHA) ||
		i.validate() != nil || i.Enrollment != "/mnt/jaws/enrollment" || i.GuardHost != "" ||
		i.Origin != "" || i.CA != "" || i.Certificate != "" || i.Key != "" || len(h.pins.Observer) != 32 ||
		!instanceID.MatchString(h.id.Instance) || !uuid.MatchString(h.id.Boot) {
		return errHost
	}
	for _, p := range i.Queues {
		if p.GuardChannel != isolatedHost {
			return errHost
		}
	}
	e, err := i.policy(ctx)
	if err != nil || bytes.Equal(h.pins.Observer, make([]byte, 32)) || bytes.Equal(h.pins.Observer, i.Root) || bytes.Equal(h.pins.Observer, e.Policy.SpendKey) || bytes.Equal(h.pins.Observer, e.Policy.ProofKey) {
		return errHost
	}
	h.profiles = []api.Profile{e.Policy.TestProfile}
	for _, a := range e.Policy.Profiles {
		h.profiles = append(h.profiles, a)
	}
	for _, v := range e.Policy.People {
		if bytes.Equal(h.pins.Observer, v.Key) {
			return errHost
		}
	}
	return nil
}

// BootstrapHost supports the fixed guard entry point and the same SDK
// transport seam used by the Worker. No endpoint or time is read from a task.
func BootstrapHost(ctx context.Context, action string, transport aws.HTTPClient, now func() time.Time) error {
	h, err := loadHost(ctx)
	if err != nil {
		return errHost
	}
	if action == "prepare" {
		return h.prepare()
	}
	if action != "verify" && action != "serve" {
		return errHost
	}
	data, err := h.prepared()
	if err != nil {
		return errHost
	}
	m, err := h.assignment(data, now().Unix())
	if err != nil || action == "verify" {
		return err
	}
	if err = h.claim(m); err != nil {
		return errHost
	}
	// One use even across a process crash, failed identity check, cancellation
	// or ambiguous startup. Provider retirement is checked independently.
	runErr := h.run(ctx, m, transport, now)
	return errors.Join(runErr, h.retire(m))
}

func (h host) run(ctx context.Context, m Measurements, transport aws.HTTPClient, now func() time.Time) error {
	i := h.base
	i.GuardHost = h.id.Instance
	cfg, err := i.config(ctx)
	if err != nil {
		return errHost
	}
	if transport != nil {
		cfg.HTTPClient = transport
	}
	l := i.launcher(ctx, cfg)
	l.Guard.Now = now
	return l.Run(ctx, m.Job, m.Correlation, channelRoot+"/inputs.json")
}

func InstalledHost(action string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return BootstrapHost(ctx, action, nil, time.Now)
}
