package gpuaws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"reflect"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
)

// Measurements are signed by the installation's infrastructure observer.
// They carry raw identities and timestamps, never a permission to spend,
// an artifact inventory, a qualification decision or a trainer success flag.
type Measurements struct {
	ExclusiveHost                                                                   bool `json:",omitempty"`
	Cluster                                                                         string
	Workspace                                                                       string
	InitialFiles                                                                    int64
	Project, Account, Region, Queue, Hardware, Market, Runtime, Placement, Controls string
	DiskGiB                                                                         int
	At                                                                              int64
	Job, Correlation, Task, ContainerInstance, Host, LossHost, Event                string
	StartedMS, StoppedMS, LossMS, TaskGoneMS, WriterClosedMS                        int64
	NoTask, Conflict                                                                bool
	Signature                                                                       []byte
}

type Auditor struct {
	ECS       *ecs.Client
	Source    GPUStore
	Observer  ed25519.PublicKey
	Controls  string
	Provider  Provider
	Root      []byte
	Policy    func(context.Context) (api.Enrollment, error)
	Now       func() time.Time
	Signer    ed25519.PrivateKey
	Inspector Verifier
}

type EvidenceHandler func(context.Context, json.RawMessage) (EvidenceReply, error)

func (a Auditor) sample(ctx context.Context, r api.Request, id string) (Measurements, error) {
	var m Measurements
	path := "placement/" + r.Project + "/" + r.Profile.Queue
	if id != "" {
		path = "hosts/" + r.Project + "/" + id
	}
	raw, err := (GPUJournal{Store: a.Source, Context: ctx}).Read(path)
	if err != nil {
		return m, gpu.ErrVerifierUnavailable
	}
	if api.Decode(raw, &m) != nil || len(a.Observer) != ed25519.PublicKeySize {
		return m, drift
	}
	placement, ok := a.Provider.Queues[r.Profile.Queue]
	if !ok || !placement.validChannel() || (placement.GuardChannel == isolatedHost && !m.ExclusiveHost) {
		return m, drift
	}
	sig := m.Signature
	m.Signature = nil
	now := a.Now().Unix()
	if !ed25519.Verify(a.Observer, api.Signed("measurement", m), sig) || m.At <= 0 || m.At > now || now-m.At > 60 ||
		m.Account != a.Provider.Account || m.Region != a.Provider.Region || m.Project != a.Provider.Project || m.Queue != r.Profile.Queue ||
		m.Job != id || !hashPattern.MatchString(a.Controls) || m.Controls != a.Controls ||
		m.Placement != api.Hash(placement) || m.DiskGiB != r.Profile.DiskGiB || m.Hardware != r.Profile.Instance || m.Market != r.Profile.Market || m.Runtime != r.Profile.Runtime {
		return m, drift
	}
	if placement.GuardChannel == isolatedHost && id != "" && m.StartedMS > 0 {
		if err := a.checkHostBinding(ctx, m); err != nil {
			return m, err
		}
	}
	return m, nil
}

func (a Auditor) observe(ctx context.Context, o ObservedJob) (*Observation, error) {
	r := o.Request
	m, err := a.sample(ctx, r, o.ID)
	if err != nil {
		return nil, err
	}
	if m.Correlation != r.Correlation || m.ContainerInstance != o.ContainerInstance || m.Task != o.Task ||
		m.StartedMS != o.StartedMS || m.StoppedMS != o.StoppedMS || m.NoTask && o.StartedMS != 0 ||
		o.StartedMS > 0 && (m.Host == "" || !api.Label.MatchString(m.Host)) ||
		m.At < o.StartedMS/1000 || m.At < o.StoppedMS/1000 {
		return nil, drift
	}
	x := &Observation{Host: m.Host, NeverStarted: m.NoTask, Contradictory: m.Conflict}
	terminal := o.StoppedMS > 0
	x.Drained = terminal && m.TaskGoneMS >= o.StoppedMS && m.TaskGoneMS/1000 <= m.At
	x.WriterFenced = terminal && m.WriterClosedMS >= o.StoppedMS && m.WriterClosedMS/1000 <= m.At
	if !terminal && (m.TaskGoneMS != 0 || m.WriterClosedMS != 0) {
		return nil, drift
	}
	if m.Event != "" {
		if o.Status == "FAILED" && m.Host != "" && m.LossHost == m.Host && o.StartedMS > 0 && m.LossMS >= o.StartedMS && m.LossMS <= o.StoppedMS && !m.Conflict {
			switch {
			case r.Profile.Market == "spot" && m.Event == "ec2-spot-termination":
				x.Reason = "spot_reclaimed"
			case r.Profile.Market == "on-demand" && m.Event == "ec2-host-failure":
				x.Reason = "host_lost"
			}
			x.LossHost, x.LossAt = m.LossHost, m.LossMS/1000
		} else {
			x.Contradictory = true
		}
	}
	if o.StartedMS == 0 {
		// A delayed Batch timestamp cannot erase a durable start.
		_, err := a.Provider.Journal.Read("start/" + r.Correlation)
		if err == nil {
			x.NeverStarted = false
			x.Contradictory = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, gpu.ErrVerifierUnavailable
		}
		return x, nil
	}
	// Fail closed if the startup journal is missing. The first read is
	// necessarily before startup and may only grant access to the guard.
	// Timestamp the observation before reading. A slow reply to an early
	// read must not be mistaken for a missing guard after the deadline.
	observedAt := a.Now().Unix()
	raw, err := a.Provider.Journal.Read("start/" + r.Correlation)
	if errors.Is(err, fs.ErrNotExist) {
		if !terminal {
			if err = a.runningHost(ctx, m); err != nil {
				return nil, err
			}
			if m.InitialFiles != 0 || m.Workspace != api.Hash([]string{m.Host, m.Job, r.Correlation}) {
				return nil, drift
			}
		}
		x.LoadFailed = terminal || a.Provider.Queues[r.Profile.Queue].startupExpired(o.StartedMS/1000, observedAt)
		x.Restoring = r.Attempt.Restore != nil && !x.LoadFailed
		return x, nil
	}
	if err != nil {
		return nil, gpu.ErrVerifierUnavailable
	}
	var start struct {
		ID, Host    string
		Start, Stop int64
	}
	if api.Decode(raw, &start) != nil || start.ID != o.ID || start.Host != m.Host || start.Start != o.StartedMS/1000 || start.Stop <= start.Start || start.Stop > r.Attempt.Cutoff || start.Stop-start.Start > r.Attempt.Timeout {
		x.Contradictory, x.LoadFailed = true, true
		return x, nil
	}
	if !terminal && a.Provider.Queues[r.Profile.Queue].GuardChannel == isolatedHost {
		if err = a.runningHost(ctx, m); err != nil {
			return nil, err
		}
	}
	x.CleanScratch = m.InitialFiles == 0 && m.Workspace == api.Hash([]string{m.Host, m.Job, r.Correlation})
	if !x.CleanScratch {
		x.LoadFailed = true
		return x, nil
	}
	// A guard can die after claiming startup but before making the
	// channel usable. Only enforce this running-job check after the grace
	// period. Historical terminal evidence uses the original notice format.
	placement := a.Provider.Queues[r.Profile.Queue]
	if !terminal && placement.startupExpired(start.Start, observedAt) {
		raw, err := a.Provider.Journal.Read(noticeKey(r.Correlation, 0))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, gpu.ErrVerifierUnavailable
		}
		var ack channelReceipt
		if err != nil || api.Decode(raw, &ack) != nil || !ack.matches(placement, o.ID, m.Host, r, start.Start, observedAt) {
			x.LoadFailed = true
			return x, nil
		}
	}
	x.Restoring = r.Attempt.Restore != nil
	for n := 1; n <= maxNotices; n++ {
		data, err := a.Provider.Journal.Read(noticeKey(r.Correlation, n))
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, gpu.ErrVerifierUnavailable
		}
		var v Notice
		if api.Decode(data, &v) != nil || v.Job != o.ID || v.Correlation != r.Correlation || x.Model != nil {
			x.Contradictory = true
			break
		}
		switch v.Kind {
		case "restore":
			cp := r.Attempt.Restore
			if n != 1 || cp == nil || cp.Manifest.SHA256 != v.Restored || cp.Step+1 != v.Step || !hashPattern.MatchString(v.Reference) {
				x.LoadFailed = true
				return x, nil
			}
			x.Restoring = false
			x.FirstStep, x.Restored, x.Reference, x.Negative = v.Step, v.Restored, v.Reference, v.Negative
		case "checkpoint":
			if x.Restoring || !v.Object.Valid(r.Recovery) || v.Object.Role != "checkpoint" || v.Step <= x.Progress {
				x.Contradictory = true
				return x, nil
			}
			x.Progress, x.Reference = v.Step, v.Reference
			x.Checkpoints = append(x.Checkpoints, v.Object)
		case "model":
			if x.Restoring || r.Outputs == "" || !v.Object.Valid(r.Outputs) || v.Object.Role != "model-manifest" {
				x.Contradictory = true
				return x, nil
			}
			x.Model = &v.Object
		case "load-failed":
			x.LoadFailed = true
		default:
			x.Contradictory = true
		}
	}
	if terminal && x.Restoring {
		x.LoadFailed = true
		x.Restoring = false
	}
	return x, nil
}

// Read the authoritative job again with independent credentials. No submitted
// observation, pointer to an evidence file, or task identity is authoritative.
func (a Auditor) readJob(ctx context.Context, id string) (gpu.Job, ObservedJob, *Observation, error) {
	p := a.Provider
	var seen ObservedJob
	var facts *Observation
	p.measure = func(ctx context.Context, o ObservedJob) (*Observation, error) {
		seen = o
		var err error
		facts, err = a.observe(ctx, o)
		return facts, err
	}
	j, err := p.Describe(ctx, id)
	if err != nil {
		return gpu.Job{}, seen, nil, err
	}
	if facts == nil {
		return gpu.Job{}, seen, nil, drift
	}
	return j, seen, facts, nil
}

func (a Auditor) admission(r api.Receipt) bool {
	if !r.Consistent() || r.Plan.Binding.Project != a.Provider.Project || r.Plan.Binding.Bucket != a.Provider.Artifacts.Bucket {
		return false
	}
	raw, err := a.Provider.Journal.Read(api.ArchiveKey(r.ID, 1))
	var record struct {
		Event  api.Event
		Detail api.Receipt
	}
	return err == nil && api.Decode(raw, &record) == nil && record.Event.Version == 1 && record.Event.Action == "submit" && reflect.DeepEqual(record.Detail, r)
}

func (a Auditor) attestation(ctx context.Context, e api.Enrollment, v AttestationRequest) (*api.Pass, error) {
	r, b := v.Receipt, v.Attempt
	if !a.admission(r) || !a.allowed(r) || !r.Plan.Qualification() || b.Ordinal != 2 || b.Restore == nil || len(a.Signer) != ed25519.PrivateKeySize || !bytes.Equal(e.Policy.ProofKey, a.Signer.Public().(ed25519.PublicKey)) {
		return nil, drift
	}
	first, _, _, err := a.readJob(ctx, b.Predecessor)
	if err != nil {
		return nil, err
	}
	last, _, _, err := a.readJob(ctx, v.Job.ID)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(last, v.Job) || !reflect.DeepEqual(last.Request, r.Launch(b)) || first.Request.Operation != r.ID {
		return nil, drift
	}
	for _, j := range []gpu.Job{first, last} {
		id, err := a.Provider.Journal.Read("provider/" + j.Request.Correlation)
		if err != nil || string(id) != j.ID {
			return nil, drift
		}
	}
	ev := gpu.QualificationEvidence{Reference: first, Restore: last}
	body := api.Bytes(ev)
	key := r.CheckpointPrefix(2) + "evidence.json"
	store := a.Provider.Artifacts
	ref := api.Object{Role: "evidence", Key: key, Version: "pending", Bytes: int64(len(body)), SHA256: api.Sum(body)}
	if _, err = ev.Verify(e.Policy, r, ref, a.Now().Unix()); err != nil {
		return nil, drift
	}
	if _, err = a.Inspector.check(ctx, "restore", a.Provider.Project, Inspection{Receipt: r, Restore: b.Restore, Reference: b.Reference}); err != nil {
		return nil, err
	}
	if !a.allowed(r) {
		return nil, drift
	}
	obj, err := store.Put(ctx, "evidence", key, body)
	// An interrupted write can be reconciled only by exact byte equality.
	current, readErr := store.get(ctx, key, "")
	if readErr != nil {
		return nil, gpu.ErrVerifierUnavailable
	}
	raw, readErr := io.ReadAll(io.LimitReader(current.Body, int64(len(body))+1))
	if errors.Join(readErr, current.Body.Close()) != nil {
		return nil, gpu.ErrVerifierUnavailable
	}
	if !bytes.Equal(body, raw) || current.VersionId == nil || err == nil && obj.Version != *current.VersionId {
		return nil, drift
	}
	ref.Version = *current.VersionId
	latest, err := a.policy(ctx)
	if err != nil || !a.allowed(r) || !bytes.Equal(latest.Policy.ProofKey, e.Policy.ProofKey) {
		return nil, drift
	}
	pass, err := ev.Verify(latest.Policy, r, ref, last.Stopped)
	if err != nil || latest.Policy.Eligible(r, a.Now().Unix()) != nil {
		return nil, drift
	}
	pass.Signature = ed25519.Sign(a.Signer, api.Signed("restore", pass))
	return &pass, nil
}

func (a Auditor) allowed(r api.Receipt) bool {
	_, err := a.Provider.Journal.Read(api.CancelKey(r.ID))
	return errors.Is(err, fs.ErrNotExist) && api.DispatchAllowed(a.Provider.Journal, a.Root, r.Plan.Binding, a.Now().Unix())
}
func (a Auditor) policy(ctx context.Context) (api.Enrollment, error) {
	e, err := a.Policy(ctx)
	b := e.Policy.Binding
	if err != nil || e.Verify(a.Root) != nil || b.Project != a.Provider.Project || b.AccountID != a.Provider.Account || b.Region != a.Provider.Region ||
		b.Bucket != a.Provider.Artifacts.Bucket || len(a.Observer) != 32 || bytes.Equal(a.Observer, a.Root) || bytes.Equal(a.Observer, e.Policy.ProofKey) || bytes.Equal(a.Observer, e.Policy.SpendKey) {
		return e, drift
	}
	for _, p := range e.Policy.People {
		if bytes.Equal(p.Key, a.Observer) {
			return e, drift
		}
	}
	return e, nil
}

func decodeEnvelope(raw json.RawMessage, project string) (EvidenceRequest, EvidenceReply, error) {
	var q EvidenceRequest
	if len(raw) > 6<<20 || api.Decode(raw, &q) != nil || q.Project != project || q.Digest != api.Sum(q.Payload) {
		return q, EvidenceReply{}, drift
	}
	return q, EvidenceReply{Action: q.Action, Project: q.Project, Digest: q.Digest}, nil
}
func (a Auditor) Handle(ctx context.Context, raw json.RawMessage) (EvidenceReply, error) {
	q, out, err := decodeEnvelope(raw, a.Provider.Project)
	if err != nil {
		return out, err
	}
	err = a.check(ctx, q, &out)
	if errors.Is(err, drift) {
		return EvidenceReply{Action: q.Action, Project: q.Project, Digest: q.Digest}, nil
	}
	if err != nil {
		return EvidenceReply{}, err
	}
	out.Verified = true
	return out, nil
}

func (a Auditor) check(ctx context.Context, q EvidenceRequest, out *EvidenceReply) error {
	switch q.Action {
	case "observe":
		// Check key separation after an enrollment rotation as well as at cold start.
		if _, err := a.policy(ctx); err != nil {
			return err
		}
		var o ObservedJob
		if api.Decode(q.Payload, &o) != nil || !a.Provider.bound(o.Request) {
			return drift
		}
		_, seen, facts, err := a.readJob(ctx, o.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(seen, o) {
			return drift
		}
		out.Observation = facts
		return nil
	case "placement", "placement-ready":
		var v PlacementRequest
		if api.Decode(q.Payload, &v) != nil || !a.Provider.bound(v.Request) || !reflect.DeepEqual(v.Placement, a.Provider.Queues[v.Request.Profile.Queue]) {
			return drift
		}
		e, err := a.policy(ctx)
		if err != nil {
			return err
		}
		p := v.Request.Profile
		expected := e.Policy.Profiles[p.Name]
		if p.Definition == e.Policy.TestProfile.Definition {
			expected = e.Policy.TestProfile
		}
		if expected.Retries != nil && p.Retries != nil && *expected.Retries > *p.Retries {
			expected.Retries = p.Retries
		}
		if !reflect.DeepEqual(expected, p) {
			return drift
		}
		if _, err = a.Provider.inspectProfile(ctx, v.Request); err != nil {
			return err
		}
		m, err := a.sample(ctx, v.Request, "")
		if err != nil {
			return err
		}
		if m.Conflict {
			return drift
		}
		// Derive the target from the signed, independently loaded enrollment.
		// Even legacy placement calls must reach the pinned inspector.
		b := e.Policy.Binding
		_, err = a.Inspector.check(ctx, "ready", b.Project, inspectionTarget{Account: b.AccountID, Region: b.Region, Bucket: b.Bucket, Image: b.Trainer.Image})
		return err
	case "attest":
		var v AttestationRequest
		if api.Decode(q.Payload, &v) != nil {
			return drift
		}
		e, err := a.policy(ctx)
		if err != nil {
			return err
		}
		out.Pass, err = a.attestation(ctx, e, v)
		return err
	case "load":
		var result api.Result
		if api.Decode(q.Payload, &result) != nil || result.Ordinal <= 0 || !a.admission(result.Receipt) || result.Receipt.Plan.Qualification() || !a.allowed(result.Receipt) {
			return drift
		}
		r := result.Receipt
		id, err := a.Provider.Journal.Read("provider/" + r.Launch(api.Attempt{Ordinal: result.Ordinal}).Correlation)
		if err != nil {
			return gpu.ErrVerifierUnavailable
		}
		j, _, _, err := a.readJob(ctx, string(id))
		if err != nil {
			return err
		}
		if j.State != "succeeded" || j.LoadFailed || j.Contradictory || !j.WriterFenced || !j.Drained || j.Model == nil || *j.Model != result.Manifest ||
			j.Request.Attempt.Ordinal != result.Ordinal || !reflect.DeepEqual(r.Launch(j.Request.Attempt), j.Request) {
			return drift
		}
		parent := ""
		if cp := j.Request.Attempt.Restore; cp != nil {
			parent = cp.Manifest.SHA256
			if j.Restored != parent || j.FirstStep != cp.Step+1 {
				return drift
			}
		}
		if parent != result.Parent {
			return drift
		}
		_, err = a.Inspector.check(ctx, "model", q.Project, Inspection{Receipt: result.Receipt, Result: &result})
		return err
	}
	return drift
}
