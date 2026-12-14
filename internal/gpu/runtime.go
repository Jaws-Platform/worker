package gpu

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Provider implementations are restricted to one workload. Consume is an
// independent, conditional grant/ordinal write. Submit must disable SDK
// retries. Find returns described jobs, including stopped jobs, across pages.
type Provider interface {
	Store
	Profile(context.Context, api.Request) (api.Profile, error)
	PutInputs(context.Context, string, []byte) (api.Object, error)
	Describe(context.Context, string) (Job, error)
	Submit(context.Context, api.Request, api.Object, int64) (string, error)
	LoadCheck(context.Context, api.Result) error
	Find(context.Context, api.Request, string) ([]Job, string, error)
	Stop(context.Context, string, bool) error
	Attest(context.Context, api.Receipt, api.Attempt, Job) (api.Pass, error)
}

// An unavailable verifier never turns a temporary outage into a terminal verdict.
var ErrVerifierUnavailable = errors.New("GPU verifier unavailable")

var ErrProviderMismatch = errors.New("unverified provider placement or job")

type Job struct {
	Restoring                                          bool `json:",omitempty"`
	ID                                                 string
	Input                                              api.Object
	Negative, CleanScratch                             bool
	Request                                            api.Request
	State, Host, Reason, LossHost                      string
	Started, Stopped, LossAt, Progress                 int64
	Drained, WriterFenced, Contradictory, NeverStarted bool
	Checkpoints                                        []api.Object
	Model                                              *api.Object
	Reference, Restored                                string
	FirstStep                                          int64
	LoadFailed                                         bool
}

type Runtime struct {
	Project string
	Workload
	Beacon   Client
	Provider Provider
}

// Wake performs one bounded action. A lease expiry only enables observation.
// An ambiguous response at any point after claiming is never a retry signal.
func (w Runtime) Wake(ctx context.Context, project, id string) error {
	if project != w.Project || !api.Label.MatchString(id) {
		return errors.New("wrong Worker binding")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var c api.Claim
	if err := w.Beacon.Call(ctx, project, id, "claim", struct{}{}, &c); err != nil {
		return err
	}
	if c.Action == "" {
		return nil
	}
	r := c.Receipt
	a := c.Attempt
	if r.Plan.Binding.Project != project || r.ID != id || c.Token == "" || c.Version < 1 || w.Now().Unix() >= c.Lease {
		return errors.New("stale or foreign claim")
	}
	req := r.Launch(a)
	m := api.Report{Confirm: api.Confirm{Token: c.Token, Version: c.Version}, Ordinal: a.Ordinal, State: "uncertain"}
	switch c.Action {
	case "send":
		var previous *Job
		if a.Predecessor != "" {
			prior, err := w.Provider.Describe(ctx, a.Predecessor)
			if err != nil {
				return err
			}
			if _, err = w.permit(prior.Request); err != nil {
				return err
			}
			previous = &prior
		}
		if err := w.prepare(ctx, r, a, req); err != nil {
			return err
		}
		input, err := w.Provider.PutInputs(ctx, req.Recovery+"inputs.json", api.Bytes(r.Inputs(a)))
		if err != nil {
			return err
		}
		raw, err := w.read(ctx, input, req.Recovery)
		if err != nil || api.Sum(raw) != req.Inputs {
			return errors.New("staged launch mismatch")
		}
		var permit api.Confirm
		if err := w.Beacon.Call(ctx, project, id, "confirm", m.Confirm, &permit); err != nil {
			return err
		}
		if permit.Version != c.Version+1 || permit.Token != c.Token || w.Now().Unix() >= c.Lease {
			return errors.New("invalid send permission")
		}
		m.Confirm = permit
		if err := w.authorized(ctx, r, a); err != nil {
			return err
		}
		if err := w.Consume(ctx, c, permit, input, previous); err != nil {
			return err
		}
		if now := w.Now().Unix(); now >= c.Lease || w.fenced(r, now) {
			return errors.New("lease ended before submission")
		}
		provider, err := w.Provider.Submit(ctx, req, input, c.Lease)
		if err == nil && provider != "" {
			if err := w.Bind(req, provider); err != nil {
				return err
			}
			m.Provider = provider
			m.State = "queued"
		}
	case "observe", "stop":
		job, err := w.unique(ctx, req, c.Provider)
		if err != nil {
			return err
		}
		if job != nil {
			x, err := w.permit(req)
			if err != nil || x.Staged != job.Input || w.Bind(req, job.ID) != nil {
				return errors.New("unverified provider identity")
			}
			if err = w.observe(ctx, c, *job, &m); err != nil {
				return err
			}
		}
	default:
		return errors.New("unknown GPU action")
	}
	return w.Beacon.Call(ctx, project, id, "report", m, nil)
}

func (w Runtime) authorized(ctx context.Context, r api.Receipt, a api.Attempt) error {
	e, err := w.Policy(ctx)
	if err != nil {
		return err
	}
	if err = e.Verify(w.Root); err != nil {
		return err
	}
	_, err = e.Policy.Start(r, a, w.Now().Unix())
	return err
}

func (w Runtime) prepare(ctx context.Context, r api.Receipt, a api.Attempt, req api.Request) error {
	if err := w.authorized(ctx, r, a); err != nil {
		return err
	}
	actual, err := w.Provider.Profile(ctx, req)
	if err != nil {
		return err
	}
	// Retry ceilings are policy, never a Batch override.
	if actual.Retries != nil && req.Profile.Retries != nil && *actual.Retries > *req.Profile.Retries {
		actual.Retries = req.Profile.Retries
	}
	if !reflect.DeepEqual(actual, req.Profile) {
		return errors.New("queue or definition drift")
	}
	if !r.Plan.Qualification() {
		v := r.Plan
		if err := w.verifyQualification(ctx, *v.Proof); err != nil {
			return err
		}
		raw, err := w.read(ctx, *v.Manifest, v.Dataset.Dataset+"/")
		if err != nil {
			return err
		}
		if api.Sum(raw) != api.Hash(*v.Dataset) {
			return errors.New("dataset manifest mismatch")
		}
		if err := w.verifyParts(ctx, r, a.Ordinal, v.Dataset.Dataset, v.Binding.Trainer.Inputs, *v.Manifest, v.Dataset.Members); err != nil {
			return err
		}
	}
	if a.Restore != nil {
		cp, err := w.selectCheckpoint(ctx, r, a.Ordinal-1, []api.Object{a.Restore.Manifest})
		if err != nil || cp == nil || *cp != *a.Restore {
			return errors.New("checkpoint changed before launch")
		}
	}
	return nil
}

func (w Runtime) unique(ctx context.Context, req api.Request, bound string) (*Job, error) {
	var found *Job
	token := ""
	for pages := 0; pages < 100; pages++ {
		jobs, next, err := w.Provider.Find(ctx, req, token)
		if errors.Is(err, ErrProviderMismatch) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for i := range jobs {
			j := &jobs[i]
			if j.Request.Name != req.Name {
				continue
			}
			if j.ID == "" || !reflect.DeepEqual(j.Request, req) || bound != "" && bound != j.ID || found != nil && !reflect.DeepEqual(*found, *j) {
				return nil, nil
			}
			found = j
		}
		if next == "" {
			return found, nil
		}
		if next == token {
			return nil, errors.New("nonadvancing Batch page")
		}
		token = next
	}
	return nil, errors.New("Batch reconciliation exceeds bounded page count")
}

// A running container can still be loading state. Only explicit independent
// evidence with no progress or writes permits waiting for the restore cursor.
func (j Job) RestorePending() bool {
	return j.Restoring && j.State == "running" && j.Request.Attempt.Restore != nil &&
		j.Restored == "" && j.FirstStep == 0 && j.Progress == 0 && !j.LoadFailed &&
		!j.Contradictory && j.Model == nil && len(j.Checkpoints) == 0
}

func (w Runtime) observe(ctx context.Context, c api.Claim, j Job, m *api.Report) error {
	r := c.Receipt
	a := c.Attempt
	confirmation := m.Confirm
	*m = j.facts()
	m.Confirm = confirmation
	m.Provider = j.ID
	m.Started = j.Started
	m.Host = j.Host
	m.Progress = j.Progress
	m.State = j.State
	switch j.State {
	case "queued", "starting", "running":
		stop := c.Action == "stop" || w.Now().Unix() >= a.Cutoff-r.Plan.Binding.Margin || w.fenced(r, w.Now().Unix())
		if j.State == "running" {
			if j.Started == 0 || j.Host == "" {
				// Do not wait for external host evidence before stopping a
				// positively identified job. Keep the reservation outstanding.
				if stop || j.Started > 0 && w.Now().Unix()-j.Started >= a.Timeout {
					if err := w.Provider.Stop(ctx, j.ID, true); err != nil {
						return err
					}
				}
				*m = api.Report{Confirm: confirmation, Ordinal: a.Ordinal, State: "uncertain"}
				return nil
			}
			stop = stop || w.Now().Unix()-j.Started >= a.Timeout || j.LoadFailed || j.Contradictory
			if j.Restoring {
				stop = stop || !j.RestorePending()
			} else if a.Restore != nil && (j.Restored != a.Restore.Manifest.SHA256 || j.FirstStep != a.Restore.Step+1) {
				stop = true
			}
		}
		if stop {
			if err := w.Provider.Stop(ctx, j.ID, j.State != "queued"); err != nil {
				return err
			}
			m.State = "draining"
		}
		return nil
	case "succeeded", "failed", "stopped":
	default:
		return errors.New("unrecognized Batch state")
	}
	if !j.Drained || !j.WriterFenced || (j.Started == 0) != j.NeverStarted || j.Stopped < j.Started || j.Stopped == 0 || j.Started > 0 && j.Host == "" {
		m.State = "draining"
		if j.State == "succeeded" && j.Stopped > 0 {
			m.State = "verifying"
		}
		return nil
	}
	m.Stopped = j.Stopped
	m.Drained = true
	m.Failure = j.Reason
	m.Restored = j.Restored
	m.FirstStep = j.FirstStep
	if c.Action == "stop" || j.State == "stopped" || j.LoadFailed {
		return nil
	}
	if a.Restore != nil && (j.Restored != a.Restore.Manifest.SHA256 || j.FirstStep != a.Restore.Step+1) {
		m.Failure = "restore_mismatch"
		return nil
	}
	if j.State == "failed" {
		m.CapacityLoss = m.CapacityFailure(r.Plan)
		if m.CapacityLoss {
			cp, err := w.recovery(ctx, r, a, j.Checkpoints)
			if err == nil {
				m.Checkpoint = cp
			}
		}
		return nil
	}
	if r.Plan.Qualification() {
		if a.Ordinal == 1 {
			cp, err := w.selectCheckpoint(ctx, r, 1, j.Checkpoints)
			if err != nil || cp.Step+1 != r.Plan.Binding.Trainer.Next || !digest.MatchString(j.Reference) {
				return nil
			}
			m.Reference = j.Reference
			m.Checkpoint = cp
		} else {
			if j.Host == a.HostA || !j.Negative || !j.CleanScratch || j.Reference != a.Reference {
				return nil
			}
			proof, err := w.Provider.Attest(ctx, r, a, j)
			if errors.Is(err, ErrVerifierUnavailable) {
				return err
			}
			if err != nil {
				return nil
			}
			e, err := w.Policy(ctx)
			if err != nil || e.Verify(w.Root) != nil || e.Policy.VerifyPass(&proof, w.Now().Unix()) != nil || proof.Operation != r.ID {
				return nil
			}
			raw, err := w.read(ctx, proof.Evidence, r.CheckpointPrefix(2))
			var ev QualificationEvidence
			if err != nil || api.Decode(raw, &ev) != nil || !reflect.DeepEqual(ev.Restore, j) {
				return nil
			}
			expected, err := ev.Verify(e.Policy, r, proof.Evidence, proof.Completed)
			observed := proof
			observed.Signature = nil
			if err != nil || !reflect.DeepEqual(expected, observed) {
				return nil
			}
			m.Proof = &proof
		}
	} else {
		if j.Model == nil {
			return nil
		}
		raw, err := w.read(ctx, *j.Model, r.OutputPrefix(a.Ordinal))
		if err != nil {
			return nil
		}
		var data api.Manifest
		if api.Decode(raw, &data) != nil {
			return nil
		}
		parent := ""
		if a.Restore != nil {
			parent = a.Restore.Manifest.SHA256
		}
		result := api.Result{Receipt: r, Ordinal: a.Ordinal, Manifest: *j.Model, Parts: data.Parts, Parent: parent}
		if result.Check(raw) != nil {
			return nil
		}
		if err = w.verifyParts(ctx, r, a.Ordinal, strings.TrimSuffix(r.OutputPrefix(a.Ordinal), "/"), r.Plan.Binding.Trainer.Results, *j.Model, data.Parts); err != nil {
			return nil
		}
		if err := w.Provider.LoadCheck(ctx, result); err != nil {
			if errors.Is(err, ErrVerifierUnavailable) {
				return err
			}
			return nil
		}
		m.Model = j.Model
		m.Parts = data.Parts
	}
	m.Verified = true
	return nil
}

func (w Runtime) read(ctx context.Context, o api.Object, prefix string) ([]byte, error) {
	return readManifest(ctx, w.Provider, o, prefix)
}
func readManifest(ctx context.Context, store Store, o api.Object, prefix string) ([]byte, error) {
	if !o.Valid(prefix) || o.Bytes > 8<<20 {
		return nil, ErrIncomplete
	}
	f, err := store.OpenVersion(ctx, o.Key, o.Version)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, o.Bytes+1))
	err = errors.Join(err, f.Close())
	if err != nil || int64(len(raw)) != o.Bytes || api.Sum(raw) != o.SHA256 {
		return nil, errors.New("manifest version mismatch")
	}
	return raw, nil
}

func trusted(r api.Receipt, prefix string, roles map[string]int, n int) Inventory {
	inv := Inventory{Scope: Scope(r.Scope()), Prefix: prefix, Roles: roles, MaxBytes: 1 << 40}
	for i := 1; i <= n; i++ {
		inv.Attempts = append(inv.Attempts, fmt.Sprint(i))
	}
	return inv
}

func parsed(r api.Receipt, n int, o api.Object, parts []api.Object) Manifest {
	m := Manifest{Scope: Scope(r.Scope()), Attempt: fmt.Sprint(n), Digest: o.SHA256, Version: o.Version}
	for _, v := range parts {
		m.Parts = append(m.Parts, Part(v))
	}
	return m
}

func (w Runtime) verifyParts(ctx context.Context, r api.Receipt, n int, prefix string, roles map[string]int, o api.Object, parts []api.Object) error {
	return Verify(ctx, w.Provider, trusted(r, prefix, roles, n), parsed(r, n, o, parts))
}

func (w Runtime) selectCheckpoint(ctx context.Context, r api.Receipt, n int, objects []api.Object) (*api.Checkpoint, error) {
	b := r.Plan.Binding
	prefix := b.Checkpoints
	if r.Plan.Qualification() {
		prefix = b.Scratch
	}
	want := trusted(r, prefix, b.Trainer.State, n)
	var list []Manifest
	byHash := map[string]api.Checkpoint{}
	for _, o := range objects {
		raw, err := w.read(ctx, o, prefix+"/"+r.ID+"/")
		if err != nil {
			return nil, err
		}
		var data api.Manifest
		if api.Decode(raw, &data) != nil || o.Role != "checkpoint" || data.Step <= 0 || data.Next != data.Step+1 ||
			data.Ordinal <= 0 || data.Ordinal > n || o.Key != fmt.Sprintf("%s%d/manifest.json", r.CheckpointPrefix(data.Ordinal), data.Step) {
			return nil, ErrConflict
		}
		if data.Scope.Project != want.Scope.Project || data.Scope.Campaign != r.ID || data.Scope.Lineage != want.Scope.Lineage {
			return nil, ErrConflict
		}
		if !r.Provenance(data) || data.Format != b.Trainer.Format {
			continue
		}
		if api.Inventory(data.Parts, b.Trainer.State, fmt.Sprintf("%s%d/", r.CheckpointPrefix(data.Ordinal), data.Step)) != nil {
			if len(data.Parts) < len(b.Trainer.State) {
				continue
			}
			return nil, ErrConflict
		}
		m := parsed(r, data.Ordinal, o, data.Parts)
		m.Sequence = uint64(data.Step)
		list = append(list, m)
		byHash[o.SHA256] = api.Checkpoint{Manifest: o, Ordinal: data.Ordinal, Step: data.Step}
	}
	m, err := SelectCheckpoint(ctx, w.Provider, want, list)
	if err != nil {
		return nil, err
	}
	cp := byHash[m.Digest]
	return &cp, nil
}

// A failed replacement need not publish a new checkpoint. Re-verify the
// immutable predecessor from the claim, never trust a trainer to list an
// earlier writer's objects or choose its own lineage.
func (w Runtime) recovery(ctx context.Context, r api.Receipt, a api.Attempt, objects []api.Object) (*api.Checkpoint, error) {
	prior := a.Restore
	parent := ""
	if prior != nil {
		parent = prior.Manifest.SHA256
	}
	var candidates []api.Object
	for _, obj := range objects {
		if !obj.Valid(r.CheckpointPrefix(a.Ordinal)) {
			return nil, ErrConflict
		}
		raw, err := w.read(ctx, obj, r.CheckpointPrefix(a.Ordinal))
		if err != nil {
			return nil, err
		}
		var m api.Manifest
		if api.Decode(raw, &m) != nil || m.Ordinal != a.Ordinal || m.Parent != parent || prior != nil && m.Step <= prior.Step {
			return nil, ErrConflict
		}
		candidates = append(candidates, obj)
	}
	if prior != nil {
		candidates = append(candidates, prior.Manifest)
	}
	return w.selectCheckpoint(ctx, r, a.Ordinal, candidates)
}
