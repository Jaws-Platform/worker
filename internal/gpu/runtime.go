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
	Stage(context.Context, api.Receipt, api.Attempt) error
	Consume(context.Context, api.Request) error
	Submit(context.Context, api.Request) (string, error)
	Find(context.Context, string, string) ([]Job, string, error)
	Stop(context.Context, string, bool) error
	Attest(context.Context, api.Receipt, api.Attempt, Job) (api.Pass, error)
}

type Job struct {
	ID                                   string
	Request                              api.Request
	State, Host, Reason, LossHost        string
	Started, Stopped, LossAt, Progress   int64
	Drained, WriterFenced, Contradictory bool
	Checkpoints                          []api.Object
	Model                                *api.Object
	Reference, Restored                  string
	FirstStep                            int64
	LoadFailed                           bool
}

type Runtime struct {
	Project  string
	Root     []byte
	Policy   func(context.Context) (api.Enrollment, error)
	Now      func() time.Time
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
		if err := w.prepare(ctx, r, a, req); err != nil {
			return err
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
		if err := w.Provider.Consume(ctx, req); err != nil {
			return err
		}
		if w.Now().Unix() >= c.Lease {
			return errors.New("lease ended before submission")
		}
		provider, err := w.Provider.Submit(ctx, req)
		if err == nil && provider != "" {
			m.Provider = provider
			m.State = "queued"
		}
	case "observe", "stop":
		job, err := w.unique(ctx, req, c.Provider)
		if err != nil {
			return err
		}
		if job != nil {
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
	if !reflect.DeepEqual(actual, req.Profile) {
		return errors.New("queue or definition drift")
	}
	if !r.Plan.Qualification() {
		v := r.Plan
		if _, err := w.read(ctx, v.Proof.Evidence, v.Binding.Scratch+"/"+v.Proof.Operation+"/2/"); err != nil {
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
	return w.Provider.Stage(ctx, r, a)
}

func (w Runtime) unique(ctx context.Context, req api.Request, bound string) (*Job, error) {
	var found *Job
	token := ""
	for pages := 0; pages < 100; pages++ {
		jobs, next, err := w.Provider.Find(ctx, req.Name, token)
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

func (w Runtime) observe(ctx context.Context, c api.Claim, j Job, m *api.Report) error {
	r := c.Receipt
	a := c.Attempt
	m.Provider = j.ID
	m.Started = j.Started
	m.Host = j.Host
	m.Progress = j.Progress
	m.State = j.State
	switch j.State {
	case "queued", "starting", "running":
		stop := c.Action == "stop" || w.Now().Unix() >= a.Cutoff
		if j.State == "running" {
			if j.Started == 0 || j.Host == "" {
				return errors.New("unresolved running interval")
			}
			stop = stop || w.Now().Unix()-j.Started >= a.Timeout || j.LoadFailed
			if a.Restore != nil && (j.Restored != a.Restore.Manifest.SHA256 || j.FirstStep != a.Restore.Step+1) {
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
	if !j.Drained || !j.WriterFenced || j.Stopped < j.Started || j.Stopped == 0 || j.Started > 0 && j.Host == "" {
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
		cause := "spot_reclaimed"
		if r.Plan.Profile.Market == "on-demand" {
			cause = "host_lost"
		}
		m.CapacityLoss = !r.Plan.Qualification() && j.Reason == cause && !j.Contradictory && j.Started > 0 && j.LossHost == j.Host && j.LossAt >= j.Started && j.LossAt <= j.Stopped
		if m.CapacityLoss {
			cp, err := w.selectCheckpoint(ctx, r, a.Ordinal, j.Checkpoints)
			if err == nil {
				m.Checkpoint = cp
			} else {
				m.Failure = "no_verified_checkpoint"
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
			if j.Host == a.HostA {
				return nil
			}
			proof, err := w.Provider.Attest(ctx, r, a, j)
			if err != nil {
				return nil
			}
			e, err := w.Policy(ctx)
			if err != nil || e.Verify(w.Root) != nil || e.Policy.VerifyPass(&proof, w.Now().Unix()) != nil || proof.Operation != r.ID {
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
		m.Model = j.Model
		m.Parts = data.Parts
	}
	m.Verified = true
	return nil
}

func (w Runtime) read(ctx context.Context, o api.Object, prefix string) ([]byte, error) {
	if !o.Valid(prefix) || o.Bytes > 8<<20 {
		return nil, ErrIncomplete
	}
	f, err := w.Provider.OpenVersion(ctx, o.Key, o.Version)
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
