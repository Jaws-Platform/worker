package gpu

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"reflect"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Workload holds only the facts required for one invocation of the trusted
// launcher. It is independent of the scheduler and of Beacon's database.
type Workload struct {
	Root    []byte
	Journal api.Journal
	Now     func() time.Time
	Policy  func(context.Context) (api.Enrollment, error)
}

type Permit struct {
	Receipt api.Receipt
	Attempt api.Attempt
	Staged  api.Object
}

func (w Workload) cancelled(id string) bool {
	_, err := w.Journal.Read(api.CancelKey(id))
	return !errors.Is(err, fs.ErrNotExist)
}

func (w Workload) fenced(r api.Receipt, now int64) bool {
	return w.cancelled(r.ID) || !api.DispatchAllowed(w.Journal, w.Root, r.Plan.Binding, now)
}

func (w Workload) checkedPolicy(ctx context.Context) (api.Policy, error) {
	e, err := w.Policy(ctx)
	if err != nil {
		return api.Policy{}, err
	}
	if err = e.Verify(w.Root); err != nil {
		return api.Policy{}, err
	}
	return e.Policy, nil
}

func (w Workload) archived(id string, version int64, action string, detail any) bool {
	raw, err := w.Journal.Read(api.ArchiveKey(id, version))
	if err != nil {
		return false
	}
	record := struct {
		Event  api.Event
		Detail any
	}{Detail: detail}
	return api.Decode(raw, &record) == nil && record.Event.Version == version && record.Event.Action == action
}

// Consume validates two independently archived facts before spending. Only
// the winner of Create can submit. A lost acknowledgement is never retried.
func (w Workload) Consume(ctx context.Context, c api.Claim, confirmation api.Confirm, input api.Object, previous *Job) error {
	r, a := c.Receipt, c.Attempt
	req := r.Launch(a)
	var admitted api.Receipt
	var armed api.Request
	var claimed api.Claim
	if c.Action != "send" || c.Token == "" || confirmation.Version != c.Version+1 || confirmation.Token != c.Token ||
		!w.archived(r.ID, 1, "submit", &admitted) || !reflect.DeepEqual(admitted, r) ||
		!w.archived(r.ID, c.Version, "claim", &claimed) || !reflect.DeepEqual(c, claimed) ||
		!w.archived(r.ID, confirmation.Version, "confirm", &armed) || !reflect.DeepEqual(req, armed) ||
		!input.Valid(req.Recovery) || input.Role != "launch" || input.Key != req.Recovery+"inputs.json" || input.SHA256 != req.Inputs ||
		input.Bytes != int64(len(api.Bytes(r.Inputs(a)))) {
		return errors.New("unbound workload authorization")
	}
	if a.Ordinal > 1 {
		if previous == nil || previous.Request.Operation != r.ID || previous.Request.Attempt.Ordinal != a.Ordinal-1 || previous.ID != a.Predecessor ||
			!previous.Drained || !previous.WriterFenced || previous.Started <= 0 || previous.Stopped < previous.Started || previous.Stopped > a.Created ||
			previous.Request.Attempt.Used+previous.Stopped-previous.Started != a.Used || previous.Request.Plan != r.Digest || previous.LoadFailed {
			return errors.New("unsettled predecessor")
		}
		if r.Plan.Qualification() {
			if previous.State != "succeeded" || previous.Host != a.HostA || previous.Reference != a.Reference {
				return errors.New("invalid qualification predecessor")
			}
		} else if !previous.facts().CapacityFailure(r.Plan) {
			return errors.New("unproven loss")
		}
	}
	p, err := w.checkedPolicy(ctx)
	if err != nil {
		return err
	}
	now := w.Now().Unix()
	if _, err = p.Start(r, a, now); err != nil {
		return err
	}
	if now >= c.Lease || w.fenced(r, now) {
		return errors.New("expired or cancelled launch")
	}
	return w.Journal.Create("send/"+req.Correlation, api.Bytes(Permit{r, a, input}))
}

func (w Workload) permit(req api.Request) (Permit, error) {
	raw, err := w.Journal.Read("send/" + req.Correlation)
	var x Permit
	if err != nil || api.Decode(raw, &x) != nil || !reflect.DeepEqual(x.Receipt.Launch(x.Attempt), req) {
		return x, errors.New("unrecognized launch")
	}
	return x, nil
}

// CheckSend repeats the time, authority and cancellation checks after the
// AWS adapter has read back the consumed permit, just before transport.
func (w Workload) CheckSend(ctx context.Context, x Permit, lease int64) error {
	if w.Policy == nil || w.Now == nil || w.Journal == nil {
		return errors.New("missing submission guard")
	}
	policy, err := w.checkedPolicy(ctx)
	if err != nil {
		return err
	}
	if w.fenced(x.Receipt, w.Now().Unix()) {
		return errors.New("submission fenced")
	}
	now := w.Now().Unix()
	if now >= lease || ctx.Err() != nil {
		return errors.New("submission lease expired")
	}
	_, err = policy.Start(x.Receipt, x.Attempt, now)
	return err
}

// Bind fixes the provider ID even when the API report is lost.
func (w Workload) Bind(req api.Request, id string) error {
	if !api.Label.MatchString(id) {
		return errors.New("invalid job ID")
	}
	return api.Preserve(w.Journal, "provider/"+req.Correlation, []byte(id))
}

// Start reads the exact version of the manifest staged before the send and
// checks actual provider facts before giving handles to the trainer.
func (w Workload) Start(ctx context.Context, store Store, j Job) (api.Inputs, Supervisor, error) {
	var inputs api.Inputs
	var supervisor Supervisor
	req := j.Request
	x, err := w.permit(req)
	if err != nil || x.Staged != j.Input || j.ID == "" || j.Host == "" || j.State != "starting" || j.Started <= 0 || x.Receipt.Plan.Qualification() && x.Attempt.HostA == j.Host {
		return inputs, supervisor, errors.New("invalid starting job")
	}
	var admission api.Receipt
	if !w.archived(x.Receipt.ID, 1, "submit", &admission) || !reflect.DeepEqual(admission, x.Receipt) {
		return inputs, supervisor, errors.New("startup admission not archived")
	}
	e, err := w.Policy(ctx)
	if err != nil {
		return inputs, supervisor, err
	}
	raw, err := readManifest(ctx, store, x.Staged, req.Recovery)
	if err != nil || !bytes.Equal(raw, api.Bytes(x.Receipt.Inputs(x.Attempt))) || api.Decode(raw, &inputs) != nil {
		return api.Inputs{}, supervisor, errors.New("launch manifest mismatch")
	}
	now := w.Now().Unix()
	if j.Started < x.Attempt.Created || j.Started > now {
		return api.Inputs{}, supervisor, errors.New("invalid running interval")
	}
	stop, err := Startup(w.Root, e, x.Receipt, x.Attempt, req, true, w.fenced(x.Receipt, now), now)
	stop = min(stop, j.Started+x.Attempt.Timeout)
	if err != nil || stop-now < x.Receipt.Plan.Binding.Minimum {
		return api.Inputs{}, supervisor, errors.New("startup denied")
	}
	if err = w.Bind(req, j.ID); err != nil {
		return api.Inputs{}, supervisor, err
	}
	if err = w.Journal.Create("start/"+req.Correlation, api.Bytes(struct {
		ID, Host    string
		Start, Stop int64
	}{j.ID, j.Host, j.Started, stop})); err != nil || w.fenced(x.Receipt, w.Now().Unix()) {
		return api.Inputs{}, supervisor, errors.New("startup already consumed or revoked")
	}
	supervisor = Supervisor{guard: w, receipt: x.Receipt, attempt: x.Attempt, Operation: req.Operation, ID: j.ID, Started: j.Started, StopAt: stop}
	return inputs, supervisor, nil
}

// Supervisor has only a stop capability. A trusted timer calls Tick even
// during a controller or Worker outage and repeats until shutdown is observed.
type Supervisor struct {
	guard           Workload
	receipt         api.Receipt
	attempt         api.Attempt
	Operation, ID   string
	Started, StopAt int64
}

func (s Supervisor) Tick(w Workload, elapsed int64, terminate func(string) error) error {
	now := w.Now().Unix()
	// Do not wait for storage when the local clock already requires a stop.
	if MustStop(now, s.Started, elapsed, s.StopAt, false) || w.fenced(s.receipt, now) ||
		MustStop(w.Now().Unix(), s.Started, elapsed, s.StopAt, false) {
		return terminate(s.ID)
	}
	return nil
}

// ValidateRestore runs before the first update. A failed load cannot be
// replaced by a fresh start or an unverified cursor.
func ValidateRestore(x api.Inputs, loaded api.Object, next int64) error {
	if x.Restore == nil || x.Restore.Manifest != loaded || next != x.Restore.Step+1 {
		return errors.New("restore cursor or checkpoint mismatch")
	}
	return nil
}
func (j Job) facts() api.Report {
	return api.Report{Ordinal: j.Request.Attempt.Ordinal, Provider: j.ID, State: j.State, Host: j.Host, Failure: j.Reason, Started: j.Started, Stopped: j.Stopped,
		Drained: j.Drained, WriterFenced: j.WriterFenced, NeverStarted: j.NeverStarted, LossHost: j.LossHost, LossAt: j.LossAt, Contradictory: j.Contradictory}
}
