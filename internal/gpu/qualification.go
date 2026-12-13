package gpu

import (
	"errors"
	"reflect"
	"slices"

	api "github.com/Jaws-Platform/contract/gpu"
)

// QualificationEvidence is evaluated from protected provider readbacks.
// The external issuer authenticates those facts and signs only a successful
// comparison. Neither the trainer nor the project Worker has the signing key.
type QualificationEvidence struct{ Reference, Restore Job }

func (e QualificationEvidence) Verify(p api.Policy, r api.Receipt, ref api.Object, now int64) (api.Pass, error) {
	var pass api.Pass
	first, last := e.Reference, e.Restore
	a := last.Request.Attempt
	if !r.Plan.Qualification() || p.Eligible(r, now) != nil || first.Request.Attempt.Ordinal != 1 || a.Ordinal != 2 ||
		!reflect.DeepEqual(r.Launch(first.Request.Attempt), first.Request) || !reflect.DeepEqual(r.Launch(a), last.Request) ||
		first.ID == "" || last.ID == "" || first.ID == last.ID || a.Predecessor != first.ID || first.Host == "" || last.Host == "" ||
		first.Host == last.Host || a.HostA != first.Host || a.Reference != first.Reference || !digest.MatchString(first.Reference) ||
		first.Reference != last.Reference || !last.Negative || !last.CleanScratch || a.Restore == nil ||
		!slices.Contains(first.Checkpoints, a.Restore.Manifest) || last.Restored != a.Restore.Manifest.SHA256 ||
		last.FirstStep != a.Restore.Step+1 || last.FirstStep != r.Plan.Binding.Trainer.Next ||
		!ref.Valid(r.CheckpointPrefix(2)) || ref.Key != r.CheckpointPrefix(2)+"evidence.json" || ref.SHA256 != api.Hash(e) || ref.Bytes != int64(len(api.Bytes(e))) {
		return pass, errors.New("invalid qualification evidence")
	}
	for _, j := range []Job{first, last} {
		attempt := j.Request.Attempt
		if j.State != "succeeded" || !j.Drained || !j.WriterFenced || j.LoadFailed || j.Contradictory ||
			j.Started < attempt.Created || j.Stopped < j.Started || j.Stopped > now || j.Stopped-j.Started > attempt.Reserved ||
			j.Stopped > attempt.Cutoff || j.Model != nil || j.Request.Outputs != "" {
			return pass, errors.New("invalid qualification termination")
		}
		if _, err := p.Start(r, attempt, j.Started); err != nil {
			return pass, err
		}
	}
	if first.Stopped > a.Created || a.Used != first.Stopped-first.Started || a.Used+last.Stopped-last.Started > r.Plan.Compute {
		return pass, errors.New("qualification overlap or overspend")
	}
	return api.Pass{Operation: r.ID, Scope: p.Scope(), HostA: first.Host, HostB: last.Host, ProviderA: first.ID, ProviderB: last.ID,
		Reference: first.Reference, Restored: last.Reference, Evidence: ref, Checkpoint: a.Restore.Manifest, Next: last.FirstStep,
		Completed: now, Negative: true, Passed: true}, nil
}

// Matches rechecks protected raw observations on reuse without requiring
// a fresh approval, a current price for the old job or access to its trainer.
func (e QualificationEvidence) Matches(p api.Pass) bool {
	a, b := e.Reference, e.Restore
	return a.ID == p.ProviderA && b.ID == p.ProviderB && a.Host == p.HostA && b.Host == p.HostB &&
		a.Request.Operation == p.Operation && b.Request.Operation == p.Operation && a.Request.Attempt.Ordinal == 1 &&
		b.Request.Attempt.Ordinal == 2 && b.Request.Attempt.Predecessor == a.ID && a.Request.Plan == b.Request.Plan &&
		a.Reference == p.Reference && b.Reference == p.Restored && b.Restored == p.Checkpoint.SHA256 &&
		slices.Contains(a.Checkpoints, p.Checkpoint) && b.FirstStep == p.Next && b.Negative && b.CleanScratch &&
		a.Drained && b.Drained && a.WriterFenced && b.WriterFenced && a.State == "succeeded" && b.State == "succeeded" &&
		a.Started > 0 && a.Stopped >= a.Started && a.Stopped <= b.Started && b.Stopped >= b.Started && b.Stopped <= p.Completed
}
