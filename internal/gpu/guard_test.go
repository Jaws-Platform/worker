package gpu

import (
	"testing"

	api "github.com/Jaws-Platform/contract/gpu"
)

func TestWatchdog(t *testing.T) {
	if MustStop(100, 50, 50, 101, false) {
		t.Fatal("premature cutoff")
	}
	for _, tc := range []struct {
		now, elapsed int64
		cancel       bool
	}{{101, 51, false}, {99, 51, false}, {49, 0, false}, {60, 10, true}} {
		if !MustStop(tc.now, 50, tc.elapsed, 101, tc.cancel) {
			t.Errorf("missed stop %+v", tc)
		}
	}
	if _, err := Startup(nil, api.Enrollment{}, api.Receipt{}, api.Attempt{}, api.Request{}, true, false, 100); err == nil {
		t.Fatal("startup without identity")
	}
}

func TestPendingRestoreCannotMaskProgress(t *testing.T) {
	j := Job{State: "running", Restoring: true}
	j.Request.Attempt.Restore = &api.Checkpoint{Step: 8}
	if !j.RestorePending() {
		t.Fatal("loading interval refused")
	}
	for _, mutate := range []func(*Job){
		func(v *Job) { v.Request.Attempt.Restore = nil },
		func(v *Job) { v.Progress = 1 },
		func(v *Job) { v.Restored = "mismatch" },
		func(v *Job) { v.FirstStep = 9 },
		func(v *Job) { v.State = "succeeded" },
		func(v *Job) { v.Model = &api.Object{} },
		func(v *Job) { v.Checkpoints = []api.Object{{}} },
		func(v *Job) { v.Contradictory = true },
		func(v *Job) { v.LoadFailed = true },
		func(v *Job) { v.Restoring = false },
	} {
		v := j
		mutate(&v)
		if v.RestorePending() {
			t.Fatal("unsafe restore observation")
		}
	}
}
