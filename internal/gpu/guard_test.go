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
