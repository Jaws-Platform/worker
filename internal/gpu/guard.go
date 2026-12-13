package gpu

import (
	"errors"
	"reflect"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Startup is the workload-side permit check. The input request is read back
// from Batch, independently of the staged input and the signed enrollment.
// Return an absolute stop time for the local supervisor and the watchdog.
// Neither component has a send or retry interface.
func Startup(root []byte, enrollment api.Enrollment, r api.Receipt, a api.Attempt, observed api.Request, consumed, cancelled bool, now int64) (int64, error) {
	if !consumed || cancelled || !reflect.DeepEqual(r.Launch(a), observed) {
		return 0, errors.New("workload fence refused startup")
	}
	if err := enrollment.Verify(root); err != nil {
		return 0, err
	}
	timeout, err := enrollment.Policy.Start(r, a, now)
	if err != nil {
		return 0, err
	}
	return now + timeout, nil
}

// MustStop is independent of Beacon availability. Use elapsed monotonic
// seconds as well as UTC to fail closed on a backward clock jump.
func MustStop(now, start, elapsed, stopAt int64, cancelled bool) bool {
	return cancelled || start <= 0 || now < start || elapsed < 0 || now >= stopAt || elapsed >= stopAt-start
}
