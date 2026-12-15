package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jaws-Platform/worker/internal/release"
)

// liveRelease sets what the release Workers run with, and the region that
// Lambda sets. No profile, credential or instance metadata is read.
func liveRelease(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for name, value := range map[string]string{
		"AWS_REGION":                  "us-east-1",
		"AWS_CONFIG_FILE":             filepath.Join(dir, "config"),
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(dir, "credentials"),
		"AWS_PROFILE":                 "",
		"AWS_DEFAULT_PROFILE":         "",
		"AWS_EC2_METADATA_DISABLED":   "true",
		"JAWS_WORKER_MODE":            "private-api-release",
		"JAWS_RELEASE_ENROLLMENT":     releaseEnrollment,
		"PROJECT":                     "weather",
		"BEACON_URL":                  "https://synthetic.execute-api.us-east-1.amazonaws.com/control",
		"BEACON_DISPATCH_ENABLED":     "false",
		"RELEASE_TABLE":               "",
		"JAWS_RELEASE_MODE":           "",
	} {
		t.Setenv(name, value)
	}
}

func TestReleaseWorkerStartsWithItsSettings(t *testing.T) {
	liveRelease(t)
	handler, err := lambdaHandler()
	if _, ok := handler.(func(context.Context, release.OperationWake) error); err != nil || !ok {
		t.Fatalf("the release Worker did not start: %T %v", handler, err)
	}
}

func TestPausedWorkerStartsWithItsSettings(t *testing.T) {
	liveRelease(t)
	t.Setenv("JAWS_WORKER_MODE", "private-api-paused")
	t.Setenv("JAWS_RELEASE_ENROLLMENT", "")
	handler, err := lambdaHandler()
	if _, ok := handler.(func(context.Context, release.OperationWake) (map[string]string, error)); err != nil || !ok {
		t.Fatalf("the paused Worker did not start: %T %v", handler, err)
	}
}

// A function left on a removed mode stops at startup. It does not run as
// another mode, even with everything that the other modes need.
func TestRemovedModesFailAtStartup(t *testing.T) {
	for _, mode := range []string{"private-api-ssm", "private-api-promotion", "private-api-canary"} {
		t.Run(mode, func(t *testing.T) {
			liveRelease(t)
			t.Setenv("JAWS_WORKER_MODE", mode)
			t.Setenv("RELEASE_TABLE", "weather-releases")
			handler, err := lambdaHandler()
			if handler != nil || err == nil || !strings.Contains(err.Error(), "JAWS_WORKER_MODE="+mode+" was removed") {
				t.Fatalf("%s was not refused as removed: %T %v", mode, handler, err)
			}
		})
	}
}
