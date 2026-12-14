package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/Jaws-Platform/worker/internal/stage"
	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

const (
	releaseOperation = "10000000-0000-4000-8000-000000000001"
	releaseAttempt   = "20000000-0000-4000-8000-00000000000a"
	releaseFunction  = "arn:aws:lambda:us-east-1:111111111111:function:weather-release-worker"
)

var releaseEnrollment = `{"schema":"jaws.enrollment/1","project":"weather","deployment":"release","region":"us-east-1","stages":[{"name":"dev",
"account":"222222222222","role":"role/weather-release","instance":"i-22222222222222222","repository":"222222222222.dkr.ecr.us-east-1.amazonaws.com/weather",
"observe":{"name":"weather-observe","version":"1","sha256":"` + strings.Repeat("a", 64) + `"},"apply":{"name":"weather-apply","version":"1","sha256":"` + strings.Repeat("b", 64) + `"}}]}`

// releaseHost is a host that runs the instruction's image. Everything but
// Observe is out of reach.
type releaseHost struct {
	stage.Target
	opened   int
	deadline time.Time
}

func (h *releaseHost) Observe(ctx context.Context, attempt string) (stage.Host, error) {
	h.deadline, _ = ctx.Deadline()
	return stage.Host{State: "ready", Revision: "rev-1", Attempt: attempt, Image: releaseImage, Outcome: "ready"}, nil
}

const releaseImage = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

type reply struct {
	status int
	body   string
}

// releaseBeacon answers one claim and one report, and records what it got.
func releaseBeacon(t *testing.T, claim, report reply) (privateReleaseWorker, *releaseHost, *[]string) {
	t.Helper()
	enrollment, err := stage.Parse([]byte(releaseEnrollment))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			t.Error("unsigned request")
		}
		path := strings.TrimPrefix(r.URL.Path, "/v1/projects/weather/operations/"+releaseOperation+"/")
		got = append(got, path+" "+string(body))
		answer := report
		if path == "claim" {
			answer = claim
		}
		w.WriteHeader(answer.status)
		_, _ = io.WriteString(w, answer.body)
	}))
	t.Cleanup(server.Close)
	host := &releaseHost{}
	return privateReleaseWorker{
		api: pausedWorker{project: "weather", baseURL: server.URL, region: "us-east-1",
			creds: credentials.NewStaticCredentialsProvider("fake", "fake", ""), client: server.Client()},
		enrollment: enrollment, now: time.Now,
		open: func(context.Context, stage.Stage) (stage.Target, error) {
			host.opened++
			return host, nil
		},
	}, host, &got
}

func releaseInstruction(t *testing.T, change func(map[string]any)) string {
	t.Helper()
	enrollment, err := stage.Parse([]byte(releaseEnrollment))
	if err != nil {
		t.Fatal(err)
	}
	i := map[string]any{
		"schema": stage.InstructionSchema, "project": "weather", "deployment": "release", "operation_id": releaseOperation, "claim_version": 3,
		"action": "observe", "stage": "dev", "attempt": releaseAttempt, "deploy_attempt": releaseAttempt, "image": releaseImage,
		"expected_revision": "rev-0", "replaces_image": releaseImage, "replaces_revision": "rev-0", "pipeline": releaseImage,
		"enrollment": enrollment.Digest, "approval": nil,
	}
	if change != nil {
		change(i)
	}
	raw, err := json.Marshal(i)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func invoked(version string) context.Context {
	return lambdacontext.NewContext(context.Background(), &lambdacontext.LambdaContext{InvokedFunctionArn: releaseFunction + version})
}

var releaseWake = release.OperationWake{Project: "weather", OperationID: releaseOperation}

func TestReleaseWakeTakesOneStepAndReports(t *testing.T) {
	worker, host, got := releaseBeacon(t, reply{200, releaseInstruction(t, nil)}, reply{204, ""})
	if err := worker.run(invoked(":12"), releaseWake); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`claim {"enrollment":"` + worker.enrollment.Digest + `"}`,
		`report {"claim_version":3,"attempt":"` + releaseAttempt + `","sent":false,"refused":"","host":{"state":"ready","revision":"rev-1","attempt":"` +
			releaseAttempt + `","image":"` + releaseImage + `","running_seconds":null,"outcome":"ready"},"check":null}`,
	}
	if !reflect.DeepEqual(*got, want) || host.opened != 1 {
		t.Errorf("opened %d, Beacon got %q", host.opened, *got)
	}
	if left := time.Until(host.deadline); left > 130*time.Second || left < 120*time.Second {
		t.Errorf("the step has %s", left)
	}
}

// The report needs time of its own, also when the function has less than the step's budget.
func TestReleaseStepLeavesTimeForItsReport(t *testing.T) {
	worker, host, got := releaseBeacon(t, reply{200, releaseInstruction(t, nil)}, reply{204, ""})
	ctx, cancel := context.WithTimeout(invoked(":12"), 60*time.Second)
	defer cancel()
	if err := worker.run(ctx, releaseWake); err != nil || len(*got) != 2 {
		t.Fatal(err, *got)
	}
	if end, _ := ctx.Deadline(); end.Sub(host.deadline) != reportTime {
		t.Errorf("the report has %s", end.Sub(host.deadline))
	}
}

func TestReleaseWakeThatTakesNoStep(t *testing.T) {
	for name, tc := range map[string]struct {
		version string
		wake    release.OperationWake
		claim   reply
		claims  int
		failed  bool
	}{
		"nothing is due":      {":12", releaseWake, reply{204, ""}, 1, false},
		"Beacon refuses":      {":12", releaseWake, reply{409, `{"error":"enrollment_mismatch"}`}, 1, true},
		"another project":     {":12", release.OperationWake{Project: "other", OperationID: releaseOperation}, reply{}, 0, true},
		"a malformed release": {":12", release.OperationWake{Project: "weather", OperationID: "../x"}, reply{}, 0, true},
		"unqualified":         {"", releaseWake, reply{}, 0, true},
		"latest":              {":$LATEST", releaseWake, reply{}, 0, true},
		"an alias":            {":live", releaseWake, reply{}, 0, true},
		"an unknown member":   {":12", releaseWake, reply{200, releaseInstruction(t, func(i map[string]any) { i["force"] = true })}, 1, true},
		"another release":     {":12", releaseWake, reply{200, releaseInstruction(t, func(i map[string]any) { i["operation_id"] = releaseAttempt })}, 1, true},
		"another enrollment":  {":12", releaseWake, reply{200, releaseInstruction(t, func(i map[string]any) { i["enrollment"] = releaseImage })}, 1, true},
	} {
		worker, host, got := releaseBeacon(t, tc.claim, reply{204, ""})
		err := worker.run(invoked(tc.version), tc.wake)
		if (err != nil) != tc.failed || len(*got) != tc.claims || host.opened != 0 {
			t.Errorf("%s: %v, opened %d, Beacon got %q", name, err, host.opened, *got)
		}
	}
	worker, _, got := releaseBeacon(t, reply{204, ""}, reply{204, ""})
	if err := worker.run(context.Background(), releaseWake); err == nil || len(*got) != 0 {
		t.Error("ran outside Lambda")
	}
}

func TestReleaseReportThatBeaconDoesNotTake(t *testing.T) {
	for name, tc := range map[string]struct {
		answer reply
		failed bool
	}{
		"late":    {reply{409, `{"error":"stale_claim"}`}, false},
		"refused": {reply{409, `{"error":"other"}`}, true},
		"invalid": {reply{400, `{"error":"invalid_release_report"}`}, true},
		"down":    {reply{503, `no`}, true},
	} {
		var logged bytes.Buffer
		log.SetOutput(&logged)
		worker, _, _ := releaseBeacon(t, reply{200, releaseInstruction(t, nil)}, tc.answer)
		err := worker.run(invoked(":12"), releaseWake)
		log.SetOutput(io.Discard)
		if (err != nil) != tc.failed || !tc.failed && !strings.Contains(logged.String(), "too late") {
			t.Errorf("%s: %v, logged %q", name, err, logged.String())
		}
	}
}

func TestReleaseEnrollmentMustBeThisProjects(t *testing.T) {
	api := pausedWorker{project: "weather"}
	for name, tc := range map[string]struct {
		raw    string
		failed bool
	}{
		"this project":      {releaseEnrollment, false},
		"another project":   {strings.Replace(releaseEnrollment, `"project":"weather"`, `"project":"other"`, 1), true},
		"nothing":           {"", true},
		"not an enrollment": {`{"schema":"jaws.enrollment/2"}`, true},
	} {
		worker, err := newReleaseWorker(api, tc.raw, func(string) stage.Opener {
			return func(context.Context, stage.Stage) (stage.Target, error) { return nil, errors.New("not here") }
		})
		if (err != nil) != tc.failed || !tc.failed && worker.enrollment.Digest == "" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
