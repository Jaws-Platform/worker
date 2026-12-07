package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

type beaconRoundTrip func(*http.Request) (*http.Response, error)

func (fn beaconRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestPausedWorkerOnlySignsStatusRead(t *testing.T) {
	const operation = "00000000-0000-0000-0000-000000000001"
	wake := release.OperationWake{Project: "orchard", OperationID: operation}
	w := pausedWorker{
		project: "orchard", region: "us-east-1", baseURL: "https://synthetic.execute-api.us-east-1.amazonaws.com/control",
		creds: credentials.NewStaticCredentialsProvider("synthetic-id", "synthetic-key", "synthetic-session"),
	}
	calls := 0
	w.client = &http.Client{Transport: beaconRoundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet || req.URL.Path != "/control/v1/projects/orchard/operations/"+operation {
			t.Fatalf("unexpected operation request: %s %s", req.Method, req.URL.Path)
		}
		if !strings.Contains(req.Header.Get("Authorization"), "/us-east-1/execute-api/aws4_request") ||
			req.Header.Get("X-Amz-Security-Token") != "synthetic-session" {
			t.Fatal("the operation request is missing its scoped SigV4 identity")
		}
		return &http.Response{StatusCode: http.StatusOK,
			Body: io.NopCloser(strings.NewReader(`{"project":"orchard","operation_id":"` + operation + `"}`))}, nil
	})}
	status, err := w.observe(context.Background(), wake)
	if err != nil || status["status"] != "dispatch_paused" {
		t.Fatalf("unexpected observation: status=%v err=%v", status, err)
	}
	wake.Project = "meadow"
	if _, err = w.observe(context.Background(), wake); err == nil || calls != 1 {
		t.Fatalf("cross-project wake reached the API: calls=%d err=%v", calls, err)
	}
}
