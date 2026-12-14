package gpuaws

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"testing"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (t roundTrip) Do(r *http.Request) (*http.Response, error) { return t(r) }
func testConfig(f roundTrip) aws.Config {
	return aws.Config{Region: "us-west-2", Credentials: credentials.NewStaticCredentialsProvider("fixture", "fixture", ""), HTTPClient: f, RetryMaxAttempts: 3}
}
func response(status int, body string) *http.Response {
	return &http.Response{Header: http.Header{}, StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

func TestStoreVersionIdentityAndUncertainWrites(t *testing.T) {
	for _, tc := range []struct {
		name, version       string
		status              int
		code                string
		marker, ok, missing bool
	}{
		{"exact", "v+/=", 200, "", false, true, false},
		{"wrong", "v1", 200, "", false, false, false},
		{"unversioned", "null", 200, "", false, false, false},
		{"deleted", "", 404, "NoSuchKey", true, false, false},
		{"absent", "", 404, "NoSuchVersion", false, false, true},
		{"access", "", 403, "AccessDenied", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-Amz-Expected-Bucket-Owner") != "222222222222" || r.URL.Query().Get("versionId") != "v+/=" || r.URL.Path != "/objects/model" {
					t.Fatal("unpinned read")
				}
				out := response(tc.status, "<Error><Code>"+tc.code+"</Code></Error>")
				if tc.marker {
					out.Header.Set("X-Amz-Delete-Marker", "true")
				}
				out.Header.Set("X-Amz-Version-Id", tc.version)
				return out, nil
			})
			s := GPUStore{Client: s3.NewFromConfig(c), Bucket: "test-output", Owner: "222222222222"}
			f, err := s.OpenVersion(t.Context(), "objects/model", "v+/=")
			if f != nil {
				f.Close()
			}
			if (err == nil) != tc.ok || errors.Is(err, fs.ErrNotExist) != tc.missing {
				t.Fatalf("unexpected version result %v", err)
			}
		})
	}
	calls := 0
	c := testConfig(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "PUT" || r.Header.Get("If-None-Match") != "*" || r.Header.Get("X-Amz-Checksum-Sha256") == "" {
			t.Fatal("mutable or unchecked write")
		}
		return response(503, "<Error><Code>SlowDown</Code></Error>"), nil
	})
	s := GPUStore{Client: s3.NewFromConfig(c), Bucket: "test-output", Owner: "222222222222"}
	if _, err := s.Put(t.Context(), "weights", "out/file", []byte("payload")); err == nil || calls != 1 {
		t.Fatalf("write retried or accepted: %d %v", calls, err)
	}
	for _, v := range []string{"", "null", "version\n", " bad"} {
		if _, err := s.OpenVersion(t.Context(), "out/file", v); err == nil || calls != 1 {
			t.Fatal("invalid version reached storage")
		}
	}
}

func TestVerifierBindsActionVersionAndPayload(t *testing.T) {
	for _, mode := range []string{"ok", "different-request", "action", "project", "unsigned-error", "negative", "wrong-version", "wrong-kind", "outage"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			c := testConfig(func(r *http.Request) (*http.Response, error) {
				calls++
				var in EvidenceRequest
				if json.NewDecoder(r.Body).Decode(&in) != nil || in.Digest != api.Sum(in.Payload) {
					t.Fatal("invalid request")
				}
				reply := EvidenceReply{Action: in.Action, Project: in.Project, Digest: in.Digest, Verified: true}
				switch mode {
				case "different-request":
					reply.Digest = api.Hash("other")
				case "action":
					reply.Action = "attest"
				case "project":
					reply.Project = "other"
				case "negative":
					reply.Verified = false
				case "wrong-kind":
					reply.Pass = &api.Pass{}
				case "outage":
					return response(503, "{}"), nil
				}
				out := response(200, string(api.Bytes(reply)))
				out.Header.Set("X-Amz-Executed-Version", "7")
				if mode == "wrong-version" {
					out.Header.Set("X-Amz-Executed-Version", "8")
				}
				if mode == "unsigned-error" {
					out.Header.Set("X-Amz-Function-Error", "Unhandled")
				}
				return out, nil
			})
			v := Verifier{Client: lambda.NewFromConfig(c), Function: "arn:aws:lambda:us-west-2:111111111111:function:checks:7"}
			if _, err := v.check(t.Context(), "load", "rook", struct{}{}); (err == nil) != (mode == "ok") || calls != 1 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestUntrustedWakesAndJournalWrites(t *testing.T) {
	id := "cade0000-0000-4000-8000-000000000000"
	good := "{\"project\":\"rook\",\"operation_id\":\"" + id + "\"}"
	if got, err := parseWake([]byte(good), "rook"); err != nil || got != id {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.Replace(good, "rook", "other", 1), strings.Replace(good, id, "x", 1), strings.Replace(good, "}", ",\"Queue\":\"gpu\"}", 1), strings.Replace(good, "}", ",\"PROJECT\":\"rook\"}", 1)} {
		if _, err := parseWake([]byte(raw), "rook"); err == nil {
			t.Fatal("unsafe wake")
		}
	}
	for _, supervisor := range []bool{false, true} {
		j := GPUJournal{Context: context.Background(), Supervisor: supervisor}
		keys := []string{"dispatch/enabled/rook", "archive/x/1", "cancel/x"}
		if supervisor {
			keys = append(keys, "send/x")
		} else {
			keys = append(keys, "start/x", "write/x")
		}
		for _, key := range keys {
			if j.Create(key, []byte("test")) == nil {
				t.Fatal(key)
			}
		}
	}
}

func TestInputRelease(t *testing.T) {
	dir := t.TempDir()
	dest := dir + "/input"
	var input api.Inputs
	deny := func() bool { return false }
	allow := func() bool { return true }
	if releaseInputs(dest, input, deny) == nil {
		t.Fatal("ignored cutoff")
	}
	if list, err := os.ReadDir(dir); err != nil || len(list) != 0 {
		t.Fatal("left provisional data")
	}
	if err := releaseInputs(dest, input, allow); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dest); err != nil || info.Mode().Perm() != 0440 {
		t.Fatal("incorrect input permissions")
	}
	if releaseInputs(dest, input, allow) == nil {
		t.Fatal("overwrote an existing release")
	}
	if list, err := os.ReadDir(dir); err != nil || len(list) != 1 {
		t.Fatal("left extra data")
	}
}

func TestInstallationSeparatesWorkloadPermits(t *testing.T) {
	i := Installation{Project: "rook", Region: "us-west-2", ToolingAccount: "111111111111", Account: "222222222222", DatasetAccount: "333333333333", Root: make([]byte, 32),
		JournalBucket: "ledger", PermitBucket: "permits", Bucket: "results", DatasetBucket: "data", DatasetPrefix: "read/snapshot", WorkloadRole: "executor",
		Verifier: "arn:aws:lambda:us-west-2:111111111111:function:checks:7",
		Queues:   map[string]Placement{"single": {Repository: "rook", PullRole: "pull", Pools: map[string]Template{"pool": {}}}}}
	if err := i.validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Installation){
		func(j *Installation) { j.PermitBucket = j.JournalBucket },
		func(j *Installation) { j.PermitBucket = j.Bucket },
		func(j *Installation) { j.PermitBucket = j.DatasetBucket },
		func(j *Installation) { j.PermitBucket = "" },
		func(j *Installation) { j.Account = j.ToolingAccount },
		func(j *Installation) { j.WorkloadRole = "pull" },
		func(j *Installation) { j.Verifier = strings.TrimSuffix(j.Verifier, "7") + "live" },
	} {
		bad := i
		mutate(&bad)
		if bad.validate() == nil {
			t.Fatal("accepted incompatible authorities")
		}
	}
	var calls int
	cfg := testConfig(func(r *http.Request) (*http.Response, error) {
		calls++
		tooling := strings.HasPrefix(r.URL.Path, "/archive/")
		if tooling != strings.HasPrefix(r.URL.Host, "ledger.") || tooling != (r.Header.Get("X-Amz-Expected-Bucket-Owner") == i.ToolingAccount) {
			t.Fatal("wrong journal account")
		}
		out := response(200, "record")
		out.Header.Set("X-Amz-Version-Id", "v1")
		return out, nil
	})
	storage := s3.NewFromConfig(cfg)
	j := GPUJournal{Context: t.Context(), Store: GPUStore{storage, i.JournalBucket, i.ToolingAccount}, Permits: GPUStore{storage, i.PermitBucket, i.Account}}
	for _, key := range []string{"send/x", "provider/x", "start/x", "write/x", "archive/x/1"} {
		if _, err := j.Read(key); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 5 {
		t.Fatal(calls)
	}
}
