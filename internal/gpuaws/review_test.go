package gpuaws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestSignedMeasurementFences(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	c := ObserverConfig{Project: "rook", Region: "us-west-2", Account: "222222222222", Observer: pub}
	placement := Placement{Repository: "rook", PullRole: "pull"}
	base := Measurements{Project: c.Project, Region: c.Region, Account: c.Account, At: 100, Queue: "single", Market: "spot", Hardware: "g5.xlarge", DiskGiB: 100, Runtime: "cuda", Placement: api.Hash(placement), Controls: api.Hash("controls")}
	if _, _, err = c.Seal(base, other, 100); err == nil {
		t.Fatal("unknown signing key")
	}
	if _, _, err = c.Seal(base, private, 161); err == nil {
		t.Fatal("expired sample")
	}
	key, body, err := c.Seal(base, private, 100)
	if err != nil || key != "placement/rook/single" {
		t.Fatal(key, err)
	}
	r := api.Request{Project: c.Project, Profile: api.Profile{Queue: "single", Instance: "g5.xlarge", Market: "spot", DiskGiB: 100, Runtime: "cuda"}}
	for _, mode := range []string{"ok", "stale", "future", "altered", "other-project", "authority", "write-race", "replay"} {
		t.Run(mode, func(t *testing.T) {
			raw := body
			if mode == "altered" {
				raw = bytes.Replace(body, []byte("g5.xlarge"), []byte("g6.xlarge"), 1)
			}
			writes := 0
			cfg := testConfig(func(req *http.Request) (*http.Response, error) {
				if req.Method == "PUT" {
					writes++
					if req.Header.Get("If-Match") != "pinned" {
						t.Fatal("no compare-and-swap")
					}
					return response(412, "<Error><Code>PreconditionFailed</Code></Error>"), nil
				}
				out := response(200, string(raw))
				out.Header.Set("X-Amz-Version-Id", "v1")
				out.Header.Set("ETag", "pinned")
				return out, nil
			})
			store := GPUStore{s3.NewFromConfig(cfg), "readings", "111111111111"}
			if mode == "write-race" || mode == "replay" {
				next := base
				if mode == "write-race" {
					next.At++
				}
				_, b, err := c.Seal(next, private, 101)
				if err != nil {
					t.Fatal(err)
				}
				err = publishMeasurement(t.Context(), store, key, b, pub)
				if mode == "write-race" && (err == nil || writes != 1) || mode == "replay" && (err != nil || writes != 0) {
					t.Fatal(writes, err)
				}
				return
			}
			now := int64(100)
			a := Auditor{Source: store, Controls: base.Controls, Observer: pub, Provider: Provider{Account: c.Account, Project: c.Project, Region: c.Region, Queues: map[string]Placement{"single": placement}}, Now: func() time.Time { return time.Unix(now, 0) }}
			switch mode {
			case "other-project":
				a.Provider.Project = "fern"
			case "stale":
				now = 161
			case "future":
				now = 99
			case "authority":
				a.Controls = api.Hash("changed")
			}
			if _, err := a.sample(t.Context(), r, ""); (err == nil) != (mode == "ok") {
				t.Fatal(err)
			}
		})
	}
}

func TestVerifierEnvelopeAndCheckerIsolation(t *testing.T) {
	b := api.Bytes("payload")
	req := EvidenceRequest{"observe", "rook", api.Sum(b), b}
	if _, _, err := decodeEnvelope(api.Bytes(req), "rook"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{api.Bytes(req), []byte("null"), bytes.Replace(api.Bytes(req), []byte("rook"), []byte("fern"), 1)} {
		if _, _, err := decodeEnvelope(raw, "foreign"); err == nil {
			t.Fatal("foreign request")
		}
	}
	req.Project = "rook"
	req.Payload = []byte("changed")
	if _, _, err := decodeEnvelope(api.Bytes(req), "rook"); err == nil {
		t.Fatal("mismatched payload")
	}
	d := t.TempDir()
	program := filepath.Join(d, "checker")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
	x := CheckInput{Project: "rook", Kind: "model"}
	raw := []byte("#!/bin/sh\n[ -z \"$AWS_SECRET_ACCESS_KEY\" ] || exit 2\necho '" + string(api.Bytes(CheckReport{Digest: api.Hash(x), Loaded: true, Compatible: true})) + "'\n")
	if err := os.WriteFile(program, raw, 0700); err != nil {
		t.Fatal(err)
	}
	inspector := Inspector{Program: program, Digest: api.Sum(raw)}
	if out, err := inspector.run(t.Context(), d, x); err != nil || !out.Loaded {
		t.Fatal(err)
	}
	x.Kind = "restore"
	if _, err := inspector.run(t.Context(), d, x); err == nil {
		t.Fatal("stale reply")
	}
	if err := os.WriteFile(program, []byte("#!/bin/sh\nexit 0"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := inspector.run(t.Context(), d, x); err == nil {
		t.Fatal("changed checker")
	}
	var sink bounded
	if _, err := io.Copy(&sink, strings.NewReader(strings.Repeat("x", 4097))); err == nil {
		t.Fatal("unbounded checker output")
	}
}

type bytesStore struct{ data string }

func (s bytesStore) OpenVersion(_ context.Context, k, v string) (io.ReadCloser, error) {
	if k != "data/part" || v != "v1" {
		return nil, drift
	}
	return io.NopCloser(strings.NewReader(s.data)), nil
}
func TestStagingAndTransferFailClosed(t *testing.T) {
	obj := api.Object{Key: "data/part", Version: "v1", Role: "data", SHA256: api.Sum([]byte("123")), Bytes: 3}
	for _, data := range []string{"123", "12", "1234", "321"} {
		d := t.TempDir()
		_, err := stageObject(t.Context(), bytesStore{data}, obj, d, "part")
		if (err == nil) != (data == "123") {
			t.Fatal(data, err)
		}
		if _, err := stageObject(t.Context(), bytesStore{"123"}, obj, d, "part"); err == nil {
			t.Fatal("reused scratch")
		}
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	u := Update{Kind: "model", Parts: []Part{{Role: "weights"}}}
	if Transfer(t.Context(), filepath.Join(dir, "inputs.json"), []string{link}, bytes.NewReader(api.Bytes(u)), io.Discard) != badWork {
		t.Fatal("followed symlink")
	}
	if _, err := NewInspector(t.Context(), link, "rook", "us-west-2"); err == nil {
		t.Fatal("missing installation")
	}
	if _, err := NewAuditor(t.Context(), link, "rook", "us-west-2"); err == nil {
		t.Fatal("missing installation")
	}
}
