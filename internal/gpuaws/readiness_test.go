package gpuaws

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
)

// Re-enter only this test in the checker's restricted execution environment.
func TestInspectorProbeProcess(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "probe-helper" {
		return
	}
	var x CheckInput
	if json.NewDecoder(os.Stdin).Decode(&x) != nil || x.Kind != "restore" || x.Project != "rook" || !hashPattern.MatchString(x.Plan) || x.Image != api.Hash("image") || len(x.Files) != 0 || x.Files == nil || x.Step != 0 || x.Format != "" || x.Config == nil || len(x.Config) != 0 || os.Getenv("PROBE_PARENT") != "" || os.Getenv("TMPDIR") != os.Getenv("HOME") {
		os.Exit(2)
	}
	reply := CheckReport{Digest: api.Hash(x), Rejected: true}
	switch os.Args[len(os.Args)-1] {
	case "valid":
	case "crash":
		os.Exit(1)
	case "positive":
		reply.Rejected = false
		reply.Loaded = true
	case "mixed":
		reply.Next = 1
	case "stale":
		reply.Digest = api.Hash("cached")
	case "overflow":
		os.Stdout.WriteString(strings.Repeat(" ", 4097))
	case "double":
		json.NewEncoder(os.Stdout).Encode(reply)
	default:
		os.Exit(2)
	}
	json.NewEncoder(os.Stdout).Encode(reply)
	os.Exit(0)
}

func testInspection(t *testing.T, mode string) (string, InspectionConfig) {
	t.Helper()
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("#!/bin/sh\nexec '" + strings.ReplaceAll(exe, "'", "'\\''") + "' -test.run='^TestInspectorProbeProcess$' -- probe-helper " + mode + "\n")
	cfg := InspectionConfig{Project: "rook", Region: "us-west-2", Account: "222222222222", Bucket: "artifacts-rook", Image: api.Hash("image"), Program: filepath.Join(dir, "checker"), Digest: api.Sum(raw)}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg.Program, raw, 0500); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, api.Bytes(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	return path, cfg
}

func TestInspectorLocalReadiness(t *testing.T) {
	t.Setenv("PROBE_PARENT", "synthetic")
	for _, mode := range []string{"valid", "crash", "mixed", "positive", "stale", "overflow", "double"} {
		t.Run(mode, func(t *testing.T) {
			path, c := testInspection(t, mode)
			err := CheckInspector(t.Context(), path, c.Project, c.Region)
			if (err == nil) != (mode == "valid") {
				t.Fatalf("unexpected result %v", err)
			}
		})
	}
}

func TestReadinessEnvelope(t *testing.T) {
	path, c := testInspection(t, "valid")
	i, err := loadInspector(path, c.Project, c.Region)
	if err != nil {
		t.Fatal(err)
	}
	ready := func(project string, target any) bool {
		raw := api.Bytes(target)
		q := EvidenceRequest{"ready", project, api.Sum(raw), raw}
		out, err := i.Handle(t.Context(), api.Bytes(q))
		if out.Pass != nil || out.Observation != nil {
			t.Fatal("readiness issued evidence")
		}
		return err == nil && out.Verified && out.Digest == q.Digest && out.Project == project && out.Action == "ready"
	}
	good := i.target()
	if !ready(c.Project, good) || ready("fern", good) || ready(c.Project, c) {
		t.Fatal("incorrect project or envelope handling")
	}
	for _, field := range []string{"Account", "Region", "Image", "Bucket"} {
		target := map[string]string{}
		if err := api.Decode(api.Bytes(good), &target); err != nil {
			t.Fatal(err)
		}
		target[field] = "other"
		if ready(c.Project, target) {
			t.Fatal("wrong " + field)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if i.probe(ctx) == nil {
		t.Fatal("cancelled probe succeeded")
	}
	if err := os.WriteFile(c.Program+".changed", []byte("#!/bin/sh\nexit 0\n"), 0500); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(c.Program+".changed", c.Program); err != nil {
		t.Fatal(err)
	}
	if ready(c.Project, good) {
		t.Fatal("checker changed after initialization")
	}
}

func TestInspectorRejectsUnusableProgramAtLoad(t *testing.T) {
	for _, mode := range []string{"missing", "symlink", "directory", "relative", "empty", "nonexec", "writable", "digest"} {
		t.Run(mode, func(t *testing.T) {
			path, c := testInspection(t, "valid")
			var err error
			switch mode {
			case "missing":
				c.Program += ".absent"
			case "symlink":
				err = os.Symlink(c.Program, c.Program+".link")
				c.Program += ".link"
			case "directory":
				c.Program = filepath.Dir(c.Program)
			case "relative":
				c.Program = "checker"
			case "empty":
				c.Program += ".empty"
				err = os.WriteFile(c.Program, nil, 0500)
				c.Digest = api.Sum(nil)
			case "nonexec":
				err = os.Chmod(c.Program, 0400)
			case "writable":
				err = os.Chmod(c.Program, 0520)
			case "digest":
				c.Digest = api.Hash("replacement")
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, api.Bytes(c), 0600); err != nil {
				t.Fatal(err)
			}
			if handler, err := NewInspector(t.Context(), path, c.Project, c.Region); err == nil || handler != nil {
				t.Fatal("bad installation accepted")
			}
		})
	}
}

func TestGuardStartupWindow(t *testing.T) {
	mounted := Placement{GuardChannel: isolatedHost}
	j := gpu.Job{Host: "i-123456789abcdef01", Started: 100}
	if mounted.missingGuard(j, 124) || !mounted.missingGuard(j, 125) || (Placement{}).missingGuard(j, 150) {
		t.Fatal("startup threshold or legacy semantics changed")
	}
	j.CleanScratch = true
	if mounted.missingGuard(j, 125) {
		t.Fatal("valid startup rejected")
	}
	j.Host = ""
	if !mounted.missingGuard(j, 125) {
		t.Fatal("lost host not stopped")
	}
}

func TestChannelReceiptBoundToStartup(t *testing.T) {
	p := Placement{GuardChannel: isolatedHost}
	req := api.Request{Correlation: api.Hash("attempt"), Inputs: api.Hash("inputs")}
	original := channelReceipt{Job: "job", Host: "host", Correlation: req.Correlation, Inputs: req.Inputs, Started: 100, Released: 124}
	valid := func(v channelReceipt) bool { return v.matches(p, "job", "host", req, 100, 125) }
	if !valid(original) {
		t.Fatal("timely channel rejected")
	}
	for name, change := range map[string]func(*channelReceipt){
		"job":             func(v *channelReceipt) { v.Job = "other" },
		"host":            func(v *channelReceipt) { v.Host = "other" },
		"correlation":     func(v *channelReceipt) { v.Correlation = api.Hash("other") },
		"inputs":          func(v *channelReceipt) { v.Inputs = api.Hash("other") },
		"different start": func(v *channelReceipt) { v.Started++ },
		"before startup":  func(v *channelReceipt) { v.Released = 99 },
		"too late":        func(v *channelReceipt) { v.Released = 125 },
	} {
		changed := original
		change(&changed)
		if valid(changed) {
			t.Errorf("accepted %s", name)
		}
	}
}
