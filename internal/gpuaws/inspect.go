package gpuaws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

type Inspection struct {
	Receipt   api.Receipt
	Restore   *api.Checkpoint
	Reference string
	Result    *api.Result
}

// Only public format metadata and local verified filenames cross this
// process boundary. The installation owns the read-only checker executable.
type CheckInput struct {
	Kind, Project, Plan, Image, Format string
	Config                             map[string]float64
	Step                               int64
	Files                              []LocalFile
}

type CheckReport struct {
	Digest, Reference            string
	Loaded, Compatible, Rejected bool
	Next                         int64
}
type Inspector struct {
	Project, Account, Region, Image, Program, Digest string
	Store                                            GPUStore
}
type bounded struct{ data bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 4096 {
		return 0, badWork
	}
	return b.data.Write(p)
}

func (i Inspector) openProgram() (*os.File, error) {
	if !filepath.IsAbs(i.Program) || filepath.Clean(i.Program) != i.Program || !hashPattern.MatchString(i.Digest) {
		return nil, badWork
	}
	info, err := os.Lstat(i.Program)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return nil, badWork
	}
	f, err := os.OpenFile(i.Program, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || info.Mode() != opened.Mode() {
		f.Close()
		return nil, badWork
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil || fmt.Sprintf("sha256:%x", h.Sum(nil)) != i.Digest {
		f.Close()
		return nil, badWork
	}
	return f, nil
}

func (i Inspector) verifyProgram() error {
	f, err := i.openProgram()
	if err != nil {
		return err
	}
	return f.Close()
}

// Linux executes the open file we hashed, even if the path is replaced
// between verification and exec. The package must still be read-only.
func checkerCommand(ctx context.Context, f *os.File) *exec.Cmd {
	cmd := exec.CommandContext(ctx, f.Name())
	if runtime.GOOS == "linux" {
		cmd.ExtraFiles = []*os.File{f}
		cmd.Path = "/proc/self/fd/3"
	}
	return cmd
}

func (i Inspector) run(ctx context.Context, dir string, x CheckInput) (CheckReport, error) {
	var out CheckReport
	f, err := i.openProgram()
	if err != nil {
		return out, err
	}
	defer f.Close()
	cmd := checkerCommand(ctx, f)
	cmd.Dir = dir
	cmd.Env = []string{"LANG=C", "HOME=" + dir, "TMPDIR=" + dir}
	cmd.Stdin = bytes.NewReader(api.Bytes(x))
	var output bounded
	cmd.Stdout = &output
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return out, err
	}
	if api.Decode(output.data.Bytes(), &out) != nil || out.Digest != api.Hash(x) {
		return out, badWork
	}
	return out, nil
}

func (i Inspector) Handle(ctx context.Context, raw json.RawMessage) (EvidenceReply, error) {
	q, out, err := decodeEnvelope(raw, i.Project)
	if err != nil {
		return out, err
	}
	if q.Action == "ready" {
		var target inspectionTarget
		if api.Decode(q.Payload, &target) != nil || target != i.target() {
			return out, nil
		}
		if err = i.probe(ctx); err != nil {
			return out, err
		}
		out.Verified = true
		return out, nil
	}
	var v Inspection
	if api.Decode(q.Payload, &v) != nil {
		return out, nil
	}
	err = i.check(ctx, q.Action, v)
	if errors.Is(err, drift) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Verified = true
	return out, nil
}

func (i Inspector) check(ctx context.Context, kind string, v Inspection) error {
	r := v.Receipt
	b := r.Plan.Binding
	t := b.Trainer
	if !r.Consistent() || b.Project != i.Project || b.AccountID != i.Account || b.Region != i.Region || b.Bucket != i.Store.Bucket || t.Image != i.Image {
		return drift
	}
	x := CheckInput{Kind: kind, Project: b.Project, Plan: r.Digest, Image: t.Image, Config: r.Plan.Config}
	var obj api.Object
	switch kind {
	case "model":
		if v.Result == nil || v.Restore != nil || v.Reference != "" || !reflect.DeepEqual(v.Result.Receipt, r) {
			return drift
		}
		obj = v.Result.Manifest
		if !obj.Valid(r.OutputPrefix(v.Result.Ordinal)) || r.Plan.Qualification() {
			return drift
		}
		x.Format = t.ModelFormat
	case "restore":
		if v.Result != nil || v.Restore == nil || !r.Plan.Qualification() || v.Restore.Ordinal != 1 || v.Restore.Step < 1 || v.Restore.Step+1 != t.Next || !hashPattern.MatchString(v.Reference) {
			return drift
		}
		obj = v.Restore.Manifest
		if !obj.Valid(r.CheckpointPrefix(1)) || obj.Role != "checkpoint" {
			return drift
		}
		x.Format = t.Format
		x.Step = v.Restore.Step
	default:
		return drift
	}
	if obj.Bytes > 8<<20 {
		return drift
	}
	reader, err := i.Store.OpenVersion(ctx, obj.Key, obj.Version)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(reader, obj.Bytes+1))
	if err = errors.Join(err, reader.Close()); err != nil {
		return err
	}
	var m api.Manifest
	if int64(len(data)) != obj.Bytes || api.Sum(data) != obj.SHA256 || api.Decode(data, &m) != nil {
		return drift
	}
	if kind == "model" {
		if v.Result.Check(data) != nil {
			return drift
		}
	} else {
		prefix := fmt.Sprintf("%s%d/", r.CheckpointPrefix(1), x.Step)
		if !r.Provenance(m) || m.Parent != "" || m.Ordinal != 1 || m.Format != t.Format || m.Step != x.Step || m.Next != t.Next || obj.Key != prefix+"manifest.json" || api.Inventory(m.Parts, t.State, prefix) != nil {
			return drift
		}
	}
	dir, err := os.MkdirTemp("", "jaws-inspect-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for n, o := range m.Parts {
		f, err := stageObject(ctx, i.Store, o, dir, fmt.Sprintf("part-%06d", n))
		if err != nil {
			return err
		}
		x.Files = append(x.Files, f)
	}
	out, err := i.run(ctx, dir, x)
	if err != nil {
		return err
	}
	if !out.Loaded || !out.Compatible || out.Rejected {
		return drift
	}
	if kind == "restore" {
		if out.Next != t.Next || out.Reference != v.Reference || len(x.Files) == 0 {
			return drift
		}
		// Identical descriptor, deliberately absent first state part. Only
		// an explicit rejection counts. A checker crash or timeout is inconclusive.
		if err = os.Remove(filepath.Join(dir, x.Files[0].Name)); err != nil {
			return err
		}
		negative, err := i.run(ctx, dir, x)
		if err != nil {
			return err
		}
		if !negative.rejection() {
			return drift
		}
	}
	return nil
}
