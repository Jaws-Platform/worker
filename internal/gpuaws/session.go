package gpuaws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
)

// LocalFile names only files created by the guard. Role and order come from
// the signed inventory. The project never supplies a filesystem or S3 path.
type LocalFile struct {
	Role, Name, SHA256 string
	Bytes              int64
}
type Staged struct {
	Data, State []LocalFile
	Next        int64
}
type Part struct {
	Role, SHA256 string
	Bytes        int64
}
type Update struct {
	Kind                string
	Step                int64
	Restored, Reference string
	Negative            bool
	Checks              map[string]bool
	Parts               []Part
}
type Notice struct {
	Job, Correlation, Kind, Reference, Restored string
	Step                                        int64
	Negative                                    bool
	Object                                      api.Object
}

const maxNotices = 1024
const maxPart = 128 << 20

var hashPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var badWork = errors.New("invalid workload transfer")

type Session struct {
	Input           api.Inputs
	Timer           gpu.Supervisor
	Files           Staged
	launcher        Launcher
	permit          gpu.Permit
	seq             int
	step            int64
	restored, final bool
}

func (s *Session) active() bool {
	now := s.launcher.Guard.Now().Unix()
	allowed := true
	err := s.Timer.Tick(s.launcher.Guard, now-s.Timer.Started, func(string) error { allowed = false; return nil })
	return err == nil && allowed && s.launcher.Guard.Now().Unix() < s.Timer.StopAt
}

// Materialize a fresh file and verify the stream independently of metadata.
func materialize(dir, base, role string, reader io.Reader) (LocalFile, error) {
	var f LocalFile
	if !api.Label.MatchString(role) {
		return f, badWork
	}
	out, err := os.OpenFile(filepath.Join(dir, base), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return f, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), reader)
	if err = errors.Join(err, out.Sync(), out.Chmod(0440), out.Close()); err != nil {
		return f, err
	}
	return LocalFile{role, base, fmt.Sprintf("sha256:%x", h.Sum(nil)), n}, nil
}
func stageObject(ctx context.Context, store gpu.Store, o api.Object, dir, name string) (LocalFile, error) {
	var f LocalFile
	if !o.Valid("") {
		return f, badWork
	}
	in, err := store.OpenVersion(ctx, o.Key, o.Version)
	if err != nil {
		return f, err
	}
	f, err = materialize(dir, name, o.Role, io.LimitReader(in, o.Bytes+1))
	if err = errors.Join(err, in.Close()); err != nil {
		return f, err
	}
	if f.Bytes != o.Bytes || f.SHA256 != o.SHA256 {
		return f, badWork
	}
	return f, nil
}

func (l Launcher) Prepare(ctx context.Context, id, key, dir string) (*Session, error) {
	// Refuse direct staging on a mounted channel before consuming the
	// one-use startup record needed by the long-lived socket supervisor.
	p, err := l.Provider.permit(key)
	if err != nil || l.Provider.Queues[p.Receipt.Plan.Profile.Queue].GuardChannel != "" {
		return nil, badWork
	}
	x, t, err := l.Start(ctx, id, key)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(p.Receipt.Inputs(p.Attempt), x) {
		return nil, badWork
	}
	s := &Session{Input: x, Timer: t, launcher: l, permit: p}
	if err = s.stage(ctx, dir); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Session) releaseAllowed(ctx context.Context) bool {
	l := s.launcher
	e, err := l.Guard.Policy(ctx)
	if err != nil || e.Verify(l.Guard.Root) != nil || !s.channelAllowed(ctx) || !s.active() || ctx.Err() != nil {
		return false
	}
	now := l.Guard.Now().Unix()
	_, err = e.Policy.Start(s.permit.Receipt, s.permit.Attempt, now)
	return err == nil && s.Timer.StopAt-now >= s.permit.Receipt.Plan.Binding.Minimum
}

func (s *Session) stage(ctx context.Context, dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	x, l := s.Input, s.launcher
	if x.Dataset != nil {
		if x.Manifest == nil || x.Manifest.SHA256 != api.Hash(x.Dataset) || api.Inventory(x.Dataset.Members, s.permit.Receipt.Plan.Binding.Trainer.Inputs, x.Dataset.Dataset+"/") != nil {
			return badWork
		}
		if _, err := stageObject(ctx, l.Provider, *x.Manifest, dir, "snapshot.json"); err != nil {
			return err
		}
		for i, o := range x.Dataset.Members {
			f, err := stageObject(ctx, l.Provider, o, dir, fmt.Sprintf("data-%06d", i))
			if err != nil {
				return err
			}
			s.Files.Data = append(s.Files.Data, f)
		}
	} else if !s.permit.Receipt.Plan.Qualification() {
		return badWork
	}
	if x.Restore != nil {
		next, err := s.Timer.Load(ctx, l.Provider.Artifacts, func(role string, r io.Reader) error {
			f, err := materialize(dir, fmt.Sprintf("state-%06d", len(s.Files.State)), role, r)
			if err == nil {
				s.Files.State = append(s.Files.State, f)
			}
			return err
		})
		if err != nil || gpu.ValidateRestore(x, x.Restore.Manifest, next) != nil {
			return badWork
		}
		s.Files.Next = next
		s.step = x.Restore.Step
	}
	if _, err := materialize(dir, "index.json", "index", bytes.NewReader(api.Bytes(s.Files))); err != nil {
		return err
	}
	if !s.releaseAllowed(ctx) {
		return badWork
	}
	return os.Chmod(dir, 0750)
}

func noticeKey(correlation string, n int) string { return "run/" + correlation + "/" + strconv.Itoa(n) }

// Each call consumes the complete next frame. Any error ends the session.
// A manifest is the last object created. Only a journalled manifest is discoverable.
func (s *Session) Commit(ctx context.Context, u Update, src io.Reader) (Notice, error) {
	var zero Notice
	if u.Kind != "model" && len(u.Checks) > 0 || s.final || s.seq >= maxNotices || !s.channelAllowed(ctx) || !s.active() || ctx.Err() != nil {
		return zero, badWork
	}
	s.final = true
	r, a := s.permit.Receipt, s.permit.Attempt
	t := r.Plan.Binding.Trainer
	key := r.Launch(a).Correlation
	note := Notice{Job: s.Timer.ID, Correlation: key, Kind: u.Kind, Reference: u.Reference, Restored: u.Restored, Step: u.Step, Negative: u.Negative}
	if u.Kind == "restore" {
		if s.restored || a.Restore == nil || len(u.Parts) != 0 || u.Restored != a.Restore.Manifest.SHA256 || gpu.ValidateRestore(s.Input, a.Restore.Manifest, u.Step) != nil || !hashPattern.MatchString(u.Reference) || (r.Plan.Qualification() && (!u.Negative || a.Reference != u.Reference)) {
			return zero, badWork
		}
		s.restored = true
	} else {
		model := u.Kind == "model"
		if !model && u.Kind != "checkpoint" || a.Restore != nil && !s.restored || u.Restored != "" || u.Negative || len(u.Parts) == 0 || len(u.Parts) > 4096 {
			return zero, badWork
		}
		m, err := s.Timer.Manifest(model)
		if err != nil {
			return zero, err
		}
		roles, prefix, kind := t.Results, s.Input.Output, "model-manifest"
		if model {
			if u.Step != 0 || u.Reference != "" || len(u.Checks) != 2 || !u.Checks["load"] || !u.Checks["compatibility"] {
				return zero, badWork
			}
			m.Checks = u.Checks
		} else {
			if u.Step <= s.step || u.Step >= 1<<62 || !hashPattern.MatchString(u.Reference) || r.Plan.Qualification() && (a.Ordinal != 1 || u.Step+1 != t.Next) {
				return zero, badWork
			}
			roles, prefix, kind = t.State, fmt.Sprintf("%s%d/", s.Input.Recovery, u.Step), "checkpoint"
			m.Step, m.Next = u.Step, u.Step+1
		}
		counts := map[string]int{}
		for _, part := range u.Parts {
			if !api.Label.MatchString(part.Role) || part.Bytes <= 0 || part.Bytes > maxPart || !hashPattern.MatchString(part.SHA256) {
				return zero, badWork
			}
			counts[part.Role]++
		}
		if !reflect.DeepEqual(counts, roles) {
			return zero, badWork
		}
		for i, part := range u.Parts {
			raw := make([]byte, int(part.Bytes))
			if _, err = io.ReadFull(src, raw); err != nil || api.Sum(raw) != part.SHA256 {
				return zero, badWork
			}
			name := prefix + fmt.Sprintf("part-%06d", i)
			obj, err := s.launcher.Provider.Artifacts.Upload(ctx, s.Timer, part.Role, name, raw)
			if err != nil {
				return zero, err
			}
			m.Parts = append(m.Parts, obj)
		}
		if api.Inventory(m.Parts, roles, prefix) != nil {
			return zero, badWork
		}
		note.Object, err = s.launcher.Provider.Artifacts.Upload(ctx, s.Timer, kind, prefix+"manifest.json", api.Bytes(m))
		if err != nil {
			return zero, err
		}
		if !model {
			s.step = u.Step
		}
	}
	if ctx.Err() != nil || !s.channelAllowed(ctx) || !s.active() {
		return zero, badWork
	}
	s.seq++
	if err := s.launcher.Guard.Journal.Create(noticeKey(key, s.seq), api.Bytes(note)); err != nil {
		return zero, err
	}
	s.final = u.Kind == "model" || r.Plan.Qualification()
	return note, nil
}
