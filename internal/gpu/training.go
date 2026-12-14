package gpu

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Manifest fixes provenance at the trusted launcher. The trainer contributes
// only its state, format-specific checks and cursor.
func (s Supervisor) Manifest(candidate bool) (api.Manifest, error) {
	r, a := s.receipt, s.attempt
	if r.ID == "" || candidate && r.Plan.Qualification() {
		return api.Manifest{}, errors.New("no candidate grant")
	}
	format := r.Plan.Binding.Trainer.Format
	if candidate {
		format = r.Plan.Binding.Trainer.ModelFormat
	}
	m := api.Manifest{Scope: r.Scope(), Ordinal: a.Ordinal, Format: format, Plan: r.Digest,
		Image: r.Plan.Binding.Trainer.Image, Config: r.Plan.EffectiveHash, Dataset: api.Hash(r.Plan.Manifest)}
	if a.Restore != nil {
		m.Parent = a.Restore.Manifest.SHA256
	}
	return m, nil
}

// Write is the only upload capability exposed to the trainer. No access to
// the bucket, launch inputs, issuer evidence or a predecessor's prefix.
func (s Supervisor) Write(role, key string, raw []byte, put func(bucket, role, key string, data []byte) api.Object) (api.Object, error) {
	var empty api.Object
	r, a := s.receipt, s.attempt
	output, recovery := r.OutputPrefix(a.Ordinal), r.CheckpointPrefix(a.Ordinal)
	t := r.Plan.Binding.Trainer
	relative := strings.TrimPrefix(key, recovery)
	folder, leaf, ok := strings.Cut(relative, "/")
	seq, err := strconv.ParseInt(folder, 10, 64)
	checkpoint := strings.HasPrefix(key, recovery) && ok && err == nil && seq > 0 && strconv.FormatInt(seq, 10) == folder &&
		leaf != "" && !strings.Contains(leaf, "/") &&
		(t.State[role] > 0 && leaf != "manifest.json" || role == "checkpoint" && leaf == "manifest.json")
	candidate := output != "" && strings.HasPrefix(key, output) &&
		(t.Results[role] > 0 && key != output+"manifest.json" || role == "model-manifest" && key == output+"manifest.json")
	if r.ID == "" || !api.Path(key) || !api.Label.MatchString(role) || !checkpoint && !candidate || len(raw) == 0 {
		return empty, errors.New("write outside workload grant")
	}
	if s.guard.Now == nil || s.guard.Journal == nil {
		return empty, errors.New("missing write guard")
	}
	now := s.guard.Now().Unix()
	if now < s.Started || now >= s.StopAt || s.guard.fenced(r, now) {
		return empty, errors.New("writer fenced")
	}
	// Consume the key across all processes before transport. A lost response
	// cannot authorize an overwrite. The object adapter must also enforce a
	// conditional create against writers outside this installation.
	if err := s.guard.Journal.Create("write/"+r.Plan.Binding.Bucket+"/"+key, []byte(api.Sum(raw))); err != nil {
		return empty, errors.New("write authorization unavailable or already used")
	}
	// Never start the upload if the conditional write consumed the remaining interval.
	if s.guard.fenced(r, s.guard.Now().Unix()) || s.guard.Now().Unix() >= s.StopAt || s.guard.Now().Unix() < now {
		return empty, errors.New("write revoked before transport")
	}
	o := put(r.Plan.Binding.Bucket, role, key, raw)
	if !o.Valid(key) || o.Key != key || o.Role != role || o.SHA256 != api.Sum(raw) || o.Bytes != int64(len(raw)) {
		return empty, errors.New("unverified upload")
	}
	return o, nil
}

// Load restores into a fresh, uncommitted trainer state. The caller must
// discard that state on any error and validate its reported next update
// before allowing the first training step. Re-read the exact versions even
// after a successful preflight, including on a new host.
func (s Supervisor) Load(ctx context.Context, store Store, decode func(string, io.Reader) error) (int64, error) {
	r, cp := s.receipt, s.attempt.Restore
	if cp == nil {
		return 0, ErrIncomplete
	}
	prefix := fmt.Sprintf("%s%d/", r.CheckpointPrefix(cp.Ordinal), cp.Step)
	raw, err := readManifest(ctx, store, cp.Manifest, prefix)
	var data api.Manifest
	if err != nil || api.Decode(raw, &data) != nil || data.Ordinal != cp.Ordinal || !r.Provenance(data) || data.Step != cp.Step ||
		data.Next != cp.Step+1 || data.Format != r.Plan.Binding.Trainer.Format || cp.Manifest.Key != prefix+"manifest.json" ||
		api.Inventory(data.Parts, r.Plan.Binding.Trainer.State, prefix) != nil {
		return 0, ErrIncomplete
	}
	for _, part := range data.Parts {
		f, err := store.OpenVersion(ctx, part.Key, part.Version)
		if err != nil {
			return 0, err
		}
		h := sha256.New()
		stream := &io.LimitedReader{R: f, N: part.Bytes + 1}
		err = decode(part.Role, io.TeeReader(stream, h))
		if err = errors.Join(err, f.Close()); err != nil {
			return 0, err
		}
		if stream.N != 1 || fmt.Sprintf("sha256:%x", h.Sum(nil)) != part.SHA256 {
			return 0, ErrIncomplete
		}
	}
	return data.Next, nil
}
