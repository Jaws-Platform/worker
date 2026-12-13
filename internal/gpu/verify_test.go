package gpu

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
)

type memoryStore map[[2]string]string

func (s memoryStore) OpenVersion(_ context.Context, key, version string) (io.ReadCloser, error) {
	raw, ok := s[[2]string{key, version}]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if raw == "denied" {
		return nil, fs.ErrPermission
	}
	return io.NopCloser(strings.NewReader(raw)), nil
}
func hash(text string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(text))) }
func fixture() (Inventory, memoryStore, []Manifest) {
	inv := Inventory{Scope: Scope{"rook", "job1", "line", hash("frozen")}, Prefix: "checkpoints", Attempts: []string{"A"}, Roles: map[string]int{"optimizer": 1, "weights": 1}, MaxBytes: 128}
	store := memoryStore{}
	var records []Manifest
	for i := uint64(1); i <= 2; i++ {
		m := Manifest{Scope: inv.Scope, Sequence: i, Attempt: "A", Digest: hash(fmt.Sprint(i)), Version: "m1"}
		for _, role := range []string{"weights", "optimizer"} {
			key := fmt.Sprintf("checkpoints/job1/A/%d/%s", i, role)
			store[[2]string{key, "original"}] = role
			store[[2]string{key, "current"}] = "other"
			m.Parts = append(m.Parts, Part{role, key, "original", hash(role), int64(len(role))})
		}
		records = append(records, m)
	}
	return inv, store, records
}
func TestSelectCheckpoint(t *testing.T) {
	for _, name := range []string{"newest", "duplicate", "missing", "incompatible", "incomplete", "corrupt", "ambiguous", "denied", "cross project", "other attempt", "escaping", "unversioned", "duplicate part", "oversized", "none"} {
		t.Run(name, func(t *testing.T) {
			inv, store, records := fixture()
			m := &records[1]
			p := &m.Parts[0]
			key := [2]string{p.Key, p.Version}
			expect := uint64(0)
			switch name {
			case "newest":
				expect = 2
			case "duplicate":
				records = append(records, *m)
				expect = 2
			case "missing":
				delete(store, key)
				expect = 1
			case "incompatible":
				m.Scope.Compatibility = hash("previous schema")
				expect = 1
			case "incomplete":
				m.Parts = m.Parts[:1]
				expect = 1
			case "corrupt":
				store[key] = "changed"
			case "ambiguous":
				records[0].Sequence = 2
			case "denied":
				store[key] = "denied"
			case "cross project":
				m.Scope.Project = "other"
			case "other attempt":
				m.Attempt = "B"
			case "escaping":
				p.Key += "/../x"
			case "unversioned":
				p.Version = "null"
			case "duplicate part":
				m.Parts[1] = *p
			case "oversized":
				p.Bytes = 99999
			case "none":
				records = nil
			}
			got, err := SelectCheckpoint(t.Context(), store, inv, records)
			if expect == 0 && err == nil || expect != 0 && (err != nil || got.Sequence != expect) {
				t.Fatal(got, err)
			}
			if name == "denied" && !errors.Is(err, fs.ErrPermission) {
				t.Fatal(err)
			}
		})
	}
}
func TestModelParts(t *testing.T) {
	inv, store, records := fixture()
	inv.Prefix = "candidates/job1/A"
	inv.Roles = map[string]int{"model": 1, "provenance": 1}
	model := records[0]
	for i, role := range []string{"model", "provenance"} {
		p := &model.Parts[i]
		p.Role = role
		p.Key = inv.Prefix + "/" + role
		store[[2]string{p.Key, p.Version}] = []string{"weights", "optimizer"}[i]
	}
	if err := Verify(t.Context(), store, inv, model); err != nil {
		t.Fatal(err)
	}
	model.Parts[0].SHA256 = hash("unexpected")
	if err := Verify(t.Context(), store, inv, model); err == nil {
		t.Fatal("tampered result accepted")
	}
}
