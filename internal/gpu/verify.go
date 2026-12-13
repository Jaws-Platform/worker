// Package gpu verifies immutable training artifacts independently of trainer code.
package gpu

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Scope is derived from the admitted job, not from the trainer's manifest.
// Compatibility binds image, code, data versions, effective configuration,
// schema, checkpoint format, runtime and the restore protocol.
type Scope struct {
	Project, Campaign, Lineage, Compatibility string
}

type Part struct {
	Role, Key, Version, SHA256 string
	Bytes                      int64
}

// Manifest represents a parsed record. The caller must already have checked
// its exact committed object version, digest, writer and unique JSON keys.
type Manifest struct {
	Scope                    Scope
	Sequence                 uint64
	Attempt, Version, Digest string
	Parts                    []Part
}

// Inventory is supplied by a verified trainer descriptor and admission.
// Attempts contains only fenced writer identities for this campaign.
type Inventory struct {
	Scope    Scope
	Prefix   string
	Attempts []string
	Roles    map[string]int
	MaxBytes int64
}

// Store must be bound to one authorized bucket. A missing exact version returns
// fs.ErrNotExist. Permission, transport and consistency failures must not.
type Store interface {
	OpenVersion(ctx context.Context, key, version string) (io.ReadCloser, error)
}

var digest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var label = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var ErrIncomplete = errors.New("missing artifact version")
var ErrNoCheckpoint = errors.New("no complete compatible checkpoint")
var ErrConflict = errors.New("ambiguous checkpoint lineage")

func validKey(s string) bool {
	return fs.ValidPath(s) && s != "." && !strings.Contains(s, `\`) && !strings.ContainsFunc(s, unicode.IsControl)
}
func versioned(id string) bool {
	return strings.TrimSpace(id) != "" && id != "null" && !strings.ContainsFunc(id, unicode.IsControl)
}

// Verify streams the exact parts of a checkpoint or model without loading any
// tensors. Prefix must name the one permitted writer directory for this record.
func Verify(ctx context.Context, store Store, want Inventory, m Manifest) error {
	if want.Scope != m.Scope || !label.MatchString(m.Scope.Project) || !label.MatchString(m.Scope.Campaign) ||
		m.Scope.Lineage == "" || !digest.MatchString(m.Scope.Compatibility) || !label.MatchString(m.Attempt) ||
		!slices.Contains(want.Attempts, m.Attempt) || !digest.MatchString(m.Digest) || !versioned(m.Version) ||
		!validKey(want.Prefix) || len(want.Roles) == 0 || want.MaxBytes <= 0 {
		return errors.New("unverified artifact scope")
	}
	keys := map[string]bool{}
	counts := map[string]int{}
	remaining := want.MaxBytes
	for _, p := range m.Parts {
		if !validKey(p.Key) || !strings.HasPrefix(p.Key, want.Prefix+"/") || keys[p.Key] ||
			!versioned(p.Version) || !digest.MatchString(p.SHA256) || p.Bytes < 0 || p.Bytes > remaining || p.Bytes == math.MaxInt64 {
			return errors.New("invalid artifact part or size")
		}
		keys[p.Key] = true
		remaining -= p.Bytes
		counts[p.Role]++
		if counts[p.Role] > want.Roles[p.Role] {
			return errors.New("unexpected artifact role or count")
		}
	}
	for role, n := range want.Roles {
		if role == "" || n <= 0 {
			return errors.New("invalid trusted inventory")
		}
		if counts[role] != n {
			return ErrIncomplete
		}
	}
	for _, p := range m.Parts {
		if err := ctx.Err(); err != nil {
			return err
		}
		file, err := store.OpenVersion(ctx, p.Key, p.Version)
		if errors.Is(err, fs.ErrNotExist) {
			return ErrIncomplete
		}
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(file, p.Bytes+1))
		if err = errors.Join(err, file.Close()); err != nil {
			return err
		}
		if n != p.Bytes || fmt.Sprintf("sha256:%x", h.Sum(nil)) != p.SHA256 {
			return errors.New("artifact size or SHA-256 mismatch")
		}
	}
	return nil
}

// SelectCheckpoint considers only committed records in the reconciled
// inventory. Skip a known incompatibility or missing file. Pause on ambiguous
// lineage, a conflicting commit, corruption or an inconclusive storage read.
func SelectCheckpoint(ctx context.Context, store Store, want Inventory, records []Manifest) (Manifest, error) {
	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b Manifest) int { return cmp.Compare(b.Sequence, a.Sequence) })
	for i, m := range sorted {
		if m.Scope.Project != want.Scope.Project || m.Scope.Campaign != want.Scope.Campaign || m.Scope.Lineage != want.Scope.Lineage ||
			m.Sequence == 0 || !slices.Contains(want.Attempts, m.Attempt) || !label.MatchString(m.Attempt) ||
			!digest.MatchString(m.Digest) || !digest.MatchString(m.Scope.Compatibility) || !versioned(m.Version) {
			return Manifest{}, ErrConflict
		}
		if i > 0 && sorted[i-1].Sequence == m.Sequence {
			prev := sorted[i-1]
			if prev.Digest != m.Digest || prev.Attempt != m.Attempt || prev.Version != m.Version {
				return Manifest{}, ErrConflict
			}
		}
	}
	for _, m := range sorted {
		if m.Scope.Compatibility != want.Scope.Compatibility {
			continue
		}
		expected := want
		expected.Prefix = fmt.Sprintf("%s/%s/%s/%d", want.Prefix, want.Scope.Campaign, m.Attempt, m.Sequence)
		err := Verify(ctx, store, expected, m)
		if errors.Is(err, ErrIncomplete) {
			continue
		}
		if err != nil {
			return Manifest{}, err
		}
		return m, nil
	}
	return Manifest{}, ErrNoCheckpoint
}
