// Package gputransfer is the trainer side of the local guard protocol.
// It has no dependency on privileged Worker or cloud SDK code.
package gputransfer

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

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

const MaxPart = 128 << 20

var ErrInvalid = errors.New("invalid workload transfer")
var hashPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

// Transfer is the unprivileged client for the guard socket. It has no
// cloud dependency, can only read local regular files, and never retries.
func Transfer(ctx context.Context, inputs string, paths []string, header io.Reader, out io.Writer) error {
	return transfer(ctx, inputs, paths, header, out, "", "")
}

// TransferForJob binds the acknowledgement to the Batch task and attempt.
// The caller must abandon the attempt on any error, including a lost reply.
func TransferForJob(ctx context.Context, inputs string, paths []string, header io.Reader, out io.Writer, job, correlation string) error {
	if !api.Label.MatchString(job) || !hashPattern.MatchString(correlation) {
		return ErrInvalid
	}
	return transfer(ctx, inputs, paths, header, out, job, correlation)
}

func transfer(ctx context.Context, inputs string, paths []string, header io.Reader, out io.Writer, job, correlation string) error {
	var staged api.Inputs
	if job != "" {
		if !filepath.IsAbs(inputs) || filepath.Clean(inputs) != inputs {
			return ErrInvalid
		}
		f, err := openPart(inputs)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(f, 8<<20+1))
		if errors.Join(err, f.Close()) != nil || api.Decode(b, &staged) != nil {
			return ErrInvalid
		}
	}
	var u Update
	data, err := io.ReadAll(io.LimitReader(header, 1<<20+1))
	if err != nil || len(data) > 1<<20 || api.Decode(data, &u) != nil || !filepath.IsAbs(inputs) || len(paths) != len(u.Parts) || len(paths) > 4096 {
		return ErrInvalid
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	for n, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxPart {
			return ErrInvalid
		}
		f, err := openPart(path)
		if err != nil {
			return err
		}
		files = append(files, f)
		actual, err := f.Stat()
		if err != nil || !os.SameFile(info, actual) {
			return ErrInvalid
		}
		h := sha256.New()
		size, err := io.Copy(h, io.LimitReader(f, MaxPart+1))
		if err != nil || size != info.Size() {
			return ErrInvalid
		}
		p := &u.Parts[n]
		digest := fmt.Sprintf("sha256:%x", h.Sum(nil))
		if !api.Label.MatchString(p.Role) || p.Bytes != 0 && p.Bytes != size || p.SHA256 != "" && p.SHA256 != digest {
			return ErrInvalid
		}
		p.Bytes, p.SHA256 = size, digest
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	data = api.Bytes(u)
	if len(data) > 1<<20 {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(filepath.Dir(inputs), "commit.sock"))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = binary.Write(conn, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	if _, err = conn.Write(data); err != nil {
		return err
	}
	for n, f := range files {
		if _, err = io.CopyN(conn, f, u.Parts[n].Bytes); err != nil {
			return err
		}
	}
	var note Notice
	ack, err := io.ReadAll(io.LimitReader(conn, 64<<10+1))
	if err != nil || len(ack) > 64<<10 || api.Decode(ack, &note) != nil || note.Kind != u.Kind || note.Step != u.Step || note.Restored != u.Restored || note.Reference != u.Reference || note.Negative != u.Negative || !hashPattern.MatchString(note.Correlation) || !api.Label.MatchString(note.Job) {
		return ErrInvalid
	}
	if job != "" && (note.Job != job || note.Correlation != correlation || !note.matches(staged)) {
		return ErrInvalid
	}
	n, err := out.Write(ack)
	if err == nil && n != len(ack) {
		return io.ErrShortWrite
	}
	return err
}

// Never follow a substituted symlink or wait on a pipe instead of a file.
func openPart(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, ErrInvalid
	}
	return f, nil
}

// Bind the durable notice to the frozen attempt. Restore consumes an existing
// version, whereas a checkpoint or model must acknowledge a new manifest.
func (n Notice) matches(x api.Inputs) bool {
	switch n.Kind {
	case "restore":
		cp := x.Restore
		return cp != nil && cp.Manifest.Valid("") && cp.Manifest.Role == "checkpoint" && n.Object == (api.Object{}) &&
			n.Step == cp.Step+1 && n.Restored == cp.Manifest.SHA256 && hashPattern.MatchString(n.Reference)
	case "checkpoint":
		return n.Step > 0 && n.Step < 1<<62 && n.Restored == "" && !n.Negative && hashPattern.MatchString(n.Reference) &&
			x.Recovery != "" && n.Object.Valid(x.Recovery) && n.Object.Role == "checkpoint" &&
			n.Object.Key == fmt.Sprintf("%s%d/manifest.json", x.Recovery, n.Step)
	case "model":
		return n.Step == 0 && n.Restored == "" && !n.Negative && n.Reference == "" && x.Output != "" &&
			n.Object.Valid(x.Output) && n.Object.Role == "model-manifest" && n.Object.Key == x.Output+"manifest.json"
	}
	return false
}
