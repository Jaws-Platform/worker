package gpuaws

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

// Transfer is the unprivileged client for the guard socket. It has no
// cloud dependency, can only read local regular files, and never retries.
func Transfer(ctx context.Context, inputs string, paths []string, header io.Reader, out io.Writer) error {
	var u Update
	data, err := io.ReadAll(io.LimitReader(header, 1<<20+1))
	if err != nil || len(data) > 1<<20 || api.Decode(data, &u) != nil || !filepath.IsAbs(inputs) || len(paths) != len(u.Parts) || len(paths) > 4096 {
		return badWork
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	for n, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPart {
			return badWork
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		files = append(files, f)
		actual, err := f.Stat()
		if err != nil || !os.SameFile(info, actual) {
			return badWork
		}
		h := sha256.New()
		size, err := io.Copy(h, io.LimitReader(f, maxPart+1))
		if err != nil || size != info.Size() {
			return badWork
		}
		p := &u.Parts[n]
		digest := fmt.Sprintf("sha256:%x", h.Sum(nil))
		if !api.Label.MatchString(p.Role) || p.Bytes != 0 && p.Bytes != size || p.SHA256 != "" && p.SHA256 != digest {
			return badWork
		}
		p.Bytes, p.SHA256 = size, digest
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	data = api.Bytes(u)
	if len(data) > 1<<20 {
		return badWork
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
	ack, err := io.ReadAll(io.LimitReader(conn, 64<<10))
	if err != nil || api.Decode(ack, &note) != nil || note.Kind != u.Kind || note.Step != u.Step || note.Restored != u.Restored || note.Reference != u.Reference || note.Negative != u.Negative || !hashPattern.MatchString(note.Correlation) || !api.Label.MatchString(note.Job) {
		return badWork
	}
	_, err = out.Write(ack)
	return err
}
