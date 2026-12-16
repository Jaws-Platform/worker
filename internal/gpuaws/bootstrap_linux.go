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
	"strings"
	"syscall"

	api "github.com/Jaws-Platform/contract/gpu"
)

const (
	hostConfig = "/mnt/jaws"
	hostState  = "/var/lib/jaws-gpu"
	hostInbox  = "/run/jaws-host"
	guardUID   = 65531
)

func privateDir(path string, uid uint32, mode os.FileMode) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != mode {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uid
}

func hostFile(path string, uid uint32) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errHost
	}
	defer f.Close()
	info, err := f.Stat()
	mode := os.FileMode(0400)
	if filepath.Dir(path) == hostInbox {
		mode = 0444
	}
	if err != nil || info.Mode() != mode || info.Size() < 1 || info.Size() > 8<<20 {
		return nil, errHost
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || st.Nlink != 1 {
		return nil, errHost
	}
	b, err := io.ReadAll(io.LimitReader(f, 8<<20+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil, errHost
	}
	return b, nil
}

func (h host) pinnedPolicy(context.Context) (api.Enrollment, error) {
	raw, err := hostFile(hostConfig+"/enrollment", guardUID)
	if err != nil || api.Sum(raw) != h.pins.EnrollmentSHA {
		return api.Enrollment{}, errHost
	}
	return h.base.decodePolicy(raw)
}

// A successful fsync on tmpfs is not evidence of survival across a reboot.
// The owner must still verify the lifecycle of the actual backing volume.
func persistentState(path string) bool {
	var fs syscall.Statfs_t
	if syscall.Statfs(path, &fs) != nil || fs.Flags&1 != 0 {
		return false
	}
	const tmpfs = 0x01021994
	const ramfs = 0x858458f6
	return uint32(fs.Type) != tmpfs && uint32(fs.Type) != ramfs
}

func loadHost(_ context.Context) (host, error) {
	var h host
	var fs syscall.Statfs_t
	if os.Geteuid() != guardUID || os.Getegid() != channelGroup || !channelDirectory(channelRoot) ||
		!privateDir(hostState, guardUID, 0700) || !persistentState(hostState) || !privateDir(hostConfig, guardUID, 0700) || !privateDir(hostInbox, 0, 0755) ||
		syscall.Statfs(hostConfig, &fs) != nil || fs.Flags&1 == 0 {
		return h, errHost
	}
	list, err := os.ReadDir(hostConfig)
	if err != nil || len(list) != 3 {
		return h, errHost
	}
	pins, err := hostFile(hostConfig+"/host.json", guardUID)
	if err != nil || api.Decode(pins, &h.pins) != nil {
		return h, errHost
	}
	pin, err := hostFile(hostInbox+"/package-sha256", 0)
	if err != nil || strings.TrimSuffix(string(pin), "\n") != api.Sum(pins) {
		return h, errHost
	}
	raw, err := hostFile(hostConfig+"/guard.json", guardUID)
	if err != nil || api.Decode(raw, &h.base) != nil {
		return h, errHost
	}
	policy, err := hostFile(hostConfig+"/enrollment", guardUID)
	if err != nil {
		return h, errHost
	}
	id, err := hostFile(hostInbox+"/instance-id", 0)
	if err != nil {
		return h, errHost
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return h, errHost
	}
	h.id = hostIdentity{Instance: strings.TrimSuffix(string(id), "\n"), Boot: strings.TrimSpace(string(boot)), Package: api.Sum(pins)}
	if err = h.validate(raw, policy); err != nil {
		return h, err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return h, errHost
	}
	sum := sha256.New()
	_, err = io.Copy(sum, exe)
	if errors.Join(err, exe.Close()) != nil || fmt.Sprintf("sha256:%x", sum.Sum(nil)) != h.pins.GuardSHA {
		return h, errHost
	}
	return h, nil
}

// Never remove or overwrite a partial record. Any ambiguous claim consumes
// the machine. State must survive service and machine restarts.
func recordOnce(dir, name string, data []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return errHost
	}
	_, err = f.Write(data)
	if errors.Join(err, f.Sync(), f.Close()) != nil {
		return errHost
	}
	d, err := os.Open(dir)
	if err != nil {
		return errHost
	}
	return errors.Join(d.Sync(), d.Close())
}
func (h host) prepare() error {
	// ECS registration follows preparation. An existing assignment implies
	// incorrect boot ordering or an inbox carried over from another machine.
	if _, err := os.Lstat(hostInbox + "/assignment.json"); !errors.Is(err, os.ErrNotExist) {
		return errHost
	}
	files, err := os.ReadDir(hostState)
	if err != nil || len(files) != 0 {
		return errHost
	}
	return recordOnce(hostState, "prepared", api.Bytes(h.id))
}
func (h host) prepared() ([]byte, error) {
	files, err := os.ReadDir(hostState)
	if err != nil || len(files) != 1 {
		return nil, errHost
	}
	raw, err := hostFile(hostState+"/prepared", guardUID)
	if err != nil || !bytes.Equal(raw, api.Bytes(h.id)) {
		return nil, errHost
	}
	return hostFile(hostInbox+"/assignment.json", 0)
}
func (h host) claim(m Measurements) error {
	return recordOnce(hostState, "claimed", api.Bytes(struct {
		Host             hostIdentity
		Job, Correlation string
	}{h.id, m.Job, m.Correlation}))
}
func (h host) retire(m Measurements) error {
	return errors.Join(os.Chmod(channelRoot, 0700), recordOnce(hostState, "retire-required", api.Bytes(struct {
		Host hostIdentity
		Job  string
	}{h.id, m.Job})))
}
