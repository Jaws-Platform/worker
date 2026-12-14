package gpuaws

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
)

// This is an installation choice, never a submission parameter. Only a
// dedicated, one-use EC2 host can offer this channel. The observer separately
// attests exclusive use before the guard releases anything to the trainer.
const (
	isolatedHost = "isolated-host-v1"
	channelRoot  = "/run/jaws-gpu"
	channelName  = "jaws-guard"
	channelGroup = 65532
	trainerUser  = "65532:65532"
)

func (p Placement) validChannel() bool {
	return p.GuardChannel == "" || p.GuardChannel == isolatedHost
}

// Check the exact same shape on the numbered definition and the actual
// job. Reject even an extra read-only mount, a writable default, or an
// alternative storage backend on a volume with the expected name.
func (p Placement) acceptsMounts(volumes []types.Volume, mounts []types.MountPoint, user *string) bool {
	if p.GuardChannel == "" {
		return len(volumes) == 0 && len(mounts) == 0
	}
	if p.GuardChannel != isolatedHost || len(volumes) != 1 || len(mounts) != 1 || aws.ToString(user) != trainerUser {
		return false
	}
	v, m := volumes[0], mounts[0]
	return aws.ToString(v.Name) == channelName && v.Host != nil && aws.ToString(v.Host.SourcePath) == channelRoot &&
		v.EfsVolumeConfiguration == nil && v.S3filesVolumeConfiguration == nil &&
		aws.ToString(m.SourceVolume) == channelName && aws.ToString(m.ContainerPath) == channelRoot && aws.ToBool(m.ReadOnly)
}

// The host provisions this directory before the task starts. The setgid
// bit makes the guard-created staged directory, inputs and Unix socket
// inherit the trainer's dedicated read group. No task writes to the host.
func channelDirectory(root string) bool {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0750 || info.Mode()&os.ModeSetgid == 0 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || int(owner.Uid) == channelGroup || owner.Gid != channelGroup {
		return false
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return false
	}
	files, err := os.ReadDir(root)
	return err == nil && len(files) == 0
}

// A dedicated channel cannot rely on placement-time evidence alone. Require
// another independent observation before handing data to the task or
// committing its output. A timeout may leave orphaned parts, never a notice.
func (s *Session) channelAllowed(ctx context.Context) bool {
	p, ok := s.launcher.Provider.Queues[s.permit.Receipt.Plan.Profile.Queue]
	if !ok || !p.validChannel() {
		return false
	}
	if p.GuardChannel == "" {
		return true
	}
	r := s.permit.Receipt.Launch(s.permit.Attempt)
	read, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	observed, err := s.launcher.Provider.Describe(read, s.Timer.ID)
	return err == nil && read.Err() == nil && verifiedProcess(observed, s.Timer, r.Correlation)
}

func verifiedProcess(j gpu.Job, s gpu.Supervisor, correlation string) bool {
	return j.State == "running" && j.ID == s.ID && j.Request.Operation == s.Operation &&
		j.Request.Correlation == correlation && j.Started == s.Started && j.Host != "" &&
		j.CleanScratch && !j.LoadFailed && !j.Contradictory && !j.Drained && !j.WriterFenced
}
