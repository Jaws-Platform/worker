package gpuaws

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
)

// This is an installation choice, never a submission parameter. Only a
// dedicated, one-use EC2 host can offer this channel. The observer separately
// attests exclusive use before the guard releases anything to the trainer.
const (
	guardStartupWindow = 25 * time.Second
	isolatedHost       = "isolated-host-v1"
	channelRoot        = "/run/jaws-gpu"
	channelName        = "jaws-guard"
	channelGroup       = 65532
	trainerUser        = "65532:65532"
)

// The window starts at provider RUNNING, not when a delayed event arrives.
func (p Placement) startupExpired(started, now int64) bool {
	return p.GuardChannel == isolatedHost && now-started >= int64(guardStartupWindow/time.Second)
}

// CleanScratch is only attested after matching the one-use startup record.
// Host identity alone is available earlier so the guard can authenticate.
func (p Placement) missingGuard(j gpu.Job, now int64) bool {
	return p.startupExpired(j.Started, now) && (j.Host == "" || !j.CleanScratch)
}

// Slot zero is a supervisor-only acknowledgement. Artifact notices start
// at one. The initial start record alone precedes staging and socket setup.
type channelReceipt struct {
	Job, Host, Correlation, Inputs string
	Started, Released              int64
}

func (v channelReceipt) matches(p Placement, id, host string, r api.Request, started, now int64) bool {
	return v.Job == id && v.Host == host && v.Correlation == r.Correlation && v.Inputs == r.Inputs &&
		v.Started == started && v.Released >= started && v.Released <= now && !p.startupExpired(started, v.Released)
}

func (s *Session) acknowledgeChannel(ctx context.Context) error {
	l := s.launcher
	r := s.permit.Receipt.Launch(s.permit.Attempt)
	stamp := channelReceipt{Job: s.Timer.ID, Host: l.Host, Correlation: r.Correlation, Inputs: r.Inputs, Started: s.Timer.Started, Released: l.Guard.Now().Unix()}
	placement := l.Provider.Queues[r.Profile.Queue]
	journal, ok := l.Guard.Journal.(GPUJournal)
	if !ok || !journal.Supervisor || placement.GuardChannel != isolatedHost || ctx.Err() != nil || stamp.Released < stamp.Started || placement.startupExpired(stamp.Started, stamp.Released) {
		return badWork
	}
	journal.Context = ctx
	if err := journal.Create(noticeKey(r.Correlation, 0), api.Bytes(stamp)); err != nil {
		return err
	}
	if ctx.Err() != nil || placement.startupExpired(stamp.Started, l.Guard.Now().Unix()) {
		return badWork
	}
	return nil
}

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
	return err == nil && read.Err() == nil && s.launcher.localHost(observed) && verifiedProcess(observed, s.Timer, r.Correlation)
}

func verifiedProcess(j gpu.Job, s gpu.Supervisor, correlation string) bool {
	return j.State == "running" && j.ID == s.ID && j.Request.Operation == s.Operation &&
		j.Request.Correlation == correlation && j.Started == s.Started && j.Host != "" &&
		j.CleanScratch && !j.LoadFailed && !j.Contradictory && !j.Drained && !j.WriterFenced
}

func (l Launcher) localHost(j gpu.Job) bool {
	p, ok := l.Provider.Queues[j.Request.Profile.Queue]
	if !ok || !p.validChannel() {
		return false
	}
	if p.GuardChannel == "" {
		return true
	}
	return instanceID.MatchString(l.Host) && j.Host == l.Host
}

// Keep checking even during long periods without a transfer. The cutoff
// and cancellation timer run separately and never wait for the verifier.
func (l Launcher) monitorHost(ctx context.Context, s gpu.Supervisor, key string, revoke context.CancelFunc) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			read, cancel := context.WithTimeout(ctx, 8*time.Second)
			j, err := l.Provider.Describe(read, s.ID)
			valid := err == nil && read.Err() == nil
			cancel()
			if valid && j.ID == s.ID && j.Request.Correlation == key && j.Stopped > 0 && (j.State == "stopped" || j.State == "failed" || j.State == "succeeded") {
				// The existing timer independently confirms terminal state.
				return
			}
			if !valid || !l.localHost(j) || !verifiedProcess(j, s, key) {
				revoke()
				return
			}
		}
	}
}
