package gpuaws

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// The guard runs under its own workload identity, without a Worker client
// certificate, STS assumption, wake capability or permission to submit jobs.
func guardConfig(ctx context.Context, path string) (Installation, aws.Config, error) {
	var i Installation
	raw, err := os.ReadFile(path)
	if err != nil || api.Decode(raw, &i) != nil || i.validate() != nil || i.Origin != "" || i.CA != "" || i.Certificate != "" || i.Key != "" {
		return Installation{}, aws.Config{}, errors.New("invalid independent GPU guard configuration")
	}
	cfg, err := i.config(ctx)
	return i, cfg, err
}

func (i Installation) launcher(ctx context.Context, cfg aws.Config) Launcher {
	storage := s3.NewFromConfig(cfg)
	journal := GPUJournal{Context: ctx, Supervisor: true, Permits: GPUStore{Client: storage, Bucket: i.PermitBucket, Owner: i.Account}, Store: GPUStore{Client: storage, Bucket: i.JournalBucket, Owner: i.ToolingAccount}}
	guard := gpu.Workload{Journal: journal, Policy: i.policy, Root: i.Root, Now: time.Now}
	p := Provider{Project: i.Project, Account: i.Account, Region: i.Region, Queues: i.Queues, Batch: batch.NewFromConfig(cfg), Journal: journal,
		DatasetPrefix: i.DatasetPrefix, Dataset: GPUStore{Client: storage, Bucket: i.DatasetBucket, Owner: i.DatasetAccount}, Artifacts: GPUStore{Client: storage, Bucket: i.Bucket, Owner: i.Account}, Verifier: Verifier{Client: lambda.NewFromConfig(cfg), Function: i.Verifier}}
	return Launcher{Guard: guard, Provider: &p, Host: i.GuardHost}
}

// RunInstalledGuard reads only the protected host bootstrap environment.
// Both executables must stop the workload if their parent terminates.
func RunInstalledGuard() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return RunGuard(ctx, os.Getenv("JAWS_GPU_CONFIG"), os.Getenv("AWS_BATCH_JOB_ID"), os.Getenv("JAWS_GPU_CORRELATION"), os.Getenv("JAWS_GPU_INPUTS"))
}

// RunGuard releases one complete manifest in a fresh, supervisor-owned
// directory. The approved image's fixed entry point waits for this file.
// Guard credentials and the parent directory stay inaccessible for writes.
func RunGuard(ctx context.Context, path, id, key, dest string) error {
	if !filepath.IsAbs(dest) || !uuid.MatchString(id) || key == "" {
		return errors.New("missing GPU guard identity or inputs path")
	}
	i, cfg, err := guardConfig(ctx, path)
	if err != nil {
		return err
	}
	return i.launcher(ctx, cfg).Run(ctx, id, key, dest)
}

func releaseInputs(dest string, input api.Inputs, allowed func() bool) error {
	dir := filepath.Dir(dest)
	f, err := os.CreateTemp(dir, ".gpu-input-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(api.Bytes(input))
	if err == nil {
		// The protected parent has a dedicated trainer read group.
		err = f.Chmod(0440)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if !allowed() {
		return errors.New("GPU startup revoked")
	}
	return os.Link(f.Name(), dest)
}

// NewWatchdog consumes protected provider events or periodic inventory
// observations. A notification is a hint. It cannot supply a cutoff, change
// a job, mint a grant or select a replacement.
func NewWatchdog(ctx context.Context, path, project, region string) (Handler, error) {
	i, cfg, err := guardConfig(ctx, path)
	if err != nil || i.Project != project || i.Region != region {
		return nil, errors.New("invalid GPU watchdog installation")
	}
	return func(ctx context.Context, raw json.RawMessage) error {
		var hint struct {
			JobID string `json:"job_id"`
			Scan  bool   `json:"scan"`
		}
		if len(raw) > 4096 || api.Decode(raw, &hint) != nil || hint.Scan && hint.JobID != "" || !hint.Scan && !uuid.MatchString(hint.JobID) {
			return errors.New("invalid Batch job hint")
		}
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if hint.Scan {
			return i.launcher(ctx, cfg).Scan(ctx)
		}
		return i.launcher(ctx, cfg).Inspect(ctx, hint.JobID)
	}, nil
}

func (l Launcher) Inspect(ctx context.Context, id string) error {
	observedAt := l.Guard.Now().Unix()
	j, err := l.Provider.Describe(ctx, id)
	if err != nil {
		return err
	}
	switch j.State {
	case "queued", "starting", "running":
	default:
		return nil
	}
	permit, err := l.Provider.permit(j.Request.Correlation)
	if err != nil {
		return err
	}
	a, r := permit.Attempt, permit.Receipt
	now := l.Guard.Now().Unix()
	stop := now < a.Created || now >= a.Cutoff-r.Plan.Binding.Margin || !api.DispatchAllowed(l.Guard.Journal, l.Guard.Root, r.Plan.Binding, now)
	if !stop {
		_, err = l.Guard.Journal.Read(api.CancelKey(r.ID))
		stop = !errors.Is(err, os.ErrNotExist)
	}
	if j.State == "running" {
		// A healthy host without a matching guard startup is also unsafe.
		if l.Provider.Queues[j.Request.Profile.Queue].missingGuard(j, observedAt) {
			stop = true
		}
		stop = stop || j.Started == 0 || j.Started > now || now-j.Started >= a.Timeout || j.LoadFailed || j.Contradictory
	} else {
		stop = stop || a.Cutoff-now-r.Plan.Binding.Margin < r.Plan.Binding.Minimum
	}
	if stop {
		return l.Provider.Stop(ctx, id, j.State != "queued")
	}
	return nil
}

// Scan is a bounded periodic backstop for missing job events. It can
// inspect only queues from this installation, with no send permission.
func (l Launcher) Scan(ctx context.Context) error {
	seen := map[string]bool{}
	var errs []error
	for q := range l.Provider.Queues {
		for _, state := range []types.JobStatus{"RUNNING", "STARTING", "RUNNABLE", "PENDING", "SUBMITTED"} {
			in := &batch.ListJobsInput{JobQueue: aws.String(l.Provider.arn("job-queue/" + q)), JobStatus: state, MaxResults: aws.Int32(100)}
			pages := batch.NewListJobsPaginator(l.Provider.Batch, in)
			for n := 0; pages.HasMorePages(); n++ {
				if n >= 100 || ctx.Err() != nil {
					return errors.New("watchdog scan incomplete")
				}
				page, err := pages.NextPage(ctx)
				if err != nil {
					errs = append(errs, err)
					break
				}
				for _, entry := range page.JobSummaryList {
					id := aws.ToString(entry.JobId)
					if seen[id] {
						continue
					}
					seen[id] = true
					if err = l.Inspect(ctx, id); err != nil {
						errs = append(errs, err)
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}
