package gpuaws

import (
	"context"
	"errors"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
)

// Launcher is for the independent, trusted workload supervisor only. Build it
// with a separate, stop-only Batch identity and attempt-scoped storage. Never
// pass these clients, the permit or AWS credentials to a trainer.
type Launcher struct {
	Host     string // Installed by protected local bootstrap, never a task hint.
	Guard    gpu.Workload
	Provider *Provider
}

// Start authenticates Batch's actual running job before releasing inputs.
// Batch RUNNING begins before trainer startup and counts against the budget.
func (l Launcher) Start(ctx context.Context, id, correlation string) (api.Inputs, gpu.Supervisor, error) {
	j, err := l.Provider.Describe(ctx, id)
	if l.Provider.assignment != nil && errors.Is(err, drift) {
		return api.Inputs{}, gpu.Supervisor{}, drift
	}
	if err == nil && j.Request.Correlation == correlation && j.State == "running" && j.Host == "" {
		return api.Inputs{}, gpu.Supervisor{}, gpu.ErrVerifierUnavailable
	}
	if err != nil || j.Request.Correlation != correlation || j.State != "running" || j.Host == "" || j.Contradictory || j.LoadFailed {
		return api.Inputs{}, gpu.Supervisor{}, errors.New("unverified workload startup")
	}
	if !l.localHost(j) {
		return api.Inputs{}, gpu.Supervisor{}, drift
	}
	placement := l.Provider.Queues[j.Request.Profile.Queue]
	if placement.startupExpired(j.Started, l.Guard.Now().Unix()) {
		return api.Inputs{}, gpu.Supervisor{}, drift
	}
	j.State = "starting"
	inputs, timer, err := l.Guard.Start(ctx, l.Provider, j)
	// Slow storage might have crossed the boundary during the one-use write.
	// Never return inputs in that case. Run will recheck ownership and stop.
	if err == nil && placement.startupExpired(j.Started, l.Guard.Now().Unix()) {
		return api.Inputs{}, gpu.Supervisor{}, drift
	}
	return inputs, timer, err
}

// Upload uses the supervisor's one-use capability as well as S3 conditional
// creation. The trainer can reference a part only after both have succeeded.
func (s GPUStore) Upload(ctx context.Context, guard gpu.Supervisor, role, key string, raw []byte) (api.Object, error) {
	return guard.Write(role, key, raw, func(bucket, role, key string, data []byte) api.Object {
		if s.Bucket != bucket {
			return api.Object{}
		}
		obj, err := s.Put(ctx, role, key, data)
		if err != nil {
			return api.Object{}
		}
		return obj
	})
}

// Watch uses monotonic time in addition to the absolute deadline and cutoff.
// Loss of the local parent is a stop request. A separate infrastructure
// watchdog must cover loss of the host or of this process.
func (l Launcher) Watch(ctx context.Context, s gpu.Supervisor) error {
	if s.ID == "" || s.StopAt <= s.Started {
		return errors.New("invalid workload timer")
	}
	base := time.Now()
	age := l.Guard.Now().Unix() - s.Started
	// Bound the entire fence read by the remaining monotonic interval.
	limit, cancel := context.WithDeadline(ctx, base.Add(time.Duration(s.StopAt-s.Started-age)*time.Second))
	defer cancel()
	w := l.Guard
	j, ok := w.Journal.(GPUJournal)
	j.Context = limit
	w.Journal = j
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	terminal := make(chan struct{})
	go l.awaitTerminal(limit, s.ID, terminal)
	for {
		stop := !ok || limit.Err() != nil
		if !stop {
			err := s.Tick(w, age+int64(time.Since(base)/time.Second), func(string) error { stop = true; return nil })
			stop = stop || err != nil
		}
		if stop || limit.Err() != nil {
			shutdown, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer done()
			return l.Provider.Stop(shutdown, s.ID, true)
		}
		select {
		case <-terminal:
			return nil
		case <-ticker.C:
		case <-limit.Done():
		}
	}
}

// The guard lives outside the job. Its normal exit follows the bound Batch
// job reaching terminal state. A trainer disconnect never releases the slot.
// Poll separately so a slow Describe cannot delay a required stop.
func (l Launcher) awaitTerminal(ctx context.Context, id string, done chan<- struct{}) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			out, err := l.Provider.Batch.DescribeJobs(ctx, &batch.DescribeJobsInput{Jobs: []string{id}})
			if err != nil || len(out.Jobs) != 1 {
				continue
			}
			d := out.Jobs[0]
			if aws.ToString(d.JobId) == id && aws.ToString(d.JobArn) == l.Provider.arn("job/"+id) && (d.Status == "SUCCEEDED" || d.Status == "FAILED") && aws.ToInt64(d.StoppedAt) > 0 {
				close(done)
				return
			}
		}
	}
}
