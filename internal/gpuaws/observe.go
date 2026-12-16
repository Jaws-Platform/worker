package gpuaws

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
)

// Verifier is an independently administered, version-qualified function.
// Use synchronous authenticated Invoke. Never infer provider loss, clean
// shutdown or a successful load from trainer output or Batch reason text.
type Verifier struct {
	Client   *lambda.Client
	Function string
}

type EvidenceRequest struct {
	Action, Project, Digest string
	Payload                 []byte
}

type EvidenceReply struct {
	Action, Project, Digest string
	Verified                bool
	Observation             *Observation
	Pass                    *api.Pass
}

type Observation struct {
	Restoring                                                                              bool
	Host, Reason, LossHost, Reference, Restored                                            string
	Drained, WriterFenced, Contradictory, Negative, CleanScratch, LoadFailed, NeverStarted bool
	LossAt, Progress, FirstStep                                                            int64
	Checkpoints                                                                            []api.Object
	Model                                                                                  *api.Object
}

type ObservedJob struct {
	ID, Status, ContainerInstance, Task string
	Request                             api.Request
	StartedMS, StoppedMS                int64
}

func (v Verifier) check(ctx context.Context, action, project string, body any) (EvidenceReply, error) {
	var reply EvidenceReply
	_, version, ok := strings.Cut(v.Function, ":function:")
	_, version, numbered := strings.Cut(version, ":")
	if !ok || !numbered || !positive.MatchString(version) || v.Client == nil {
		return reply, errors.New("unbound verifier")
	}
	raw := api.Bytes(body)
	request := EvidenceRequest{action, project, api.Sum(raw), raw}
	payload := api.Bytes(request)
	if len(payload) > 6<<20 {
		return reply, errors.New("verification envelope too large")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := v.Client.Invoke(ctx, &lambda.InvokeInput{FunctionName: &v.Function, Payload: payload}, func(o *lambda.Options) { o.Retryer = aws.NopRetryer{} })
	if err != nil {
		return reply, gpu.ErrVerifierUnavailable
	}
	if out.StatusCode != 200 || out.FunctionError != nil || aws.ToString(out.ExecutedVersion) != version ||
		api.Decode(out.Payload, &reply) != nil || reply.Action != action || reply.Project != project || reply.Digest != request.Digest {
		return EvidenceReply{}, gpu.ErrVerifierUnavailable
	}
	if !reply.Verified ||
		(action == "observe") != (reply.Observation != nil) || (action == "attest") != (reply.Pass != nil) {
		return EvidenceReply{}, drift
	}
	return reply, nil
}

func (p *Provider) LoadCheck(ctx context.Context, result api.Result) error {
	_, err := p.Verifier.check(ctx, "load", p.Project, result)
	return err
}

type AttestationRequest struct {
	Receipt api.Receipt
	Attempt api.Attempt
	Job     gpu.Job
}

func (p *Provider) Attest(ctx context.Context, r api.Receipt, a api.Attempt, j gpu.Job) (api.Pass, error) {
	reply, err := p.Verifier.check(ctx, "attest", p.Project, AttestationRequest{r, a, j})
	if err != nil {
		return api.Pass{}, err
	}
	return *reply.Pass, nil
}

func (p *Provider) Find(ctx context.Context, r api.Request, token string) ([]gpu.Job, string, error) {
	if !p.bound(r) {
		return nil, "", drift
	}
	in := &batch.ListJobsInput{JobQueue: aws.String(p.arn("job-queue/" + r.Profile.Queue)), MaxResults: aws.Int32(100),
		Filters: []types.KeyValuesPair{{Name: aws.String("JOB_NAME"), Values: []string{r.Name}}}}
	if token != "" {
		in.NextToken = &token
	}
	page, err := p.Batch.ListJobs(ctx, in)
	if err != nil {
		return nil, "", err
	}
	var jobs []gpu.Job
	for _, item := range page.JobSummaryList {
		// AWS name matching is case-insensitive. Only exact names qualify.
		if aws.ToString(item.JobName) != r.Name {
			return nil, "", drift
		}
		j, err := p.Describe(ctx, aws.ToString(item.JobId))
		if err != nil {
			return nil, "", err
		}
		if !reflect.DeepEqual(j.Request, r) {
			return nil, "", drift
		}
		jobs = append(jobs, j)
	}
	return jobs, aws.ToString(page.NextToken), nil
}

func (p *Provider) Describe(ctx context.Context, id string) (gpu.Job, error) {
	if !api.Label.MatchString(id) {
		return gpu.Job{}, drift
	}
	out, err := p.Batch.DescribeJobs(ctx, &batch.DescribeJobsInput{Jobs: []string{id}})
	if err != nil {
		return gpu.Job{}, err
	}
	if len(out.Jobs) != 1 || aws.ToString(out.Jobs[0].JobId) != id {
		return gpu.Job{}, drift
	}
	return p.observed(ctx, out.Jobs[0])
}

func (p *Provider) observed(ctx context.Context, d types.JobDetail) (gpu.Job, error) {
	var zero gpu.Job
	permit, err := p.permit(d.Tags["jaws-correlation"])
	if err != nil {
		return zero, err
	}
	r := permit.Receipt.Launch(permit.Attempt)
	a := r.Profile
	id := aws.ToString(d.JobId)
	c := d.Container
	if aws.ToString(d.JobArn) != p.arn("job/"+id) || aws.ToString(d.JobName) != r.Name ||
		aws.ToString(d.JobQueue) != p.arn("job-queue/"+a.Queue) || aws.ToString(d.JobDefinition) != p.arn("job-definition/"+a.Definition) ||
		!once(d.RetryStrategy) || len(d.Attempts) > 1 || d.ArrayProperties != nil || d.NodeProperties != nil || d.NodeDetails != nil ||
		len(d.DependsOn)+len(d.Parameters) != 0 || d.EcsProperties != nil || d.EksProperties != nil ||
		!slices.Equal(d.PlatformCapabilities, []types.PlatformCapability{"EC2"}) ||
		d.Timeout == nil || int64(aws.ToInt32(d.Timeout.AttemptDurationSeconds)) != r.Attempt.Timeout ||
		c == nil || !resources(a, c.ResourceRequirements) || aws.ToString(c.JobRoleArn) != p.role(a.Role) || aws.ToString(c.ExecutionRoleArn) != p.role(p.Queues[a.Queue].PullRole) ||
		aws.ToString(c.Image) != p.image(r) || aws.ToBool(c.Privileged) || aws.ToBool(c.EnableExecuteCommand) ||
		!p.Queues[a.Queue].acceptsMounts(c.Volumes, c.MountPoints, c.User) || len(c.Command)+len(c.Secrets) != 0 || c.LinuxParameters != nil ||
		len(c.Environment) != 1 || aws.ToString(c.Environment[0].Name) != "JAWS_GPU_CORRELATION" || aws.ToString(c.Environment[0].Value) != r.Correlation ||
		!reflect.DeepEqual(d.Tags, tags(r, permit.Staged)) {
		return zero, drift
	}

	j := gpu.Job{ID: id, Request: r, Input: permit.Staged}
	start, end := aws.ToInt64(d.StartedAt), aws.ToInt64(d.StoppedAt)
	if start < 0 || end < 0 || end != 0 && end < start {
		return zero, drift
	}
	switch d.Status {
	case "SUBMITTED", "PENDING", "RUNNABLE", "STARTING":
		if start != 0 || end != 0 {
			return zero, drift
		}
		j.State = "queued"
		if d.Status == "STARTING" {
			j.State = "starting"
		}
		return j, nil
	case "RUNNING":
		if start == 0 || end != 0 {
			return zero, drift
		}
		j.State = "running"
	case "SUCCEEDED", "FAILED":
		if end == 0 || start == 0 && d.Status == "SUCCEEDED" {
			return zero, drift
		}
		j.State = strings.ToLower(string(d.Status))
		if aws.ToBool(d.IsCancelled) || aws.ToBool(d.IsTerminated) {
			j.State = "stopped"
		}
	default:
		return zero, drift
	}
	// Floor the start, then ceil the interval exactly once, including partial seconds.
	j.Started = start / 1000
	if end != 0 {
		j.Stopped = j.Started + (end-start)/1000
		if (end-start)%1000 != 0 {
			j.Stopped++
		}
	}
	obs := ObservedJob{id, string(d.Status), aws.ToString(c.ContainerInstanceArn), aws.ToString(c.TaskArn), r, start, end}
	if start > 0 && (obs.ContainerInstance == "" || obs.Task == "") {
		return zero, drift
	}
	if p.assignment != nil && !p.assignment.matches(obs) {
		return zero, drift
	}
	var x *Observation
	if p.measure != nil {
		x, err = p.measure(ctx, obs)
	} else {
		var answer EvidenceReply
		answer, err = p.Verifier.check(ctx, "observe", p.Project, obs)
		x = answer.Observation
	}
	if err != nil && j.State == "running" && p.measure == nil {
		return j, nil
	}
	if err != nil {
		return zero, err
	}
	if x == nil {
		return zero, drift
	}
	if x.NeverStarted && start != 0 || start > 0 && x.Host == "" || end == 0 && (x.WriterFenced || x.Drained) {
		return zero, drift
	}
	j.Host, j.Reason, j.LossHost, j.LossAt = x.Host, x.Reason, x.LossHost, x.LossAt
	j.Drained, j.WriterFenced, j.Contradictory, j.NeverStarted = x.Drained, x.WriterFenced, x.Contradictory, x.NeverStarted
	j.Negative, j.CleanScratch, j.LoadFailed = x.Negative, x.CleanScratch, x.LoadFailed
	j.Reference, j.Restored, j.FirstStep, j.Progress = x.Reference, x.Restored, x.FirstStep, x.Progress
	j.Model, j.Checkpoints = x.Model, x.Checkpoints
	j.Restoring = x.Restoring
	if j.Restoring && !j.RestorePending() {
		// Contradictory loading evidence cannot become success or a retry.
		j.LoadFailed, j.Contradictory = true, true
	}
	return j, nil
}
