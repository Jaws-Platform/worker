// Package gpuaws implements the bounded AWS actions of one enrolled GPU Worker.
package gpuaws

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
)

// Placement is installed independently of any client input. Each queue is
// pinned to the complete set of reviewed compute environments and templates.
type Placement struct {
	Repository, PullRole string
	Pools                map[string]Template
	GuardChannel         string `json:",omitempty"`
}
type Template struct {
	ID, Version, Runtime string
	DiskGiB              int
}

type Provider struct {
	Project, Account, Region string
	Queues                   map[string]Placement
	Batch                    *batch.Client
	Journal                  api.Journal
	Guard                    gpu.Workload
	WorkloadRole             string
	Artifacts, Dataset       GPUStore
	DatasetPrefix            string
	Verifier                 Verifier
	// Set only by the supervised boot path. No remote request can set this.
	assignment *Measurements
	// Only an independently built verifier uses this source during its own Batch read.
	measure func(context.Context, ObservedJob) (*Observation, error)
}

var _ gpu.Provider = (*Provider)(nil)
var drift = gpu.ErrProviderMismatch
var positive = regexp.MustCompile("^[1-9][0-9]*$")

func (p *Provider) arn(part string) string {
	return "arn:aws:batch:" + p.Region + ":" + p.Account + ":" + part
}
func (p *Provider) role(r string) string { return "arn:aws:iam::" + p.Account + ":role/" + r }
func (p *Provider) image(r api.Request) string {
	return p.Account + ".dkr.ecr." + p.Region + ".amazonaws.com/" + p.Queues[r.Profile.Queue].Repository + "@" + r.Profile.Image
}

func (p *Provider) OpenVersion(ctx context.Context, key, v string) (io.ReadCloser, error) {
	if strings.HasPrefix(key, p.DatasetPrefix+"/") {
		return p.Dataset.OpenVersion(ctx, key, v)
	}
	return p.Artifacts.OpenVersion(ctx, key, v)
}
func (p *Provider) PutInputs(ctx context.Context, key string, b []byte) (api.Object, error) {
	return p.Artifacts.Put(ctx, "launch", key, b)
}

func resources(a api.Profile, rs []types.ResourceRequirement) bool {
	want := map[string]int{"GPU": 1, "VCPU": a.CPU, "MEMORY": a.MemoryMiB}
	for _, r := range rs {
		k := string(r.Type)
		if want[k] <= 0 || aws.ToString(r.Value) != strconv.Itoa(want[k]) {
			return false
		}
		delete(want, k)
	}
	return len(want) == 0 && a.GPUs == 1
}
func once(r *types.RetryStrategy) bool {
	return r != nil && aws.ToInt32(r.Attempts) == 1 && len(r.EvaluateOnExit) == 0
}
func (p *Provider) bound(r api.Request) bool {
	_, ok := p.Queues[r.Profile.Queue]
	return ok && r.AccountID == p.Account && r.Region == p.Region && r.Project == p.Project && r.Profile.NativeAttempts == 1 && r.Attempt.Timeout >= 60 && r.Attempt.Timeout <= 1<<30
}

type PlacementRequest struct {
	Request   api.Request
	Placement Placement
}

func (p *Provider) Profile(ctx context.Context, r api.Request) (api.Profile, error) {
	a, err := p.inspectProfile(ctx, r)
	if err != nil {
		return api.Profile{}, err
	}
	_, err = p.Verifier.check(ctx, "placement-ready", r.Project, PlacementRequest{r, p.Queues[a.Queue]})
	return a, err
}

func (p *Provider) inspectProfile(ctx context.Context, r api.Request) (api.Profile, error) {
	var zero api.Profile
	if !p.bound(r) {
		return zero, drift
	}
	a := r.Profile
	placement := p.Queues[a.Queue]
	qarn := p.arn("job-queue/" + a.Queue)
	queues, err := p.Batch.DescribeJobQueues(ctx, &batch.DescribeJobQueuesInput{JobQueues: []string{qarn}})
	if err != nil {
		return zero, err
	}
	if len(queues.JobQueues) != 1 || aws.ToString(queues.NextToken) != "" {
		return zero, drift
	}
	q := queues.JobQueues[0]
	if aws.ToString(q.JobQueueArn) != qarn || q.State != "ENABLED" || q.Status != "VALID" || len(q.ServiceEnvironmentOrder) != 0 ||
		len(q.ComputeEnvironmentOrder) != len(a.Environments) || len(placement.Pools) != len(a.Environments) || len(a.Environments) == 0 {
		return zero, drift
	}
	seen := map[string]bool{}
	for _, attached := range q.ComputeEnvironmentOrder {
		arn := aws.ToString(attached.ComputeEnvironment)
		template, ok := placement.Pools[arn]
		if !ok || seen[arn] || !strings.HasPrefix(arn, p.arn("compute-environment/")) || template.ID == "" || !positive.MatchString(template.Version) || template.DiskGiB != a.DiskGiB || template.Runtime != a.Runtime {
			return zero, drift
		}
		seen[arn] = true
		env, err := p.Batch.DescribeComputeEnvironments(ctx, &batch.DescribeComputeEnvironmentsInput{ComputeEnvironments: []string{arn}})
		if err != nil {
			return zero, err
		}
		if len(env.ComputeEnvironments) != 1 || aws.ToString(env.NextToken) != "" {
			return zero, drift
		}
		e := env.ComputeEnvironments[0]
		c := e.ComputeResources
		market := map[string]string{"spot": "SPOT", "on-demand": "EC2"}[a.Market]
		if aws.ToString(e.ComputeEnvironmentArn) != arn || e.Type != "MANAGED" || e.State != "ENABLED" || e.Status != "VALID" || e.ContainerOrchestrationType != "ECS" ||
			c == nil || market == "" || string(c.Type) != market || !slices.Equal(c.InstanceTypes, []string{a.Instance}) ||
			c.LaunchTemplate == nil || aws.ToString(c.LaunchTemplate.LaunchTemplateId) != template.ID || aws.ToString(c.LaunchTemplate.Version) != template.Version ||
			len(c.LaunchTemplate.Overrides) != 0 || c.MinvCpus == nil || aws.ToInt32(c.MinvCpus) != 0 || aws.ToString(c.ImageId) != "" {
			return zero, drift
		}
		for _, spec := range c.Ec2Configuration {
			if aws.ToString(spec.ImageIdOverride) != "" {
				return zero, drift
			}
		}
	}
	def := p.arn("job-definition/" + a.Definition)
	defs, err := p.Batch.DescribeJobDefinitions(ctx, &batch.DescribeJobDefinitionsInput{JobDefinitions: []string{def}})
	if err != nil {
		return zero, err
	}
	if len(defs.JobDefinitions) != 1 || aws.ToString(defs.NextToken) != "" {
		return zero, drift
	}
	d := defs.JobDefinitions[0]
	c := d.ContainerProperties
	if aws.ToString(d.JobDefinitionArn) != def || fmt.Sprintf("%s:%d", aws.ToString(d.JobDefinitionName), aws.ToInt32(d.Revision)) != a.Definition ||
		aws.ToString(d.Type) != "container" || aws.ToString(d.Status) != "ACTIVE" || d.NodeProperties != nil || d.EcsProperties != nil || d.EksProperties != nil ||
		!slices.Equal(d.PlatformCapabilities, []types.PlatformCapability{"EC2"}) || !once(d.RetryStrategy) || len(d.Parameters) != 0 ||
		d.Timeout == nil || int64(aws.ToInt32(d.Timeout.AttemptDurationSeconds)) < r.Attempt.Timeout ||
		c == nil || !resources(a, c.ResourceRequirements) || aws.ToString(c.JobRoleArn) != p.role(a.Role) || aws.ToString(c.ExecutionRoleArn) != p.role(placement.PullRole) ||
		a.Role == p.WorkloadRole || a.Role == placement.PullRole || aws.ToString(c.Image) != p.image(r) || aws.ToBool(c.Privileged) || aws.ToBool(c.EnableExecuteCommand) ||
		!placement.acceptsMounts(c.Volumes, c.MountPoints, c.User) || len(c.Command)+len(c.Environment)+len(c.Secrets) != 0 || c.LinuxParameters != nil || c.Memory != nil || c.Vcpus != nil {
		return zero, drift
	}
	return a, nil
}

func tags(r api.Request, input api.Object) map[string]string {
	return map[string]string{"jaws-correlation": r.Correlation, "jaws-request": api.Hash(r), "jaws-input": api.Hash(input)}
}

func (p *Provider) permit(key string) (gpu.Permit, error) {
	var x gpu.Permit
	if len(key) != 71 || !strings.HasPrefix(key, "sha256:") || !api.Path(key) {
		return x, drift
	}
	b, err := p.Journal.Read("send/" + key)
	if err != nil || api.Decode(b, &x) != nil {
		return gpu.Permit{}, drift
	}
	r := x.Receipt.Launch(x.Attempt)
	if !p.bound(r) || r.Correlation != key || !x.Staged.Valid(r.Recovery) || x.Staged.Key != r.Recovery+"inputs.json" || x.Staged.SHA256 != r.Inputs {
		return gpu.Permit{}, drift
	}
	return x, nil
}

// Submit has exactly one HTTP attempt. Any error, including an invalid
// success reply, leaves the independently consumed permit for observation.
func (p *Provider) Submit(ctx context.Context, r api.Request, input api.Object, lease int64) (string, error) {
	permit, err := p.permit(r.Correlation)
	if err != nil || !reflect.DeepEqual(permit.Receipt.Launch(permit.Attempt), r) || input != permit.Staged {
		return "", drift
	}
	if err = p.Guard.CheckSend(ctx, permit, lease); err != nil {
		return "", err
	}
	q, d := p.arn("job-queue/"+r.Profile.Queue), p.arn("job-definition/"+r.Profile.Definition)
	out, err := p.Batch.SubmitJob(ctx, &batch.SubmitJobInput{
		JobName: &r.Name, JobQueue: &q, JobDefinition: &d, Tags: tags(r, input),
		RetryStrategy:      &types.RetryStrategy{Attempts: aws.Int32(1)},
		Timeout:            &types.JobTimeout{AttemptDurationSeconds: aws.Int32(int32(r.Attempt.Timeout))},
		ContainerOverrides: &types.ContainerOverrides{Environment: []types.KeyValuePair{{Name: aws.String("JAWS_GPU_CORRELATION"), Value: &r.Correlation}}},
	}, func(o *batch.Options) { o.Retryer = aws.NopRetryer{} })
	if err != nil {
		return "", err
	}
	id := aws.ToString(out.JobId)
	if !api.Label.MatchString(id) || aws.ToString(out.JobName) != r.Name || aws.ToString(out.JobArn) != p.arn("job/"+id) {
		return "", drift
	}
	return id, nil
}

func (p *Provider) Stop(ctx context.Context, id string, terminate bool) error {
	if !api.Label.MatchString(id) {
		return drift
	}
	reason := "JAWS workload stop"
	if terminate {
		_, err := p.Batch.TerminateJob(ctx, &batch.TerminateJobInput{JobId: &id, Reason: &reason})
		return err
	}
	_, err := p.Batch.CancelJob(ctx, &batch.CancelJobInput{JobId: &id, Reason: &reason})
	return err
}
