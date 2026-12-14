package gpuaws

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/contract/gpu/local"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestGuardChannelIsOptInAndExact(t *testing.T) {
	legacy := Placement{Repository: "rook", PullRole: "pull"}
	if string(api.Bytes(legacy)) != `{"Repository":"rook","PullRole":"pull","Pools":null}` || !legacy.acceptsMounts(nil, nil, nil) {
		t.Fatal("default placement changed")
	}
	p := legacy
	p.GuardChannel = isolatedHost
	good := func() (types.Volume, types.MountPoint) {
		return types.Volume{Name: aws.String(channelName), Host: &types.Host{SourcePath: aws.String(channelRoot)}}, types.MountPoint{ContainerPath: aws.String(channelRoot), ReadOnly: aws.Bool(true), SourceVolume: aws.String(channelName)}
	}
	volume, mount := good()
	v, m, user := []types.Volume{volume}, []types.MountPoint{mount}, aws.String(trainerUser)
	if !p.acceptsMounts(v, m, user) || legacy.acceptsMounts(v, m, user) || p.acceptsMounts(nil, nil, user) || p.acceptsMounts(v, m, nil) || p.acceptsMounts(v, m, aws.String("0")) || p.acceptsMounts(append(v, volume), m, user) || p.acceptsMounts(v, append(m, mount), user) {
		t.Fatal("mount count or identity")
	}
	unknown := Placement{GuardChannel: "shared"}
	if unknown.validChannel() || unknown.acceptsMounts(v, m, user) {
		t.Fatal("unknown mode")
	}
	for label, change := range map[string]func(*types.Volume, *types.MountPoint){
		"volume":  func(v *types.Volume, _ *types.MountPoint) { v.Name = aws.String("other") },
		"missing": func(v *types.Volume, _ *types.MountPoint) { v.Host = nil },
		"path":    func(v *types.Volume, _ *types.MountPoint) { v.Host.SourcePath = aws.String("/run/other") },
		"efs":     func(v *types.Volume, _ *types.MountPoint) { v.EfsVolumeConfiguration = &types.EFSVolumeConfiguration{} },
		"s3": func(v *types.Volume, _ *types.MountPoint) {
			v.S3filesVolumeConfiguration = &types.S3FilesVolumeConfiguration{}
		},
		"source":      func(_ *types.Volume, m *types.MountPoint) { m.SourceVolume = aws.String("other") },
		"destination": func(_ *types.Volume, m *types.MountPoint) { m.ContainerPath = aws.String("/run") },
		"writable":    func(_ *types.Volume, m *types.MountPoint) { m.ReadOnly = aws.Bool(false) },
		"default":     func(_ *types.Volume, m *types.MountPoint) { m.ReadOnly = nil },
	} {
		a, b := good()
		change(&a, &b)
		if p.acceptsMounts([]types.Volume{a}, []types.MountPoint{b}, user) {
			t.Errorf("accepted %s", label)
		}
	}
	dir := t.TempDir()
	if channelDirectory(dir) {
		t.Fatal("unprovisioned directory")
	}
	if err := os.Symlink(dir, dir+"/alias"); err != nil {
		t.Fatal(err)
	}
	if channelDirectory(dir + "/alias") {
		t.Fatal("link")
	}
}

func TestExclusiveHostMeasurement(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := Placement{Repository: "rook", PullRole: "pull", GuardChannel: isolatedHost}
	cfg := ObserverConfig{Project: "rook", Region: "us-west-2", Account: "222222222222", Observer: pub}
	m := Measurements{Project: cfg.Project, Account: cfg.Account, Region: cfg.Region, Queue: "one", Hardware: "g5.xlarge", Market: "spot", DiskGiB: 100, Runtime: "test", Placement: api.Hash(p), Controls: api.Hash("pin"), At: 100}
	req := api.Request{Project: cfg.Project, Profile: api.Profile{Queue: m.Queue, Instance: m.Hardware, Market: m.Market, Runtime: m.Runtime, DiskGiB: m.DiskGiB}}
	a := Auditor{Controls: m.Controls, Observer: pub, Provider: Provider{Project: cfg.Project, Account: cfg.Account, Region: cfg.Region, Queues: map[string]Placement{m.Queue: p}}, Now: func() time.Time { return time.Unix(100, 0) }}
	for _, exclusive := range []bool{false, true} {
		m.ExclusiveHost = exclusive
		_, raw, err := cfg.Seal(m, private, 100)
		if err != nil {
			t.Fatal(err)
		}
		a.Source = GPUStore{s3.NewFromConfig(testConfig(func(*http.Request) (*http.Response, error) {
			r := response(200, string(raw))
			r.Header.Set("X-Amz-Version-Id", "v1")
			return r, nil
		})), "readings", "111111111111"}
		if _, err = a.sample(t.Context(), req, ""); (err == nil) != exclusive {
			t.Fatalf("exclusive=%t: %v", exclusive, err)
		}
	}
	prefix := "arn:aws:ecs:us-west-2:222222222222:"
	m.Task, m.Cluster, m.ContainerInstance, m.Host = prefix+"task/test/job", prefix+"cluster/test", prefix+"container-instance/test/node", "i-1"
	for _, tc := range []struct {
		running, pending int
		connected        bool
		status           string
		allow            bool
	}{
		{1, 0, true, "ACTIVE", true}, {0, 0, true, "ACTIVE", false}, {2, 0, true, "ACTIVE", false}, {1, 1, true, "ACTIVE", false}, {1, 0, false, "ACTIVE", false}, {1, 0, true, "DRAINING", false},
	} {
		a.ECS = ecs.NewFromConfig(testConfig(func(r *http.Request) (*http.Response, error) {
			switch r.Header.Get("X-Amz-Target") {
			case "AmazonEC2ContainerServiceV20141113.DescribeTasks":
				return response(200, fmt.Sprintf(`{"tasks":[{"taskArn":%q,"clusterArn":%q,"containerInstanceArn":%q,"lastStatus":"RUNNING","launchType":"EC2"}]}`, m.Task, m.Cluster, m.ContainerInstance)), nil
			case "AmazonEC2ContainerServiceV20141113.DescribeContainerInstances":
				return response(200, fmt.Sprintf(`{"containerInstances":[{"containerInstanceArn":%q,"ec2InstanceId":%q,"runningTasksCount":%d,"pendingTasksCount":%d,"agentConnected":%t,"status":%q}]}`, m.ContainerInstance, m.Host, tc.running, tc.pending, tc.connected, tc.status)), nil
			default:
				t.Fatal(r.Header.Get("X-Amz-Target"))
				return nil, nil
			}
		}))
		if err := a.runningHost(t.Context(), m); (err == nil) != tc.allow {
			t.Fatalf("%+v %v", tc, err)
		}
	}
}

func TestMountedChannelFencesLateObservations(t *testing.T) {
	s := gpu.Supervisor{Operation: "abc", ID: "job", Started: 1}
	j := gpu.Job{ID: "job", State: "running", Started: 1, Host: "instance", CleanScratch: true, Request: api.Request{Operation: "abc", Correlation: "key"}}
	if !verifiedProcess(j, s, "key") {
		t.Fatal("valid observation refused")
	}
	for i, change := range []func(*gpu.Job){
		func(j *gpu.Job) { j.State = "succeeded" }, func(j *gpu.Job) { j.Host = "" },
		func(j *gpu.Job) { j.ID = "other" }, func(j *gpu.Job) { j.Started++ },
		func(j *gpu.Job) { j.CleanScratch = false }, func(j *gpu.Job) { j.WriterFenced = true },
		func(j *gpu.Job) { j.LoadFailed = true }, func(j *gpu.Job) { j.Drained = true },
		func(j *gpu.Job) { j.Contradictory = true }, func(j *gpu.Job) { j.Request.Operation = "other" },
		func(j *gpu.Job) { j.Request.Correlation = "other" },
	} {
		bad := j
		change(&bad)
		if verifiedProcess(bad, s, "key") {
			t.Errorf("unsafe observation %d", i)
		}
	}
}

func TestMountedPrepareRefusesBeforeStart(t *testing.T) {
	j := local.Directory(t.TempDir())
	r := api.Receipt{ID: "run"}
	r.Plan.Binding.Project = "rook"
	r.Plan.Binding.Scratch = "scratch"
	r.Plan.Binding.Checkpoints = "checkpoints"
	r.Plan.Profile = api.Profile{Queue: "spot", NativeAttempts: 1}
	a := api.Attempt{Ordinal: 1, Timeout: 300}
	q := r.Launch(a)
	staged := api.Object{Role: "launch", Key: q.Recovery + "inputs.json", Version: "v1", SHA256: q.Inputs, Bytes: int64(len(api.Bytes(r.Inputs(a))))}
	if err := j.Create("send/"+q.Correlation, api.Bytes(gpu.Permit{Receipt: r, Attempt: a, Staged: staged})); err != nil {
		t.Fatal(err)
	}
	p := &Provider{Project: "rook", Journal: j, Queues: map[string]Placement{"spot": {GuardChannel: isolatedHost}}}
	if _, err := p.permit(q.Correlation); err != nil {
		t.Fatal(err)
	}
	// No Batch client is installed. Direct staging must refuse the placement
	// without attempting even a Describe, let alone claiming startup.
	l := Launcher{Provider: p}
	if s, err := l.Prepare(t.Context(), "job", q.Correlation, t.TempDir()); s != nil || err != badWork {
		t.Fatal("direct staging allowed", err)
	}
}
