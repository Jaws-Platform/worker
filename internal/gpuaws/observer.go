package gpuaws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Before the guard binds a host, resolve the task and its actual EC2
// instance using independent ECS credentials. After capacity loss these
// records can disappear, so settlement uses the durable startup identity.
func (a Auditor) runningHost(ctx context.Context, m Measurements) error {
	prefix := "arn:aws:ecs:" + a.Provider.Region + ":" + a.Provider.Account + ":"
	cluster, ok := strings.CutPrefix(m.Cluster, prefix+"cluster/")
	if !ok || !api.Label.MatchString(cluster) || a.ECS == nil || !strings.HasPrefix(m.Task, prefix+"task/"+cluster+"/") || !strings.HasPrefix(m.ContainerInstance, prefix+"container-instance/"+cluster+"/") {
		return drift
	}
	tasks, err := a.ECS.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &m.Cluster, Tasks: []string{m.Task}})
	if err != nil {
		return gpu.ErrVerifierUnavailable
	}
	if len(tasks.Failures) != 0 || len(tasks.Tasks) != 1 {
		return drift
	}
	t := tasks.Tasks[0]
	if aws.ToString(t.TaskArn) != m.Task || aws.ToString(t.ContainerInstanceArn) != m.ContainerInstance || aws.ToString(t.ClusterArn) != m.Cluster || aws.ToString(t.LastStatus) != "RUNNING" || t.LaunchType != "EC2" {
		return drift
	}
	nodes, err := a.ECS.DescribeContainerInstances(ctx, &ecs.DescribeContainerInstancesInput{Cluster: &m.Cluster, ContainerInstances: []string{m.ContainerInstance}})
	if err != nil {
		return gpu.ErrVerifierUnavailable
	}
	if len(nodes.Failures) != 0 || len(nodes.ContainerInstances) != 1 || aws.ToString(nodes.ContainerInstances[0].ContainerInstanceArn) != m.ContainerInstance || aws.ToString(nodes.ContainerInstances[0].Ec2InstanceId) != m.Host {
		return drift
	}
	if a.Provider.Queues[m.Queue].GuardChannel == isolatedHost {
		n := nodes.ContainerInstances[0]
		if !m.ExclusiveHost || n.RunningTasksCount != 1 || n.PendingTasksCount != 0 || !n.AgentConnected || aws.ToString(n.Status) != "ACTIVE" {
			return drift
		}
	}
	return nil
}

// ObserverConfig lives only on the installation telemetry collector. Its
// protected sample file is never a trainer path, a wake or a request body.
type ObserverConfig struct {
	Project, Region, Account, ToolingAccount, Bucket, SeedFile, SampleFile string
	Observer                                                               []byte
}

func (c ObserverConfig) Seal(m Measurements, signer ed25519.PrivateKey, now int64) (string, []byte, error) {
	if len(signer) != ed25519.PrivateKeySize || !bytes.Equal(signer.Public().(ed25519.PublicKey), c.Observer) ||
		m.Project != c.Project || m.Region != c.Region || m.Account != c.Account || !api.Label.MatchString(m.Project) ||
		!api.Label.MatchString(m.Queue) || len(m.Signature) != 0 || m.At <= 0 || m.At > now || now-m.At > 60 ||
		!hashPattern.MatchString(m.Controls) || !hashPattern.MatchString(m.Placement) || m.DiskGiB <= 0 || m.InitialFiles < 0 || m.Runtime == "" || m.Hardware == "" ||
		(m.Market != "spot" && m.Market != "on-demand") {
		return "", nil, drift
	}
	path := "placement/" + m.Project + "/" + m.Queue
	if m.Job != "" {
		if !api.Label.MatchString(m.Job) || !hashPattern.MatchString(m.Correlation) ||
			m.StartedMS < 0 || m.StoppedMS < 0 || m.StoppedMS > 0 && m.StartedMS > m.StoppedMS ||
			m.NoTask && m.StartedMS != 0 || m.StartedMS > 0 && (m.Host == "" || m.Task == "" || m.ContainerInstance == "" || m.Cluster == "") {
			return "", nil, drift
		}
		path = "hosts/" + m.Project + "/" + m.Job
	}
	m.Signature = ed25519.Sign(signer, api.Signed("measurement", m))
	return path, api.Bytes(m), nil
}

// Only this bucket holds refreshable telemetry. Archive and grant records
// use the separate, create-only journal adapter. Never retry a lost write.
func publishMeasurement(ctx context.Context, store GPUStore, key string, body, public []byte) error {
	h := sha256.Sum256(body)
	checksum := base64.StdEncoding.EncodeToString(h[:])
	in := &s3.PutObjectInput{Bucket: &store.Bucket, ExpectedBucketOwner: &store.Owner, Key: &key, Body: bytes.NewReader(body), ChecksumSHA256: &checksum}
	existing, err := store.get(ctx, key, "")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		in.IfNoneMatch = aws.String("*")
	case err != nil:
		return err
	default:
		raw, err := io.ReadAll(io.LimitReader(existing.Body, 1<<20))
		if err = errors.Join(err, existing.Body.Close()); err != nil {
			return err
		}
		var old, next Measurements
		if api.Decode(raw, &old) != nil || api.Decode(body, &next) != nil || len(public) != ed25519.PublicKeySize || aws.ToString(existing.ETag) == "" {
			return drift
		}
		sig := old.Signature
		old.Signature = nil
		if !ed25519.Verify(public, api.Signed("measurement", old), sig) || next.At < old.At || old.Project != next.Project || old.Account != next.Account || old.Region != next.Region ||
			old.Job != next.Job || old.Queue != next.Queue || old.Correlation != next.Correlation || old.Job != "" && (old.StartedMS != 0 && (old.ExclusiveHost != next.ExclusiveHost || old.StartedMS != next.StartedMS || old.Host != next.Host || old.Task != next.Task || old.ContainerInstance != next.ContainerInstance || old.Workspace != next.Workspace || old.InitialFiles != next.InitialFiles) ||
			old.StoppedMS != 0 && old.StoppedMS != next.StoppedMS || old.TaskGoneMS != 0 && old.TaskGoneMS != next.TaskGoneMS || old.WriterClosedMS != 0 && old.WriterClosedMS != next.WriterClosedMS ||
			old.Conflict && !next.Conflict || old.NoTask && !next.NoTask || old.Event != "" && (old.Event != next.Event || old.LossHost != next.LossHost || old.LossMS != next.LossMS)) {
			return drift
		}
		if bytes.Equal(raw, body) {
			return nil
		}
		in.IfMatch = existing.ETag
	}
	out, err := store.Client.PutObject(ctx, in, func(o *s3.Options) { o.Retryer = aws.NopRetryer{} })
	if err != nil {
		return err
	}
	if !validVersion(aws.ToString(out.VersionId)) || aws.ToString(out.ChecksumSHA256) != checksum {
		return drift
	}
	return nil
}

func PublishMeasurement(ctx context.Context, path string) error {
	raw, err := os.ReadFile(path)
	var c ObserverConfig
	if err != nil || api.Decode(raw, &c) != nil || !accountID.MatchString(c.Account) || !accountID.MatchString(c.ToolingAccount) || c.ToolingAccount == c.Account || !api.Label.MatchString(c.Bucket) || !api.Label.MatchString(c.Region) {
		return drift
	}
	for _, name := range []string{c.SeedFile, c.SampleFile} {
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1<<20 {
			return drift
		}
	}
	var m Measurements
	raw, err = os.ReadFile(c.SampleFile)
	if err != nil || api.Decode(raw, &m) != nil {
		return drift
	}
	seed, err := os.ReadFile(c.SeedFile)
	if err != nil || len(seed) != 32 {
		return drift
	}
	defer clear(seed)
	cfg, err := (Installation{Region: c.Region}).config(ctx)
	if err != nil {
		return err
	}
	store := GPUStore{s3.NewFromConfig(cfg), c.Bucket, c.ToolingAccount}
	key, body, err := c.BindMeasurement(ctx, store, m, ed25519.NewKeyFromSeed(seed), time.Now().Unix())
	if err != nil {
		return err
	}
	return publishMeasurement(ctx, store, key, body, c.Observer)
}
