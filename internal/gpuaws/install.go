package gpuaws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Installation is the owner-mounted configuration for a single Lambda.
// The invocation supplies neither a role, a credential nor a launch option.
type Installation struct {
	GuardHost                                                                         string `json:",omitempty"`
	Project, Region, ToolingAccount, Account, WorkloadRole, Verifier                  string
	Origin, CA, Certificate, Key, Enrollment                                          string
	Root                                                                              []byte
	JournalBucket, PermitBucket, Bucket, DatasetBucket, DatasetAccount, DatasetPrefix string
	Queues                                                                            map[string]Placement
}

var accountID = regexp.MustCompile("^[0-9]{12}$")
var uuid = regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

func (i Installation) policy(context.Context) (api.Enrollment, error) {
	raw, err := os.ReadFile(i.Enrollment)
	if err != nil {
		return api.Enrollment{}, errors.New("untrusted GPU enrollment")
	}
	return i.decodePolicy(raw)
}

func (i Installation) decodePolicy(raw []byte) (api.Enrollment, error) {
	var e api.Enrollment
	if api.Decode(raw, &e) != nil || e.Verify(i.Root) != nil {
		return api.Enrollment{}, errors.New("untrusted GPU enrollment")
	}
	b := e.Policy.Binding
	if b.Project != i.Project || b.AccountID != i.Account || b.Region != i.Region || b.Bucket != i.Bucket || e.Policy.Dataset.Dataset != i.DatasetPrefix {
		return api.Enrollment{}, errors.New("GPU enrollment placement changed")
	}
	return e, nil
}

func (i Installation) validate() error {
	if i.GuardHost != "" && !instanceID.MatchString(i.GuardHost) {
		return errors.New("invalid guard host identity")
	}
	for _, v := range []string{i.Project, i.Region, i.JournalBucket, i.PermitBucket, i.Bucket, i.DatasetBucket, i.WorkloadRole} {
		if !api.Label.MatchString(v) {
			return errors.New("invalid GPU installation name")
		}
	}
	if !accountID.MatchString(i.Account) || !accountID.MatchString(i.ToolingAccount) || !accountID.MatchString(i.DatasetAccount) ||
		i.ToolingAccount == i.Account || i.PermitBucket == i.Bucket || i.PermitBucket == i.DatasetBucket || i.PermitBucket == i.JournalBucket ||
		i.JournalBucket == i.Bucket || i.JournalBucket == i.DatasetBucket || !api.Path(i.DatasetPrefix) || len(i.Root) != 32 || len(i.Queues) == 0 ||
		!regexp.MustCompile("^arn:aws:lambda:"+regexp.QuoteMeta(i.Region+":"+i.ToolingAccount)+":function:[A-Za-z0-9_-]+:[1-9][0-9]*$").MatchString(i.Verifier) {
		return errors.New("incomplete GPU installation")
	}
	for q, spec := range i.Queues {
		if !spec.validChannel() || !api.Label.MatchString(q) || !api.Label.MatchString(spec.PullRole) || spec.PullRole == i.WorkloadRole || !api.Path(spec.Repository) || len(spec.Pools) == 0 {
			return errors.New("invalid GPU placement")
		}
	}
	return nil
}

type pinned struct{}

func (pinned) GetIgnoreConfiguredEndpoints(context.Context) (bool, bool, error) {
	return true, true, nil
}

type Handler func(context.Context, json.RawMessage) error

func parseWake(raw []byte, project string) (string, error) {
	var wake struct {
		Project string `json:"project"`
		ID      string `json:"operation_id"`
	}
	if len(raw) > 4096 || api.Decode(raw, &wake) != nil || wake.Project != project || !uuid.MatchString(wake.ID) {
		return "", errors.New("invalid GPU wake")
	}
	return wake.ID, nil
}

func NewHandler(ctx context.Context, path, project, region string) (Handler, error) {
	var i Installation
	raw, err := os.ReadFile(path)
	if err != nil || api.Decode(raw, &i) != nil || i.Project != project || i.Region != region || i.validate() != nil {
		return nil, errors.New("invalid project GPU configuration")
	}
	if _, err = i.policy(ctx); err != nil {
		return nil, err
	}
	client, err := gpu.PrivateClient(i.Origin, i.CA, i.Certificate, i.Key)
	if err != nil {
		return nil, err
	}
	cfg, err := i.config(ctx)
	if err != nil {
		return nil, err
	}
	return i.Bind(client, cfg, time.Now, i.policy), nil
}

func (i Installation) config(ctx context.Context) (aws.Config, error) {
	// POST requests must not be replayed by redirects, SDK retry, or
	// automatic recovery of a stale pooled connection.
	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 6 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(i.Region), config.WithHTTPClient(httpClient), config.WithRetryMaxAttempts(1))
	if err != nil {
		return aws.Config{}, err
	}
	cfg.BaseEndpoint = nil
	cfg.ConfigSources = append([]any{pinned{}}, cfg.ConfigSources...)
	return cfg, nil
}

// Bind assembles one Worker. Invocation data cannot select its dependencies.
func (i Installation) Bind(client gpu.Client, cfg aws.Config, now func() time.Time, policy func(context.Context) (api.Enrollment, error)) Handler {
	// Tooling has no direct Batch authority. Use a separate role for the
	// workload account. Only the workload identity can spend a send permit.
	assumed := cfg
	assumed.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), "arn:aws:iam::"+i.Account+":role/"+i.WorkloadRole, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = "jaws-gpu-worker"
		o.Duration = 15 * time.Minute
	}))
	storage := s3.NewFromConfig(assumed)
	records := GPUStore{Client: s3.NewFromConfig(cfg), Bucket: i.JournalBucket, Owner: i.ToolingAccount}
	provider := Provider{WorkloadRole: i.WorkloadRole, Project: i.Project, Account: i.Account, Region: i.Region, Queues: i.Queues, Batch: batch.NewFromConfig(assumed),
		DatasetPrefix: i.DatasetPrefix, Dataset: GPUStore{Client: storage, Bucket: i.DatasetBucket, Owner: i.DatasetAccount},
		Artifacts: GPUStore{Client: storage, Bucket: i.Bucket, Owner: i.Account}, Verifier: Verifier{Client: lambda.NewFromConfig(cfg), Function: i.Verifier}}
	return func(ctx context.Context, raw json.RawMessage) error {
		id, err := parseWake(raw, i.Project)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		journal := GPUJournal{Store: records, Context: ctx, Permits: GPUStore{Client: storage, Bucket: i.PermitBucket, Owner: i.Account}}
		p := provider
		p.Journal = journal
		w := gpu.Runtime{Project: i.Project, Beacon: client, Provider: &p, Workload: gpu.Workload{Root: i.Root, Journal: journal, Now: now, Policy: policy}}
		p.Guard = w.Workload
		return w.Wake(ctx, i.Project, id)
	}
}
