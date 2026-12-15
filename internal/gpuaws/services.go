package gpuaws

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type VerificationConfig struct {
	Base                                                        Installation
	AuditRole, MeasurementBucket, Controls, Inspector, SeedFile string
	Observer                                                    []byte
}

type InspectionConfig struct {
	Project, Region, Account, Bucket, Image, Program, Digest string
}

func loadInspector(path, project, region string) (Inspector, error) {
	var i InspectionConfig
	raw, err := os.ReadFile(path)
	if err != nil || api.Decode(raw, &i) != nil || i.Project != project || i.Region != region || !api.Label.MatchString(project) || !api.Label.MatchString(region) ||
		!accountID.MatchString(i.Account) || !api.Label.MatchString(i.Bucket) || !hashPattern.MatchString(i.Image) || !hashPattern.MatchString(i.Digest) {
		return Inspector{}, drift
	}
	return Inspector{Project: project, Account: i.Account, Region: region, Image: i.Image, Program: i.Program, Digest: i.Digest,
		Store: GPUStore{Bucket: i.Bucket, Owner: i.Account}}, nil
}

func NewInspector(ctx context.Context, path, project, region string) (EvidenceHandler, error) {
	inspector, err := loadInspector(path, project, region)
	if err != nil || inspector.verifyProgram() != nil {
		return nil, drift
	}
	cfg, err := (Installation{Region: region}).config(ctx)
	if err != nil {
		return nil, err
	}
	inspector.Store.Client = s3.NewFromConfig(cfg)
	return func(ctx context.Context, raw json.RawMessage) (EvidenceReply, error) {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		return inspector.Handle(ctx, raw)
	}, nil
}

func NewAuditor(ctx context.Context, path, project, region string) (EvidenceHandler, error) {
	raw, err := os.ReadFile(path)
	var v VerificationConfig
	if err != nil || api.Decode(raw, &v) != nil {
		return nil, drift
	}
	i := v.Base
	if i.validate() != nil || i.Project != project || i.Region != region || i.Certificate != "" || i.Origin != "" || i.CA != "" || i.Key != "" ||
		!api.Label.MatchString(v.AuditRole) || i.WorkloadRole == v.AuditRole || !api.Label.MatchString(v.MeasurementBucket) || !hashPattern.MatchString(v.Controls) ||
		!regexp.MustCompile("^arn:aws:lambda:"+regexp.QuoteMeta(region+":"+i.ToolingAccount)+":function:[A-Za-z0-9_-]+:[1-9][0-9]*$").MatchString(v.Inspector) ||
		v.Inspector[:strings.LastIndex(v.Inspector, ":")] == i.Verifier[:strings.LastIndex(i.Verifier, ":")] || v.MeasurementBucket == i.JournalBucket || v.MeasurementBucket == i.PermitBucket || v.MeasurementBucket == i.Bucket || v.MeasurementBucket == i.DatasetBucket {
		return nil, drift
	}
	e, err := i.policy(ctx)
	if err != nil {
		return nil, err
	}
	for _, q := range i.Queues {
		if q.PullRole == v.AuditRole {
			return nil, drift
		}
	}
	for _, p := range e.Policy.Profiles {
		if p.Role == v.AuditRole {
			return nil, drift
		}
	}
	info, err := os.Lstat(v.SeedFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || e.Policy.TestProfile.Role == v.AuditRole {
		return nil, drift
	}
	seed, err := os.ReadFile(v.SeedFile)
	if err != nil || len(seed) != 32 {
		return nil, drift
	}
	signer := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	if !bytes.Equal(signer.Public().(ed25519.PublicKey), e.Policy.ProofKey) {
		return nil, drift
	}
	cfg, err := i.config(ctx)
	if err != nil {
		return nil, err
	}
	audit := cfg
	audit.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), "arn:aws:iam::"+i.Account+":role/"+v.AuditRole, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = "jaws-gpu-verifier"
		o.Duration = 15 * time.Minute
	}))
	tooling, workload := s3.NewFromConfig(cfg), s3.NewFromConfig(audit)
	a := Auditor{ECS: ecs.NewFromConfig(audit), Source: GPUStore{tooling, v.MeasurementBucket, i.ToolingAccount}, Controls: v.Controls, Observer: v.Observer, Signer: signer, Root: i.Root, Policy: i.policy, Now: time.Now,
		Inspector: Verifier{Client: lambda.NewFromConfig(cfg), Function: v.Inspector},
		Provider:  Provider{Project: project, Account: i.Account, Region: i.Region, WorkloadRole: i.WorkloadRole, Queues: i.Queues, Batch: batch.NewFromConfig(audit), Artifacts: GPUStore{workload, i.Bucket, i.Account}}}
	if _, err = a.policy(ctx); err != nil {
		return nil, err
	}
	return func(ctx context.Context, raw json.RawMessage) (EvidenceReply, error) {
		ctx, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
		defer cancel()
		instance := a
		instance.Provider.Journal = GPUJournal{Context: ctx, Store: GPUStore{tooling, i.JournalBucket, i.ToolingAccount}, Permits: GPUStore{workload, i.PermitBucket, i.Account}}
		return instance.Handle(ctx, raw)
	}, nil
}
