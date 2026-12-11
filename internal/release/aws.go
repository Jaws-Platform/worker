package release

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type AWS struct {
	Config aws.Config
}

func stsClient(cfg aws.Config) *sts.Client {
	return sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = nil })
}

func (a AWS) Verify(ctx context.Context, p Policy, token string) error {
	identity, err := p.identity()
	if err != nil {
		return err
	}
	ci := p.CI
	const session = "jaws-verify-repository"
	out, err := stsClient(a.Config).AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
		RoleArn: aws.String(ci.Role), RoleSessionName: aws.String(session),
		WebIdentityToken: aws.String(token), DurationSeconds: aws.Int32(900),
		Policy: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`),
	})
	if err != nil {
		return errors.New("OIDC verification rejected")
	}
	gotProvider := aws.ToString(out.Provider)
	providerARN := "arn:aws:iam::" + p.ToolingAccount + ":oidc-provider/" + strings.TrimPrefix(identity.issuer, "https://")
	if out.AssumedRoleUser == nil || out.AssumedRoleUser.Arn == nil ||
		*out.AssumedRoleUser.Arn != assumedARN(p.ToolingAccount, ci.Role, session) ||
		aws.ToString(out.Audience) != "sts.amazonaws.com" || aws.ToString(out.SubjectFromWebIdentityToken) != ci.Subject ||
		(gotProvider != providerARN && gotProvider != identity.issuer) {
		return errors.New("verified identity does not match repository enrollment")
	}
	// STS has authenticated these exact token bytes. Match the immutable ID as
	// well as the returned subject to protect against repository name reuse.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("invalid verified token format")
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	var tokenIdentity struct {
		Issuer       string `json:"iss"`
		RepositoryID string `json:"repository_id"`
		ProjectID    string `json:"project_id"`
		ProjectPath  string `json:"project_path"`
		RefProtected string `json:"ref_protected"`
	}
	if err != nil || json.Unmarshal(claims, &tokenIdentity) != nil || tokenIdentity.Issuer != identity.issuer {
		return errors.New("verified issuer does not match enrollment")
	}
	tokenID := tokenIdentity.RepositoryID
	if ci.Provider == "gitlab" {
		if tokenIdentity.RefProtected != "true" || tokenIdentity.ProjectPath != identity.repositoryPath {
			return errors.New("verified GitLab release must come from the enrolled project and a protected branch")
		}
		tokenID = tokenIdentity.ProjectID
	}
	if tokenID != ci.RepositoryID {
		return errors.New("verified repository ID does not match enrollment")
	}
	return nil
}

func assumedARN(account, role, session string) string {
	return "arn:aws:sts::" + account + ":assumed-role/" + path.Base(role) + "/" + session
}

func (a AWS) Open(ctx context.Context, step Stage) (DeploymentTarget, error) {
	return a.open(ctx, step, nil)
}

func (a AWS) open(ctx context.Context, step Stage, smoke *Document) (*ssmTarget, error) {
	t := step.Target
	if !t.valid(step.Account) {
		return nil, errors.New("invalid deployment binding")
	}
	cfg := a.Config
	cfg.Region = t.Region
	instance := "arn:aws:ec2:" + t.Region + ":" + step.Account + ":instance/" + t.Instance
	// Even a broader workload role can run only the reviewed documents on the
	// bound EC2 instance in this session.
	resources := fmt.Sprintf("%q,%q,%q", t.Observe.ARN, t.Apply.ARN, instance)
	if smoke != nil {
		resources += fmt.Sprintf(",%q", smoke.ARN)
	}
	policy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"ssm:SendCommand","Resource":[%s]},
	  {"Effect":"Allow","Action":"ssm:GetCommandInvocation","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":%q}}}
	]}`, resources, t.Region)
	const session = "jaws-release-target"
	cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(stsClient(cfg), t.Role, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = session
		o.Policy = aws.String(policy)
		o.Duration = 15 * time.Minute
	}))
	id, err := stsClient(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("authenticate deployment role: %w", err)
	}
	if aws.ToString(id.Account) != step.Account || aws.ToString(id.Arn) != assumedARN(step.Account, t.Role, session) {
		return nil, errors.New("authenticated account or role does not match the reviewed target")
	}
	client := ssm.NewFromConfig(cfg, func(o *ssm.Options) { o.BaseEndpoint = nil })
	return &ssmTarget{client: client, binding: t, smoke: smoke}, nil
}

type ssmTarget struct {
	client  *ssm.Client
	binding Target
	smoke   *Document
}

func (t *ssmTarget) send(ctx context.Context, doc Document, attempt string, params map[string][]string) (string, error) {
	params["Attempt"] = []string{attempt}
	out, err := t.client.SendCommand(ctx, &ssm.SendCommandInput{
		DocumentName: aws.String(doc.ARN), DocumentVersion: aws.String(doc.Version),
		DocumentHash: aws.String(doc.SHA256), DocumentHashType: ssmtypes.DocumentHashTypeSha256,
		InstanceIds: []string{t.binding.Instance}, Parameters: params,
		Comment: aws.String("JAWS " + attempt), TimeoutSeconds: aws.Int32(60),
	}, func(o *ssm.Options) {
		// Run Command lacks a client token. Every dispatch retry must reconcile
		// with the target and use the same fenced attempt.
		o.Retryer = aws.NopRetryer{}
	})
	if err != nil {
		return "", err
	}
	if out.Command == nil || aws.ToString(out.Command.CommandId) == "" {
		return "", errors.New("missing SSM command ID")
	}
	return *out.Command.CommandId, nil
}

func (t *ssmTarget) Deploy(ctx context.Context, attempt, predecessor, image string) error {
	_, err := t.send(ctx, t.binding.Apply, attempt, map[string][]string{
		"ExpectedRevision": {predecessor}, "Image": {image},
	})
	return err
}

func (t *ssmTarget) Observe(ctx context.Context, attempt string) (TargetRevision, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	id, err := t.send(ctx, t.binding.Observe, attempt, map[string][]string{})
	if err != nil {
		return TargetRevision{}, err
	}
	out, err := t.await(ctx, t.binding.Observe, id)
	if err != nil {
		return TargetRevision{}, err
	}
	return t.decodeObservation(out)
}

func (t *ssmTarget) await(ctx context.Context, doc Document, id string) (*ssm.GetCommandInvocationOutput, error) {
	for {
		out, err := t.client.GetCommandInvocation(ctx, &ssm.GetCommandInvocationInput{
			CommandId: aws.String(id), InstanceId: aws.String(t.binding.Instance),
		})
		if err != nil {
			var pending *ssmtypes.InvocationDoesNotExist
			if !errors.As(err, &pending) {
				return nil, err
			}
		} else {
			switch out.Status {
			case ssmtypes.CommandInvocationStatusPending, ssmtypes.CommandInvocationStatusInProgress,
				ssmtypes.CommandInvocationStatusDelayed, ssmtypes.CommandInvocationStatusCancelling:
			default:
				if aws.ToString(out.CommandId) != id || aws.ToString(out.InstanceId) != t.binding.Instance ||
					aws.ToString(out.DocumentVersion) != doc.Version {
					return nil, errors.New("unexpected SSM command receipt")
				}
				if out.Status == ssmtypes.CommandInvocationStatusSuccess && out.ResponseCode == 0 {
					return out, nil
				}
				return out, errors.New("SSM command did not succeed")
			}
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (t *ssmTarget) decodeObservation(out *ssm.GetCommandInvocationOutput) (TargetRevision, error) {
	var result TargetRevision
	raw := aws.ToString(out.StandardOutputContent)
	if len(raw) > 4096 || Decode([]byte(raw), &result) != nil ||
		strings.ContainsAny(result.Image, " \r\n\t") || (result.Attempt != "" && !label.MatchString(result.Attempt)) {
		return TargetRevision{}, errors.New("invalid observed target revision")
	}
	return result, nil
}

// Compile-time assertion that the same AWS client wiring serves both handlers.
var (
	_ Authorizer = AWS{}
	_ Provider   = AWS{}
)
