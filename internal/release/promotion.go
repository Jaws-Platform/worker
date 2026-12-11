package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var (
	automationAccount = regexp.MustCompile(`^[0-9]{12}$`)
	automationRegion  = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$`)
	automationName    = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,80}$`)
	automationRole    = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]{1,96}$`)
	automationVersion = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
	automationHash    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	PromotionUUID     = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
)

type AutomationBinding struct {
	Account     string            `json:"account"`
	Region      string            `json:"region"`
	Role        string            `json:"role"`
	ServiceRole string            `json:"service_role"`
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	SHA256      string            `json:"sha256"`
	Parameters  map[string]string `json:"parameters"`
}

func (b AutomationBinding) Validate() error {
	prefix := "arn:aws:iam::" + b.Account + ":role/"
	if !automationAccount.MatchString(b.Account) || !automationRegion.MatchString(b.Region) ||
		!automationName.MatchString(b.Name) || !automationVersion.MatchString(b.Version) || !automationHash.MatchString(b.SHA256) ||
		!automationRole.MatchString(b.Role) || !strings.HasPrefix(b.Role, prefix) ||
		!automationRole.MatchString(b.ServiceRole) || !strings.HasPrefix(b.ServiceRole, prefix) || b.Role == b.ServiceRole || len(b.Parameters) > 16 {
		return errors.New("invalid pinned Automation document or roles")
	}
	for name, value := range b.Parameters {
		if !label.MatchString(name) || strings.HasPrefix(name, "Jaws") || name == "AutomationAssumeRole" ||
			len(value) == 0 || len(value) > 350 || strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("invalid or reserved Automation parameter")
		}
	}
	return nil
}

type PromotionExecution struct {
	Status string
	Start  time.Time
	End    time.Time
	Output map[string][]string
}

type PromotionAutomation interface {
	Start(context.Context, string, map[string][]string) (string, error)
	Inspect(context.Context, string, map[string][]string) (PromotionExecution, error)
	Stop(context.Context, string) error
}

type PromotionProvider interface {
	OpenPromotion(context.Context, AutomationBinding, string, string) (PromotionAutomation, error)
}

// StartPromotionExecution uses the same client token on every wake. When a
// tagged replay loses its acknowledgement, Systems Manager can return a
// duplicate-tag error. A separately scoped, tagged read of the exact token
// must prove the runbook and every input before it can recover the ID.
func StartPromotionExecution(ctx context.Context, provider PromotionProvider, binding AutomationBinding, approval, token string, parameters map[string][]string) (string, error) {
	if !PromotionUUID.MatchString(token) {
		return "", errors.New("invalid Automation client token")
	}
	starter, err := provider.OpenPromotion(ctx, binding, approval, "")
	if err != nil {
		return "", err
	}
	id, err := starter.Start(ctx, token, parameters)
	if err == nil {
		return id, nil
	}
	reader, readErr := provider.OpenPromotion(ctx, binding, approval, token)
	if readErr != nil {
		return "", err
	}
	if _, readErr = reader.Inspect(ctx, token, parameters); readErr != nil {
		return "", err
	}
	return token, nil
}

type promotionSSM interface {
	DescribeDocument(context.Context, *ssm.DescribeDocumentInput, ...func(*ssm.Options)) (*ssm.DescribeDocumentOutput, error)
	StartAutomationExecution(context.Context, *ssm.StartAutomationExecutionInput, ...func(*ssm.Options)) (*ssm.StartAutomationExecutionOutput, error)
	GetAutomationExecution(context.Context, *ssm.GetAutomationExecutionInput, ...func(*ssm.Options)) (*ssm.GetAutomationExecutionOutput, error)
	StopAutomationExecution(context.Context, *ssm.StopAutomationExecutionInput, ...func(*ssm.Options)) (*ssm.StopAutomationExecutionOutput, error)
}

type automationTarget struct {
	client   promotionSSM
	binding  AutomationBinding
	approval string
}

func promotionSessionPolicy(b AutomationBinding, approval, execution string) string {
	base := "arn:aws:ssm:" + b.Region + ":" + b.Account + ":"
	doc, definition := base+"document/"+b.Name, base+"automation-definition/"+b.Name+":"+b.Version
	requestTags := map[string]any{"StringEquals": map[string]string{"aws:RequestTag/JawsPromotion": approval}, "ForAllValues:StringEquals": map[string][]string{"aws:TagKeys": {"JawsPromotion"}}}
	executions := base + "automation-execution/*"
	statements := []map[string]any{
		{"Effect": "Allow", "Action": "ssm:DescribeDocument", "Resource": doc},
		// Systems Manager checks the named document before request tags are
		// available. Restrict start to the enrolled document and restrict the
		// dependent tagging call separately.
		{"Effect": "Allow", "Action": "ssm:StartAutomationExecution", "Resource": []string{doc, definition, executions}},
		{"Effect": "Allow", "Action": "ssm:AddTagsToResource", "Resource": executions, "Condition": requestTags},
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": b.ServiceRole,
			"Condition": map[string]any{"StringEquals": map[string]string{"iam:PassedToService": "ssm.amazonaws.com"}}},
	}
	if execution != "" {
		statements = []map[string]any{
			{"Effect": "Allow", "Action": []string{"ssm:GetAutomationExecution", "ssm:StopAutomationExecution"},
				"Resource":  base + "automation-execution/" + execution,
				"Condition": map[string]any{"StringEquals": map[string]string{"aws:ResourceTag/JawsPromotion": approval}}},
		}
	}
	policy := map[string]any{"Version": "2012-10-17", "Statement": statements}
	data, _ := json.Marshal(policy)
	return string(data)
}

func (a AWS) OpenPromotion(ctx context.Context, b AutomationBinding, approval, execution string) (PromotionAutomation, error) {
	if err := b.Validate(); err != nil || !PromotionUUID.MatchString(approval) || (execution != "" && !PromotionUUID.MatchString(execution)) {
		return nil, errors.New("invalid promotion execution authority")
	}
	policy := promotionSessionPolicy(b, approval, execution)
	if len(policy) > 2048 {
		return nil, errors.New("promotion session policy exceeds the STS limit")
	}
	cfg := a.Config
	cfg.Region = b.Region
	const session = "jaws-promotion"
	cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(stsClient(cfg), b.Role, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName, o.Policy, o.Duration = session, aws.String(policy), 15*time.Minute
	}))
	id, err := stsClient(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("authenticate promotion role: %w", err)
	}
	if aws.ToString(id.Account) != b.Account || aws.ToString(id.Arn) != assumedARN(b.Account, b.Role, session) {
		return nil, errors.New("promotion account or role differs from binding")
	}
	client := ssm.NewFromConfig(cfg, func(o *ssm.Options) { o.BaseEndpoint = nil })
	return &automationTarget{client: client, binding: b, approval: approval}, nil
}

func (t *automationTarget) Start(ctx context.Context, token string, params map[string][]string) (string, error) {
	if !PromotionUUID.MatchString(token) || ctx.Err() != nil {
		return "", errors.New("invalid token or expired dispatch context")
	}
	b := t.binding
	version := aws.String(b.Version)
	metadata, err := t.client.DescribeDocument(ctx, &ssm.DescribeDocumentInput{Name: aws.String(b.Name), DocumentVersion: version})
	if err != nil {
		return "", err
	}
	doc := metadata.Document
	if doc == nil || aws.ToString(doc.Owner) != b.Account || aws.ToString(doc.Name) != b.Name ||
		aws.ToString(doc.DocumentVersion) != b.Version || aws.ToString(doc.Hash) != b.SHA256 ||
		doc.HashType != ssmtypes.DocumentHashTypeSha256 || doc.DocumentType != ssmtypes.DocumentTypeAutomation ||
		doc.Status != ssmtypes.DocumentStatusActive {
		return "", errors.New("Automation document differs from reviewed pin")
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	out, err := t.client.StartAutomationExecution(ctx, &ssm.StartAutomationExecutionInput{
		DocumentName: aws.String(b.Name), DocumentVersion: version, ClientToken: aws.String(token), Parameters: params,
		Tags: []ssmtypes.Tag{{Key: aws.String("JawsPromotion"), Value: aws.String(t.approval)}},
	}, func(o *ssm.Options) { o.Retryer = aws.NopRetryer{} })
	if err != nil {
		return "", err
	}
	execution := aws.ToString(out.AutomationExecutionId)
	if !PromotionUUID.MatchString(execution) {
		return "", errors.New("Automation did not return a durable execution ID")
	}
	return execution, nil
}

func (t *automationTarget) Inspect(ctx context.Context, id string, expected map[string][]string) (PromotionExecution, error) {
	out, err := t.client.GetAutomationExecution(ctx, &ssm.GetAutomationExecutionInput{AutomationExecutionId: aws.String(id)})
	if err != nil {
		return PromotionExecution{}, err
	}
	value := out.AutomationExecution
	if value == nil || aws.ToString(value.AutomationExecutionId) != id || aws.ToString(value.DocumentName) != t.binding.Name ||
		aws.ToString(value.DocumentVersion) != t.binding.Version {
		return PromotionExecution{}, errors.New("Automation execution identity drift")
	}
	for key, want := range expected {
		got := value.Parameters[key]
		if len(want) != 1 || len(got) != 1 || got[0] != want[0] {
			return PromotionExecution{}, errors.New("Automation execution parameter drift")
		}
	}
	result := PromotionExecution{Status: string(value.AutomationExecutionStatus), Output: value.Outputs}
	if value.ExecutionStartTime != nil {
		result.Start = *value.ExecutionStartTime
	}
	if value.ExecutionEndTime != nil {
		result.End = *value.ExecutionEndTime
	}
	return result, nil
}

func (t *automationTarget) Stop(ctx context.Context, id string) error {
	_, err := t.client.StopAutomationExecution(ctx, &ssm.StopAutomationExecutionInput{
		AutomationExecutionId: aws.String(id), Type: ssmtypes.StopTypeCancel,
	}, func(o *ssm.Options) { o.Retryer = aws.NopRetryer{} })
	return err
}
