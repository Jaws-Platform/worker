package release

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Jaws-Platform/worker/internal/stage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

var (
	hostStates = []string{"ready", "busy", "stopped", "uncertain"}
	// An empty outcome means that the host could not say.
	hostOutcomes = []string{"", "unknown", "open", "ready", "rejected", "failed", "rolled-back"}
	checkReason  = regexp.MustCompile(`^[a-z_]{0,64}$`)
	pinnedDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ssmCommandID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
)

// stageTarget reaches one stage's host and registry.
type stageTarget struct {
	host     ssmTarget
	registry *ecr.Client
	stage    stage.Stage
	check    *Document
}

// Stages reaches the stages of an enrollment in one region, each with its own
// role.
func (a AWS) Stages(region string) stage.Opener {
	return func(ctx context.Context, s stage.Stage) (stage.Target, error) {
		return a.openStage(ctx, region, s)
	}
}

func (a AWS) openStage(ctx context.Context, region string, s stage.Stage) (*stageTarget, error) {
	role := "arn:aws:iam::" + s.Account + ":" + s.Role
	cfg := a.Config
	cfg.Region = region
	const session = "jaws-release-target"
	cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(stsClient(cfg), role, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = session
		o.Policy = aws.String(stageSessionPolicy(region, s))
		o.Duration = 15 * time.Minute
	}))
	id, err := stsClient(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("authenticate the role of stage %s: %w", s.Name, err)
	}
	if aws.ToString(id.Account) != s.Account || aws.ToString(id.Arn) != assumedARN(s.Account, role, session) {
		return nil, fmt.Errorf("stage %s answered as another account or role", s.Name)
	}
	pinned := func(d stage.Document) Document {
		return Document{ARN: s.DocumentARN(region, d), Version: d.Version, SHA256: d.SHA256}
	}
	t := &stageTarget{
		host: ssmTarget{
			client:  ssm.NewFromConfig(cfg, func(o *ssm.Options) { o.BaseEndpoint = nil }),
			binding: Target{Region: region, Role: role, Instance: s.Instance, Observe: pinned(s.Observe), Apply: pinned(s.Apply)},
		},
		registry: ecr.NewFromConfig(cfg, func(o *ecr.Options) { o.BaseEndpoint = nil }),
		stage:    s,
	}
	if s.Check != nil {
		check := pinned(*s.Check)
		t.check = &check
	}
	return t, nil
}

// stageSessionPolicy limits a session to the stage's own documents, instance
// and repository, even when the role may do more.
func stageSessionPolicy(region string, s stage.Stage) string {
	commands := []string{s.DocumentARN(region, s.Observe), s.DocumentARN(region, s.Apply)}
	if s.Check != nil {
		commands = append(commands, s.DocumentARN(region, *s.Check))
	}
	commands = append(commands, "arn:aws:ec2:"+region+":"+s.Account+":instance/"+s.Instance)
	policy, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{
		{"Effect": "Allow", "Action": "ssm:SendCommand", "Resource": commands},
		{"Effect": "Allow", "Action": "ssm:GetCommandInvocation", "Resource": "*",
			"Condition": map[string]any{"StringEquals": map[string]string{"aws:RequestedRegion": region}}},
		{"Effect": "Allow", "Action": "ecr:DescribeImages", "Resource": "arn:aws:ecr:" + region + ":" + s.Account + ":repository/" + repositoryName(s)},
	}})
	return string(policy)
}

func repositoryName(s stage.Stage) string {
	_, name, _ := strings.Cut(s.Repository, "/")
	return name
}

func (t *stageTarget) Present(ctx context.Context, image string) (bool, error) {
	out, err := t.registry.DescribeImages(ctx, &ecr.DescribeImagesInput{
		RegistryId: aws.String(t.stage.Account), RepositoryName: aws.String(repositoryName(t.stage)),
		ImageIds: []ecrtypes.ImageIdentifier{{ImageDigest: aws.String(image)}},
	})
	var missing *ecrtypes.ImageNotFoundException
	switch {
	case errors.As(err, &missing):
		return false, nil
	case err != nil:
		return false, err
	case len(out.ImageDetails) != 1 || aws.ToString(out.ImageDetails[0].ImageDigest) != image:
		return false, errors.New("the registry described another image")
	}
	return true, nil
}

func (t *stageTarget) Observe(ctx context.Context, attempt string) (stage.Host, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	id, err := t.host.send(ctx, t.host.binding.Observe, attempt, map[string][]string{})
	if err != nil {
		return stage.Host{}, err
	}
	out, err := t.host.await(ctx, t.host.binding.Observe, id)
	if err != nil {
		return stage.Host{}, err
	}
	return t.decodeHost(aws.ToString(out.StandardOutputContent))
}

// decodeHost reads what host adapter v0.5.0 prints. It refuses anything that
// Beacon would refuse, so that a faulty host counts as a silent one.
func (t *stageTarget) decodeHost(raw string) (stage.Host, error) {
	var answer struct {
		State    string          `json:"state"`
		Revision string          `json:"revision"`
		Attempt  string          `json:"attempt"`
		Image    string          `json:"image"`
		Seconds  json.RawMessage `json:"running_seconds"`
		Outcome  json.RawMessage `json:"outcome"`
	}
	h := stage.Host{}
	// An adapter older than v0.5.0 leaves the last two out, where this one
	// writes null. Unmarshal refuses a member that is not there.
	if len(raw) > 4096 || Decode([]byte(raw), &answer) != nil ||
		json.Unmarshal(answer.Seconds, &h.RunningSeconds) != nil || json.Unmarshal(answer.Outcome, &h.Outcome) != nil {
		return stage.Host{}, errors.New("the host's answer is not what adapter v0.5.0 prints")
	}
	h.State, h.Revision, h.Attempt = answer.State, answer.Revision, answer.Attempt
	if !slices.Contains(hostStates, h.State) || !slices.Contains(hostOutcomes, h.Outcome) || h.RunningSeconds != nil && *h.RunningSeconds < 0 {
		return stage.Host{}, errors.New("the host is in an unknown state")
	}
	if h.State == "busy" || h.State == "uncertain" {
		if h.Revision != "" || h.Attempt != "" || answer.Image != "" {
			return stage.Host{}, errors.New("the host names a revision that it is not sure of")
		}
		return h, nil
	}
	// What has another repository in front stays whole, and is not a digest.
	h.Image = strings.TrimPrefix(answer.Image, t.stage.Repository+"@")
	if !pinnedDigest.MatchString(h.Image) || !label.MatchString(h.Revision) || !label.MatchString(h.Attempt) {
		return stage.Host{}, errors.New("the host does not name a revision of the stage's repository")
	}
	return h, nil
}

func (t *stageTarget) Apply(ctx context.Context, attempt, expected, image, mode string) (bool, error) {
	_, err := t.host.send(ctx, t.host.binding.Apply, attempt, map[string][]string{
		"ExpectedRevision": {expected}, "Image": {t.stage.Repository + "@" + image}, "Mode": {mode},
	})
	return !refusedByAWS(err), err
}

// refusedByAWS reports whether Systems Manager answered that it did not take a
// command. After any other error the host may still receive it.
func refusedByAWS(err error) bool {
	var named smithy.APIError
	var response *smithyhttp.ResponseError
	if !errors.As(err, &named) || !errors.As(err, &response) {
		return false
	}
	code := response.HTTPStatusCode()
	return code >= 400 && code < 500 && code != http.StatusRequestTimeout
}

func (t *stageTarget) Check(ctx context.Context, attempt, image, revision string) (*stage.Check, error) {
	if t.check == nil {
		return nil, errors.New("the stage has no check")
	}
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	image = t.stage.Repository + "@" + image
	id, err := t.host.send(ctx, *t.check, attempt, map[string][]string{"Image": {image}})
	if err != nil {
		return nil, err
	}
	if !ssmCommandID.MatchString(id) {
		return nil, errors.New("SSM returned an invalid command ID")
	}
	out, err := t.host.await(ctx, *t.check, id)
	if out == nil {
		return nil, err
	}
	raw := aws.ToString(out.StandardOutputContent)
	verdict, ok := decodeVerdict(raw, attempt, image, revision)
	// The host's command ends with 0 for a pass and with 1 for a failure.
	ended := map[string]ssmtypes.CommandInvocationStatus{
		"passed": ssmtypes.CommandInvocationStatusSuccess, "failed": ssmtypes.CommandInvocationStatusFailed,
	}[verdict.Outcome]
	if !ok || out.Status != ended || (out.ResponseCode == 0) != (verdict.Outcome == "passed") {
		return nil, fmt.Errorf("command %s ended %s without a verdict", id, out.Status)
	}
	verdict.CommandID, verdict.EvidenceDigest = id, reportDigest(raw)
	return &verdict, nil
}

// decodeVerdict reads the host's own members of a check report. The output of
// the image's check, in details, is project text: the evidence digest covers
// it, and nothing reads it here.
func decodeVerdict(raw, attempt, image, revision string) (stage.Check, bool) {
	var report struct {
		State       string `json:"state"`
		Outcome     string `json:"outcome"`
		Attempt     string `json:"attempt"`
		Image       string `json:"image"`
		Revision    string `json:"revision"`
		NetworkMode string `json:"network_mode"`
		Check       struct {
			Reason string `json:"reason"`
		} `json:"check"`
	}
	if len(raw) > 8192 || json.Unmarshal([]byte(raw), &report) != nil || report.State != "ready" || report.Attempt != attempt ||
		report.Image != image || report.Revision != revision || report.NetworkMode != "none" {
		return stage.Check{}, false
	}
	outcome, known := map[string]string{"pass": "passed", "fail": "failed"}[report.Outcome]
	if !checkReason.MatchString(report.Check.Reason) {
		report.Check.Reason = "" // The verdict stands without its reason.
	}
	return stage.Check{Outcome: outcome, Reason: report.Check.Reason}, known
}

// reportDigest is the evidence digest of a host's exact report.
func reportDigest(raw string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw)))
}
