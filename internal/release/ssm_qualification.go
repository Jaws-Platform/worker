package release

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

var ssmCommandID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type SSMQualificationBinding struct {
	Account    string   `json:"account_id"`
	Repository string   `json:"source_repository"`
	Target     Target   `json:"target"`
	Smoke      Document `json:"smoke_document"`
}

func (b SSMQualificationBinding) Validate() error {
	source := b.Account + ".dkr.ecr." + b.Target.Region + ".amazonaws.com/"
	if !b.Target.valid(b.Account) || !ecrSource.MatchString(b.Repository) || !strings.HasPrefix(b.Repository, source) ||
		!b.Smoke.valid(b.Account, b.Target.Region) || b.Smoke.ARN == b.Target.Observe.ARN || b.Smoke.ARN == b.Target.Apply.ARN {
		return errors.New("SSM qualification requires an account-local repository, exact target and three pinned documents")
	}
	return nil
}

type SmokeReceipt struct {
	CommandID      string
	EvidenceDigest string
	Failure        string
}

type QualificationTarget interface {
	DeploymentTarget
	Smoke(ctx context.Context, attempt, image, revision string) (SmokeReceipt, error)
}

func (a AWS) OpenQualification(ctx context.Context, binding SSMQualificationBinding) (QualificationTarget, error) {
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	return a.open(ctx, Stage{ReviewStep: ReviewStep{Account: binding.Account}, Target: binding.Target}, &binding.Smoke)
}

func (t *ssmTarget) Smoke(ctx context.Context, attempt, image, revision string) (SmokeReceipt, error) {
	if t.smoke == nil {
		return SmokeReceipt{}, errors.New("offline smoke document was not enrolled")
	}
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	command, err := t.send(ctx, *t.smoke, attempt, map[string][]string{"Image": {image}})
	if err != nil {
		return SmokeReceipt{}, err
	}
	if !ssmCommandID.MatchString(command) {
		return SmokeReceipt{}, errors.New("SSM returned an invalid smoke command ID")
	}
	result, commandError := t.await(ctx, *t.smoke, command)
	if result == nil {
		return SmokeReceipt{}, commandError
	}
	raw := aws.ToString(result.StandardOutputContent)
	receipt, proofError := decodeSmoke(raw, command, attempt, image, revision)
	if commandError != nil || proofError != nil {
		failure := "invalid_evidence"
		if commandError != nil {
			failure = "command_failed"
		}
		return SmokeReceipt{CommandID: command, EvidenceDigest: smokeDigest(raw), Failure: failure}, nil
	}
	return receipt, nil
}

func decodeSmoke(raw, command, attempt, image, revision string) (SmokeReceipt, error) {
	var report struct {
		State       string `json:"state"`
		Outcome     string `json:"outcome"`
		Attempt     string `json:"attempt"`
		Image       string `json:"image"`
		Revision    string `json:"revision"`
		NetworkMode string `json:"network_mode"`
		Details     struct {
			UCI    bool `json:"uciok"`
			Ready  bool `json:"readyok"`
			Config bool `json:"config_valid"`
			Secret bool `json:"secret_resolved"`
			Game   struct {
				Result    string `json:"result"`
				Moves     int    `json:"moves"`
				PGNDigest string `json:"pgn_sha256"`
			} `json:"self_game"`
		} `json:"details"`
	}
	if len(raw) > 8192 || json.Unmarshal([]byte(raw), &report) != nil || report.State != "ready" ||
		report.Outcome != "pass" || report.Attempt != attempt || report.Image != image ||
		report.Revision != revision || report.NetworkMode != "none" || !report.Details.UCI ||
		!report.Details.Ready || !report.Details.Config || !report.Details.Secret || report.Details.Game.Moves < 2 {
		return SmokeReceipt{}, errors.New("SSM smoke did not verify the enrolled running revision")
	}
	switch report.Details.Game.Result {
	case "1-0", "0-1", "1/2-1/2":
	default:
		return SmokeReceipt{}, errors.New("SSM smoke did not report a completed self-game")
	}
	if digest, found := strings.CutPrefix(report.Details.Game.PGNDigest, "sha256:"); !found || !hexDigest.MatchString(digest) {
		return SmokeReceipt{}, errors.New("SSM smoke did not report the game checksum")
	}
	return SmokeReceipt{CommandID: command, EvidenceDigest: smokeDigest(raw)}, nil
}

func smokeDigest(raw string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw)))
}
