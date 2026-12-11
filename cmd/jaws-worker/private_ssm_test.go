package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Jaws-Platform/worker/internal/release"
)

type smokeTarget struct {
	observation release.TargetRevision
	deployments [][3]string
	smokes      [][3]string
	applyError  error
	smokeError  error
}

func (f *smokeTarget) Observe(context.Context, string) (release.TargetRevision, error) {
	return f.observation, nil
}

func (f *smokeTarget) Deploy(_ context.Context, attempt, predecessor, image string) error {
	f.deployments = append(f.deployments, [3]string{attempt, predecessor, image})
	return f.applyError
}

func (f *smokeTarget) Smoke(_ context.Context, attempt, image, revision string) (release.SmokeReceipt, error) {
	f.smokes = append(f.smokes, [3]string{attempt, image, revision})
	return release.SmokeReceipt{CommandID: "smoke-command", EvidenceDigest: "sha256:" + strings.Repeat("b", 64)}, f.smokeError
}

func TestSSMLostApplyReplyReconcilesOriginalAttempt(t *testing.T) {
	const repository = "111111111111.dkr.ecr.us-east-1.amazonaws.com/fixture"
	baseline := repository + "@sha256:" + strings.Repeat("c", 64)
	target := &smokeTarget{
		observation: release.TargetRevision{State: "ready", Image: baseline, Revision: "old", Attempt: "initial"},
		applyError:  errors.New("lost provider reply"),
	}
	claim := ssmClaim{Action: "deploy", Attempt: "original-attempt", Version: 1, Digest: "sha256:" + strings.Repeat("d", 64)}
	expectedImage := repository + "@" + claim.Digest
	ctx := context.Background()
	if report, err := qualify(ctx, target, repository, claim); err == nil || report != nil {
		t.Fatal("uncertain Apply reported completion")
	}
	claim.Action = "reconcile_deploy"
	claim.Version++
	if report, err := qualify(ctx, target, repository, claim); err != nil || report != nil || len(target.deployments) != 1 {
		t.Fatal("an ambiguous launch must await Observe with no second Apply")
	}
	target.observation = release.TargetRevision{State: "ready", Image: expectedImage, Revision: "new", Attempt: "original-attempt"}
	target.smokeError = errors.New("smoke missed")
	if report, err := qualify(ctx, target, repository, claim); err == nil || report != nil {
		t.Fatal("a missed smoke gate reported completion")
	}
	target.smokeError = nil
	got, err := qualify(ctx, target, repository, claim)
	if err != nil || got.Attempt != claim.Attempt || got.Version != claim.Version || got.Digest != claim.Digest ||
		got.Revision != "new" || got.Command != "smoke-command" || len(target.deployments) != 1 || len(target.smokes) != 3 {
		t.Fatalf("wrong reconciliation: report=%+v target=%+v err=%v", got, target, err)
	}
	if target.deployments[0] != [3]string{claim.Attempt, "old", expectedImage} ||
		target.smokes[2] != [3]string{claim.Attempt, expectedImage, "new"} {
		t.Fatal("provider calls did not preserve attempt, digest and revision")
	}
}

func TestSSMScopeRejectsWrongRunningImage(t *testing.T) {
	const repository = "111111111111.dkr.ecr.us-east-1.amazonaws.com/fixture"
	target := &smokeTarget{observation: release.TargetRevision{State: "ready",
		Image:    "222222222222.dkr.ecr.us-east-1.amazonaws.com/fixture@sha256:" + strings.Repeat("e", 64),
		Revision: "previous", Attempt: "seed"}}
	claim := ssmClaim{Action: "deploy", Attempt: "attempt", Digest: "sha256:" + strings.Repeat("e", 64)}
	if _, err := qualify(context.Background(), target, repository, claim); err == nil || len(target.deployments) != 0 {
		t.Fatal("a predecessor in the wrong repository reached Apply")
	}
	target.observation.Attempt = claim.Attempt
	if _, err := qualify(context.Background(), target, repository, claim); err == nil || len(target.smokes) != 0 {
		t.Fatal("a mismatched running image reached the smoke gate")
	}
}

func TestSSMRefusesApplyWhenOfflinePredecessorCannotPass(t *testing.T) {
	const repository = "111111111111.dkr.ecr.us-east-1.amazonaws.com/fixture"
	target := &smokeTarget{observation: release.TargetRevision{State: "ready",
		Image: repository + "@sha256:" + strings.Repeat("e", 64), Revision: "old", Attempt: "seed"},
		smokeError: errors.New("offline document refused an online target")}
	claim := ssmClaim{Action: "deploy", Attempt: "attempt", Digest: "sha256:" + strings.Repeat("f", 64)}
	if _, err := qualify(context.Background(), target, repository, claim); err == nil || len(target.deployments) != 0 {
		t.Fatal("Apply reached a target without its offline predecessor proof")
	}
}
