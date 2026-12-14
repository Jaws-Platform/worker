package stage

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/Jaws-Platform/contract/pipeline"
)

const (
	releaseID = "10000000-0000-4000-8000-000000000001"
	attemptA  = "20000000-0000-4000-8000-00000000000a"
	attemptB  = "20000000-0000-4000-8000-00000000000b"
)

var now = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func digest(char string) string { return "sha256:" + hash(char) }

// instruction is what Beacon hands out for a step of a stage that runs image a.
func instruction(e Enrollment, stage, action string) Instruction {
	i := Instruction{Schema: InstructionSchema, Project: "weather", Deployment: "release", OperationID: releaseID, ClaimVersion: 1,
		Action: action, Stage: stage, Attempt: attemptA, DeployAttempt: attemptA, Image: digest("b"), ReplacesImage: digest("a"),
		ReplacesRevision: "rev-old", ExpectedRevision: "rev-old", Pipeline: digest("7"), Enrollment: e.Digest}
	if action == ActionRestore {
		i.Attempt, i.Image, i.ExpectedRevision = pipeline.RestoreAttempt(attemptA, 1), digest("a"), "rev-new"
	}
	return i
}

func signed(t *testing.T, e Enrollment, key ed25519.PrivateKey, change func(*pipeline.Approval)) *pipeline.Envelope {
	t.Helper()
	a := pipeline.Approval{Schema: pipeline.ApprovalSchema, Project: "weather", Deployment: "release", Release: releaseID, Stage: "prod",
		Attempt: attemptA, Approver: "platform-owner", Image: digest("b"), Pipeline: digest("7"), Enrollment: e.Digest,
		ReplacesImage: digest("a"), ReplacesRevision: "rev-old", ApprovedAt: now.Add(-time.Hour).Unix(), ExpiresAt: now.Add(time.Second).Unix()}
	if change != nil {
		change(&a)
	}
	envelope, err := pipeline.Sign(a, key)
	if err != nil {
		t.Fatal(err)
	}
	return &envelope
}

func TestAnApprovalAllowsOneDeployAndItsRestore(t *testing.T) {
	e := enrolled(t)
	deploy, restore := instruction(e, "prod", ActionDeploy), instruction(e, "prod", ActionRestore)
	deploy.Approval = signed(t, e, ownerKey, nil)
	restore.Approval = deploy.Approval
	if refused := e.deployRefused(1, deploy, now); refused != "" {
		t.Fatal(refused)
	}
	if !e.restoreAllowed(1, restore) {
		t.Fatal("the approved restore is refused")
	}

	for name, change := range map[string]func(*pipeline.Approval){
		"project":           func(a *pipeline.Approval) { a.Project = "other" },
		"deployment":        func(a *pipeline.Approval) { a.Deployment = "other" },
		"release":           func(a *pipeline.Approval) { a.Release = attemptB },
		"stage":             func(a *pipeline.Approval) { a.Stage = "dev" },
		"attempt":           func(a *pipeline.Approval) { a.Attempt = attemptB },
		"approver":          func(a *pipeline.Approval) { a.Approver = "someone" },
		"image":             func(a *pipeline.Approval) { a.Image = digest("c") },
		"pipeline":          func(a *pipeline.Approval) { a.Pipeline = digest("c") },
		"enrollment":        func(a *pipeline.Approval) { a.Enrollment = digest("c") },
		"replaces_image":    func(a *pipeline.Approval) { a.ReplacesImage = digest("c") },
		"replaces_revision": func(a *pipeline.Approval) { a.ReplacesRevision = "rev-c" },
	} {
		deploy.Approval = signed(t, e, ownerKey, change)
		restore.Approval = deploy.Approval
		if refused := e.deployRefused(1, deploy, now); refused != ApprovalMismatch {
			t.Errorf("%s: %q", name, refused)
		}
		if name != "image" && e.restoreAllowed(1, restore) {
			t.Errorf("%s: the restore was allowed", name)
		}
	}
}

func TestApprovalRefusals(t *testing.T) {
	e := enrolled(t)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	good := signed(t, e, ownerKey, nil)
	for name, tc := range map[string]struct {
		envelope *pipeline.Envelope
		at       time.Time
		want     string
	}{
		"missing":              {nil, now, ApprovalInvalid},
		"another key":          {signed(t, e, other, nil), now, ApprovalInvalid},
		"no signature":         {&pipeline.Envelope{Payload: good.Payload}, now, ApprovalInvalid},
		"changed afterwards":   {&pipeline.Envelope{Payload: strings.Replace(good.Payload, "A", "B", 1), Signature: good.Signature}, now, ApprovalInvalid},
		"the second it ends":   {good, now.Add(time.Second), ApprovalExpired},
		"a second before that": {good, now, ""},
	} {
		i := instruction(e, "prod", ActionDeploy)
		i.Approval = tc.envelope
		if refused := e.deployRefused(1, i, tc.at); refused != tc.want {
			t.Errorf("%s: %q, want %q", name, refused, tc.want)
		}
	}
	// Going back must always be possible, so a restore has no expiry. It is
	// never given the time.
	restore := instruction(e, "prod", ActionRestore)
	restore.Approval = good
	restore.Image = digest("c")
	if e.restoreAllowed(1, restore) {
		t.Error("a restore to an image that was not signed as replaced")
	}
	restore.Image, restore.Approval = digest("a"), nil
	if e.restoreAllowed(1, restore) {
		t.Error("a restore without the approval")
	}
}

func TestAStageWithoutAnApprover(t *testing.T) {
	e := enrolled(t)
	i := instruction(e, "dev", ActionDeploy)
	if refused := e.deployRefused(0, i, now); refused != "" {
		t.Fatal(refused)
	}
	if !e.restoreAllowed(0, instruction(e, "dev", ActionRestore)) {
		t.Fatal("a restore in a stage without an approver is refused")
	}
	i.Approval = signed(t, e, ownerKey, nil)
	if refused := e.deployRefused(0, i, now); refused != ApprovalInvalid {
		t.Fatalf("Beacon and the enrollment disagree, and the deploy goes on: %q", refused)
	}
}
