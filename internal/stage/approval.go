package stage

import (
	"time"

	"github.com/Jaws-Platform/contract/pipeline"
)

// approval verifies the signature an instruction carries for a stage with an
// approver, and that it names this release and stage exactly. The caller
// compares the image. It returns the reason to refuse, or an empty string.
func (e Enrollment) approval(stage int, i Instruction) (pipeline.Approval, string) {
	approver := e.Stages[stage].Approver
	if i.Approval == nil {
		return pipeline.Approval{}, ApprovalInvalid
	}
	a, err := pipeline.Verify(*i.Approval, approver.key)
	if err != nil {
		return a, ApprovalInvalid
	}
	want := a
	want.Project, want.Deployment, want.Release, want.Stage = e.Project, e.Deployment, i.OperationID, e.Stages[stage].Name
	want.Attempt, want.Approver, want.Pipeline = i.DeployAttempt, approver.Name, i.Pipeline
	want.Enrollment, want.ReplacesImage, want.ReplacesRevision = e.Digest, i.ReplacesImage, i.ReplacesRevision
	if a != want {
		return a, ApprovalMismatch
	}
	return a, ""
}

// deployRefused returns why a deploy that the host has not begun may not
// begin, or an empty string. The enrollment says whether a stage needs an
// approval. Beacon cannot change that.
func (e Enrollment) deployRefused(stage int, i Instruction, now time.Time) string {
	if e.Stages[stage].Approver == nil {
		if i.Approval != nil {
			return ApprovalInvalid // Beacon and the enrollment disagree.
		}
		return ""
	}
	a, refused := e.approval(stage, i)
	switch {
	case refused != "":
		return refused
	case a.Image != i.Image:
		return ApprovalMismatch
	case now.Unix() >= a.ExpiresAt:
		return ApprovalExpired
	}
	return ""
}

// restoreAllowed reports whether a stage may go back to an image. The approval
// of the deploy covers it, with no expiry, because going back must always be
// possible.
func (e Enrollment) restoreAllowed(stage int, i Instruction) bool {
	if i.Image != i.ReplacesImage {
		return false
	}
	if e.Stages[stage].Approver == nil {
		return true
	}
	_, refused := e.approval(stage, i)
	return refused == ""
}
