package stage

import "github.com/Jaws-Platform/contract/pipeline"

// InstructionSchema names the form of an instruction.
const InstructionSchema = "jaws.step/1"

// Actions that Beacon can ask for.
const (
	ActionPrepare = "prepare"
	ActionDeploy  = "deploy"
	ActionCheck   = "check"
	ActionObserve = "observe"
	ActionRestore = "restore"
)

// Reasons why this Worker refused an action.
const (
	ImageMissing        = "image_missing"
	TargetChanged       = "target_changed"
	NotOurs             = "not_ours"
	EarlierStageChanged = "earlier_stage_changed"
	ApprovalInvalid     = "approval_invalid"
	ApprovalExpired     = "approval_expired"
	ApprovalMismatch    = "approval_mismatch"
)

// Instruction is what a claim returns. Beacon's docs/releases.md defines it.
type Instruction struct {
	Schema           string             `json:"schema"`
	Project          string             `json:"project"`
	Deployment       string             `json:"deployment"`
	OperationID      string             `json:"operation_id"`
	ClaimVersion     int64              `json:"claim_version"`
	Action           string             `json:"action"`
	Stage            string             `json:"stage"`
	Attempt          string             `json:"attempt"`
	DeployAttempt    string             `json:"deploy_attempt"`
	Image            string             `json:"image"`
	ExpectedRevision string             `json:"expected_revision"`
	ReplacesImage    string             `json:"replaces_image"`
	ReplacesRevision string             `json:"replaces_revision"`
	Pipeline         string             `json:"pipeline"`
	Enrollment       string             `json:"enrollment"`
	Approval         *pipeline.Envelope `json:"approval"`
}

// Host is what a host answered before anything was sent to it.
type Host struct {
	State          string `json:"state"`
	Revision       string `json:"revision"`
	Attempt        string `json:"attempt"`
	Image          string `json:"image"` // digest
	RunningSeconds *int64 `json:"running_seconds"`
	Outcome        string `json:"outcome"` // empty when the host could not say
}

// Check is the verdict of the image's own check, with where to find it.
type Check struct {
	Outcome        string `json:"outcome"`
	Reason         string `json:"reason"`
	CommandID      string `json:"command_id"`
	EvidenceDigest string `json:"evidence_digest"`
}

// Report answers one instruction.
type Report struct {
	ClaimVersion int64  `json:"claim_version"`
	Attempt      string `json:"attempt"`
	Sent         bool   `json:"sent"`
	Refused      string `json:"refused"`
	Host         *Host  `json:"host"`
	Check        *Check `json:"check"`
}
