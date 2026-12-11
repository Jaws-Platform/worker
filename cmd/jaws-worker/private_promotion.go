package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/aws/aws-sdk-go-v2/aws"
)

var promotionDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type promotionBinding struct {
	OperationID            string                    `json:"operation_id"`
	Digest                 string                    `json:"digest"`
	HeldPolicyDigest       string                    `json:"held_policy_digest"`
	PolicyDigest           string                    `json:"policy_digest"`
	StrengthEvidenceDigest string                    `json:"strength_evidence_digest,omitempty"`
	PolicyEvidenceDigest   string                    `json:"policy_evidence_digest,omitempty"`
	RecoveryDigest         string                    `json:"recovery_digest"`
	OwnerPublicKey         string                    `json:"owner_public_key"`
	Forward                release.AutomationBinding `json:"forward"`
	Recovery               release.AutomationBinding `json:"recovery"`
}

type promotionApproval struct {
	Project                string    `json:"project"`
	OperationID            string    `json:"operation_id"`
	ApprovalID             string    `json:"approval_id"`
	Digest                 string    `json:"digest"`
	HeldPolicyDigest       string    `json:"held_policy_digest"`
	ExecutionBindingDigest string    `json:"execution_binding_digest"`
	StrengthEvidenceDigest string    `json:"strength_evidence_digest,omitempty"`
	PolicyEvidenceDigest   string    `json:"policy_evidence_digest,omitempty"`
	ApprovedAt             time.Time `json:"approved_at"`
	ExecuteBefore          time.Time `json:"execute_before"`
	RecoverBefore          time.Time `json:"recover_before"`
}

type promotionClaim struct {
	Phase              string `json:"phase"`
	Version            int    `json:"version"`
	ExecutionID        string `json:"execution_id"`
	ForwardExecutionID string `json:"forward_execution_id"`
	ClientToken        string `json:"client_token"`
	Envelope           struct {
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	} `json:"envelope"`
}

type promotionReport struct {
	Promotion      bool   `json:"promotion"`
	Phase          string `json:"phase"`
	Version        int    `json:"version"`
	ApprovalID     string `json:"approval_id"`
	ExecutionID    string `json:"execution_id"`
	Outcome        string `json:"outcome"`
	EvidenceDigest string `json:"evidence_digest"`
}

type promotionWorker struct {
	api     pausedWorker
	binding promotionBinding
	sha     string
	key     ed25519.PublicKey
	cloud   release.PromotionProvider
	now     func() time.Time
}

func validPromotionEvidence(policy, strength string) bool {
	return (strength == "" && promotionDigest.MatchString(policy)) ||
		(policy == "" && promotionDigest.MatchString(strength))
}

func preparePromotion(api pausedWorker, config []byte, provider release.PromotionProvider) (promotionWorker, error) {
	var b promotionBinding
	if len(config) > 3500 || release.Decode(config, &b) != nil || !release.PromotionUUID.MatchString(b.OperationID) ||
		!promotionDigest.MatchString(b.Digest) || !promotionDigest.MatchString(b.HeldPolicyDigest) ||
		!promotionDigest.MatchString(b.PolicyDigest) || !validPromotionEvidence(b.PolicyEvidenceDigest, b.StrengthEvidenceDigest) ||
		!promotionDigest.MatchString(b.RecoveryDigest) || b.Forward.Validate() != nil || b.Recovery.Validate() != nil ||
		(b.Forward.Account == b.Recovery.Account && b.Forward.Region == b.Recovery.Region && b.Forward.Name == b.Recovery.Name) {
		return promotionWorker{}, errors.New("invalid protected promotion binding")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(b.OwnerPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return promotionWorker{}, errors.New("promotion requires an exact owner Ed25519 public key")
	}
	return promotionWorker{api: api, binding: b, sha: fmt.Sprintf("sha256:%x", sha256.Sum256(config)), key: key,
		cloud: provider, now: time.Now}, nil
}

func startPromotionWorker(api pausedWorker, cfg aws.Config) error {
	worker, err := preparePromotion(api, []byte(os.Getenv("BEACON_PROMOTION_BINDING")), release.AWS{Config: cfg})
	if err != nil {
		return err
	}
	version := os.Getenv("AWS_LAMBDA_FUNCTION_VERSION")
	if version == "" || version == "$LATEST" {
		return errors.New("promotion requires a numbered Lambda version")
	}
	lambda.Start(func(ctx context.Context, wake release.OperationWake) error {
		invocation, ok := lambdacontext.FromContext(ctx)
		if !ok || !strings.HasSuffix(invocation.InvokedFunctionArn, ":"+version) {
			return errors.New("promotion wake requires the numbered Lambda ARN")
		}
		return worker.run(ctx, wake)
	})
	return nil
}

func phaseToken(approval, phase string) string {
	namespace, _ := hex.DecodeString(strings.ReplaceAll(approval, "-", ""))
	digest := sha1.Sum(append(namespace, phase...))
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func (w promotionWorker) authorize(c promotionClaim, operation string) (promotionApproval, error) {
	var a promotionApproval
	payload, e1 := base64.StdEncoding.Strict().DecodeString(c.Envelope.Payload)
	signature, e2 := base64.StdEncoding.Strict().DecodeString(c.Envelope.Signature)
	if e1 != nil || e2 != nil || len(payload) > 1800 || !ed25519.Verify(w.key, payload, signature) || release.Decode(payload, &a) != nil {
		return a, errors.New("owner promotion signature is invalid")
	}
	if a.Project != w.api.project || a.OperationID != operation || a.Digest != w.binding.Digest ||
		a.HeldPolicyDigest != w.binding.HeldPolicyDigest || a.ExecutionBindingDigest != w.sha ||
		a.StrengthEvidenceDigest != w.binding.StrengthEvidenceDigest || a.PolicyEvidenceDigest != w.binding.PolicyEvidenceDigest ||
		!release.PromotionUUID.MatchString(a.ApprovalID) ||
		c.Version < 1 || (c.Phase != "forward" && c.Phase != "recovery") || c.ClientToken != phaseToken(a.ApprovalID, c.Phase) ||
		(c.ExecutionID != "" && !release.PromotionUUID.MatchString(c.ExecutionID)) ||
		(c.Phase == "forward" && c.ForwardExecutionID != "") || (c.Phase == "recovery" && !release.PromotionUUID.MatchString(c.ForwardExecutionID)) ||
		a.ApprovedAt.IsZero() || !a.ApprovedAt.Before(a.ExecuteBefore) || !a.ExecuteBefore.Before(a.RecoverBefore) ||
		a.RecoverBefore.Sub(a.ApprovedAt) > 24*time.Hour || w.now().Before(a.ApprovedAt) {
		return a, errors.New("owner approval differs from the protected binding or claim")
	}
	return a, nil
}

func (w promotionWorker) run(ctx context.Context, wake release.OperationWake) error {
	if wake.Project != w.api.project || wake.OperationID != w.binding.OperationID {
		return errors.New("promotion wake differs from the enrolled operation")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	status, raw, err := w.api.privatePOST(ctx, wake.OperationID, "claim", map[string]bool{"promotion": true})
	if err != nil || status == http.StatusNoContent {
		return err
	}
	var claim promotionClaim
	if status != http.StatusOK || release.Decode(raw, &claim) != nil {
		return fmt.Errorf("Beacon promotion claim returned HTTP %d", status)
	}
	approval, err := w.authorize(claim, wake.OperationID)
	if err != nil {
		return err
	}
	report, err := w.advance(ctx, claim, approval)
	if err != nil {
		// A lost response retains the claim identity and the same start token on the next wake.
		return err
	}
	status, _, err = w.api.privatePOST(ctx, wake.OperationID, "report", report)
	if err == nil && status != http.StatusNoContent {
		return fmt.Errorf("Beacon promotion report returned HTTP %d", status)
	}
	return err
}

func (w promotionWorker) advance(ctx context.Context, c promotionClaim, a promotionApproval) (promotionReport, error) {
	r := promotionReport{Promotion: true, Phase: c.Phase, Version: c.Version, ApprovalID: a.ApprovalID,
		ExecutionID: c.ExecutionID, Outcome: "running"}
	binding, gate, expected := w.binding.Forward, a.ExecuteBefore, a.Digest
	if c.Phase == "recovery" {
		binding, gate, expected = w.binding.Recovery, a.RecoverBefore, w.binding.RecoveryDigest
	}
	params := map[string][]string{
		"AutomationAssumeRole": {binding.ServiceRole}, "JawsAttempt": {a.ApprovalID}, "JawsOperation": {a.OperationID},
		"JawsImageDigest": {a.Digest}, "JawsPolicyDigest": {w.binding.PolicyDigest}, "JawsDeadline": {gate.UTC().Format(time.RFC3339Nano)},
		"JawsExpectedDigest": {expected},
	}
	if a.PolicyEvidenceDigest != "" {
		params["JawsPolicyEvidenceDigest"] = []string{a.PolicyEvidenceDigest}
	} else {
		params["JawsStrengthEvidenceDigest"] = []string{a.StrengthEvidenceDigest}
	}
	if c.Phase == "recovery" {
		params["JawsForwardExecution"] = []string{c.ForwardExecutionID}
	}
	for key, value := range binding.Parameters {
		params[key] = []string{value}
	}
	if c.ExecutionID == "" && !w.now().Before(gate) {
		r.Outcome = "hold"
		return r, nil
	}
	if c.ExecutionID == "" {
		startCtx, cancel := context.WithDeadline(ctx, gate)
		defer cancel()
		var err error
		r.ExecutionID, err = release.StartPromotionExecution(startCtx, w.cloud, binding, a.ApprovalID, c.ClientToken, params)
		return r, err
	}
	client, err := w.cloud.OpenPromotion(ctx, binding, a.ApprovalID, c.ExecutionID)
	if err != nil {
		return r, err
	}
	observed, err := client.Inspect(ctx, c.ExecutionID, params)
	if err != nil {
		return r, err
	}
	switch observed.Status {
	case "Success", "CompletedWithSuccess", "Failed", "TimedOut", "Cancelled", "Rejected", "CompletedWithFailure", "Exited":
		// Recover only after AWS confirms a terminal, correctly bound forward run.
		if observed.Start.IsZero() || observed.End.IsZero() || observed.Start.Before(a.ApprovedAt) || observed.End.Before(observed.Start) {
			r.Outcome = "hold"
			return r, nil
		}
		r.Outcome = "failed"
		if observed.Status == "Success" || observed.Status == "CompletedWithSuccess" {
			evidence := outputValue(observed.Output, "EvidenceDigest")
			if observed.End.Before(gate) && promotionDigest.MatchString(evidence) &&
				outputValue(observed.Output, "ObservedDigest") == expected &&
				outputValue(observed.Output, "OtherTargetFenced") == "true" &&
				outputValue(observed.Output, "ArchiveReadbackVerified") == "true" &&
				outputValue(observed.Output, "SingleHealthyTarget") == "true" {
				r.Outcome, r.EvidenceDigest = "passed", evidence
			}
		}
	case "Pending", "InProgress", "Waiting", "Cancelling", "PendingApproval", "Approved", "Scheduled", "RunbookInProgress",
		"PendingChangeCalendarOverride", "ChangeCalendarOverrideApproved", "ChangeCalendarOverrideRejected":
		if !w.now().Before(a.RecoverBefore) {
			r.Outcome = "hold"
		} else if !w.now().Before(gate) && observed.Status != "Cancelling" {
			return r, client.Stop(ctx, c.ExecutionID)
		}
	default:
		r.Outcome = "hold"
	}
	return r, nil
}

func outputValue(outputs map[string][]string, name string) string {
	if values := outputs["JawsReceipt."+name]; len(values) == 1 {
		return values[0]
	}
	return ""
}
