package main

import (
	"context"
	"crypto/sha256"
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

var (
	ssmDigest         = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	ssmRoleID         = regexp.MustCompile(`^AROA[A-Z0-9]{12,28}$`)
	ssmWorkerFunction = regexp.MustCompile(`^[0-9]{12}:function:[A-Za-z0-9_-]{1,64}$`)
	ssmWorkerVersion  = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)
	ssmRevision       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
)

type ssmEnrollment struct {
	release.SSMQualificationBinding
	Project           string `json:"project"`
	Deployment        string `json:"deployment"`
	Revision          string `json:"policy_revision"`
	WorkerFunctionARN string `json:"worker_function_arn"`
	WorkerRoleID      string `json:"worker_role_id"`
}

type ssmScope struct {
	Deployment   string `json:"deployment"`
	Revision     string `json:"policy_revision"`
	Repository   string `json:"source_repository"`
	Binding      string `json:"binding_digest"`
	WorkerARN    string `json:"worker_arn"`
	WorkerRoleID string `json:"worker_role_id"`
}

type ssmClaim struct {
	release.OperationWake
	Action   string    `json:"action"`
	Attempt  string    `json:"attempt_id"`
	Version  int64     `json:"claim_version"`
	Digest   string    `json:"digest"`
	Approval *struct{} `json:"approval"`
	Scope    ssmScope  `json:"ssm_scope"`
}

type ssmReport struct {
	Attempt        string `json:"attempt_id"`
	Version        int64  `json:"claim_version"`
	Digest         string `json:"observed_digest"`
	Revision       string `json:"revision"`
	Command        string `json:"gate_command_id"`
	EvidenceDigest string `json:"gate_evidence_digest"`
	Outcome        string `json:"gate_outcome"`
	Failure        string `json:"gate_failure,omitempty"`
}

type privateSSMWorker struct {
	workerFunction string
	api            pausedWorker
	scope          ssmScope
	open           func(context.Context) (release.QualificationTarget, error)
}

func startSSMWorker(api pausedWorker, cfg aws.Config) error {
	raw := []byte(os.Getenv("JAWS_SSM_BINDING"))
	var binding ssmEnrollment
	if len(raw) > 4096 || release.Decode(raw, &binding) != nil || binding.Project != api.project ||
		!privateProject.MatchString(binding.Deployment) || !privateProject.MatchString(binding.Revision) ||
		!ssmRoleID.MatchString(binding.WorkerRoleID) || binding.Validate() != nil {
		return errors.New("invalid private SSM enrollment")
	}
	worker, found := strings.CutPrefix(binding.WorkerFunctionARN, "arn:aws:lambda:"+api.region+":")
	if !found || !ssmWorkerFunction.MatchString(worker) {
		return errors.New("private SSM Worker requires its exact unqualified Lambda ARN")
	}
	cfg.BaseEndpoint = nil
	cfg.EndpointResolver = nil
	cfg.EndpointResolverWithOptions = nil
	provider := release.AWS{Config: cfg}
	w := privateSSMWorker{
		api: api, workerFunction: binding.WorkerFunctionARN,
		scope: ssmScope{Deployment: binding.Deployment, Revision: binding.Revision, Repository: binding.Repository,
			Binding: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), WorkerRoleID: binding.WorkerRoleID},
		open: func(ctx context.Context) (release.QualificationTarget, error) {
			return provider.OpenQualification(ctx, binding.SSMQualificationBinding)
		},
	}
	lambda.Start(w.run)
	return nil
}

func (w privateSSMWorker) run(ctx context.Context, wake release.OperationWake) error {
	invoked, ok := lambdacontext.FromContext(ctx)
	if !ok || wake.Project != w.api.project || !privateOperation.MatchString(wake.OperationID) {
		return errors.New("wake does not match the enrolled project and operation")
	}
	version, found := strings.CutPrefix(invoked.InvokedFunctionArn, w.workerFunction+":")
	if !found || !ssmWorkerVersion.MatchString(version) {
		return errors.New("invoke the enrolled Worker by a published numeric version")
	}
	scope := w.scope
	scope.WorkerARN = invoked.InvokedFunctionArn
	ctx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	status, raw, err := w.api.privatePOST(ctx, wake.OperationID, "claim", struct{}{})
	if err != nil || status == http.StatusNoContent {
		return err
	}
	var claim ssmClaim
	if status != http.StatusOK || release.Decode(raw, &claim) != nil || claim.OperationWake != wake ||
		claim.Scope != scope || claim.Approval != nil || claim.Version < 1 || !privateOperation.MatchString(claim.Attempt) ||
		!ssmDigest.MatchString(claim.Digest) || (claim.Action != "deploy" && claim.Action != "reconcile_deploy") {
		return errors.New("Beacon returned a claim outside the reviewed SSM enrollment")
	}
	target, err := w.open(ctx)
	if err != nil {
		return fmt.Errorf("verify the enrolled SSM account: %w", err)
	}
	report, err := qualify(ctx, target, w.scope.Repository, claim)
	if err != nil || report == nil {
		return err
	}
	status, _, err = w.api.privatePOST(ctx, wake.OperationID, "report", report)
	if err == nil && status != http.StatusNoContent {
		return fmt.Errorf("Beacon SSM report returned HTTP %d", status)
	}
	return err
}

func qualify(ctx context.Context, target release.QualificationTarget, repository string, claim ssmClaim) (*ssmReport, error) {
	image := repository + "@" + claim.Digest
	observed, err := target.Observe(ctx, claim.Attempt)
	if err != nil {
		return nil, fmt.Errorf("observe the enrolled SSM target: %w", err)
	}
	if observed.State != "ready" || !ssmRevision.MatchString(observed.Revision) {
		return nil, errors.New("SSM target has no ready revision")
	}
	if observed.Attempt != claim.Attempt {
		// An expired launch claim can only reconcile, even if SSM's reply was lost.
		if claim.Action != "deploy" {
			return nil, nil
		}
		prefix, digest, ok := strings.Cut(observed.Image, "@")
		if !ok || prefix != repository || !ssmDigest.MatchString(digest) || !ssmRevision.MatchString(observed.Attempt) {
			return nil, errors.New("the running predecessor is outside the enrolled repository")
		}
		proof, err := target.Smoke(ctx, observed.Attempt, observed.Image, observed.Revision)
		if err != nil {
			return nil, fmt.Errorf("verify the retained offline predecessor before Apply: %w", err)
		}
		if proof.Failure != "" {
			return nil, errors.New("the retained predecessor did not pass the offline smoke gate")
		}
		return nil, target.Deploy(ctx, claim.Attempt, observed.Revision, image)
	}
	if observed.Image != image {
		return nil, errors.New("the running attempt returned a different image digest")
	}
	evidence, err := target.Smoke(ctx, claim.Attempt, image, observed.Revision)
	if err != nil {
		return nil, fmt.Errorf("qualify the exact running SSM revision: %w", err)
	}
	outcome := "passed"
	if evidence.Failure != "" {
		outcome = "failed"
	}
	return &ssmReport{Attempt: claim.Attempt, Version: claim.Version, Digest: claim.Digest,
		Revision: observed.Revision, Command: evidence.CommandID, EvidenceDigest: evidence.EvidenceDigest, Outcome: outcome, Failure: evidence.Failure}, nil
}
