package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	awslambda "github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var (
	canaryHex      = regexp.MustCompile("^[a-f0-9]{64}$")
	canaryRevision = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
	canaryVersion  = regexp.MustCompile("^[1-9][0-9]{0,15}$")
	canaryAlias    = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,127}$")
)

type canaryWake struct {
	Project     string `json:"project"`
	OperationID string `json:"operation_id"`
	AttemptID   string `json:"attempt_id"`
	Token       string `json:"token"`
}

type canaryEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type canaryGrant struct {
	RunID               string `json:"run_id"`
	Project             string `json:"project"`
	RequestID           string `json:"request_id"`
	OperationID         string `json:"operation_id"`
	AttemptID           string `json:"attempt_id"`
	WorkerARN           string `json:"worker_arn"`
	FunctionARN         string `json:"function_arn"`
	Alias               string `json:"alias"`
	PredecessorVersion  string `json:"predecessor_version"`
	PredecessorRevision string `json:"predecessor_revision"`
	CandidateVersion    string `json:"candidate_version"`
	CandidateSHA256     string `json:"candidate_sha256"`
	IssuedAt            int64  `json:"issued_at"`
	ExpiresAt           int64  `json:"expires_at"`
}

type canaryBinding struct {
	RunID       string
	WorkerARN   string
	FunctionARN string
	Alias       string
	Key         *rsa.PublicKey
}

type canaryProvider interface {
	GetAlias(context.Context, *awslambda.GetAliasInput, ...func(*awslambda.Options)) (*awslambda.GetAliasOutput, error)
	GetFunctionConfiguration(context.Context, *awslambda.GetFunctionConfigurationInput, ...func(*awslambda.Options)) (*awslambda.GetFunctionConfigurationOutput, error)
	UpdateAlias(context.Context, *awslambda.UpdateAliasInput, ...func(*awslambda.Options)) (*awslambda.UpdateAliasOutput, error)
}

type canaryWorker struct {
	api      pausedWorker
	binding  canaryBinding
	provider canaryProvider
	now      func() time.Time
}

func startCanaryWorker(api pausedWorker, cfg aws.Config) error {
	binding := canaryBinding{
		RunID: os.Getenv("JAWS_CANARY_RUN_ID"), WorkerARN: os.Getenv("JAWS_CANARY_WORKER_ARN"),
		FunctionARN: os.Getenv("JAWS_CANARY_FUNCTION_ARN"), Alias: os.Getenv("JAWS_CANARY_ALIAS"),
	}
	providerRole := os.Getenv("JAWS_CANARY_PROVIDER_ROLE")
	workerParts := strings.Split(binding.WorkerARN, ":")
	if len(workerParts) != 7 || !regexp.MustCompile(`^[0-9]{12}$`).MatchString(workerParts[4]) {
		return errors.New("canary requires the unqualified Worker function ARN")
	}
	account := workerParts[4]
	base := regexp.QuoteMeta("arn:aws:lambda:"+cfg.Region+":"+account+":function:") + "[A-Za-z0-9_-]{1,64}"
	role := regexp.QuoteMeta("arn:aws:iam::"+account+":role/") + "[A-Za-z0-9+=,.@_-]{1,64}"
	if !privateProject.MatchString(binding.RunID) || !canaryAlias.MatchString(binding.Alias) ||
		!regexp.MustCompile("^"+base+"$").MatchString(binding.WorkerARN) ||
		!regexp.MustCompile("^"+base+"$").MatchString(binding.FunctionARN) ||
		binding.FunctionARN == binding.WorkerARN ||
		!regexp.MustCompile("^"+role+"$").MatchString(providerRole) {
		return errors.New("invalid canary Worker, target, or provider role binding")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("JAWS_CANARY_ISSUER_PUBLIC_KEY"))
	if err != nil {
		return errors.New("invalid canary issuer key encoding")
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return errors.New("invalid canary issuer key")
	}
	var ok bool
	binding.Key, ok = key.(*rsa.PublicKey)
	if !ok || !slices.Contains([]int{2048, 3072, 4096}, binding.Key.N.BitLen()) {
		return errors.New("canary issuer requires a KMS RSA public key")
	}
	cfg.Retryer = func() aws.Retryer { return aws.NopRetryer{} }
	cfg.BaseEndpoint = nil
	cfg.EndpointResolver = nil
	cfg.EndpointResolverWithOptions = nil
	issuer := sts.NewFromConfig(cfg, func(options *sts.Options) { options.BaseEndpoint = nil })
	cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(issuer, providerRole))
	worker := canaryWorker{api: api, binding: binding,
		provider: awslambda.NewFromConfig(cfg, func(options *awslambda.Options) { options.BaseEndpoint = nil }),
		now:      time.Now,
	}
	lambda.Start(worker.run)
	return nil
}

func (w canaryWorker) grant(wake canaryWake, envelope canaryEnvelope, invokedARN string) (canaryGrant, error) {
	var grant canaryGrant
	signature, err := base64.StdEncoding.Strict().DecodeString(envelope.Signature)
	digest := sha256.Sum256([]byte(envelope.Payload))
	if err != nil || len(envelope.Payload) > 4096 ||
		rsa.VerifyPKCS1v15(w.binding.Key, crypto.SHA256, digest[:], signature) != nil {
		return grant, errors.New("invalid signed canary authorization")
	}
	if err := json.Unmarshal([]byte(envelope.Payload), &grant); err != nil {
		return grant, errors.New("invalid canary grant payload")
	}
	now := w.now().Unix()
	if grant.RunID != w.binding.RunID || grant.Project != wake.Project || grant.OperationID != wake.OperationID ||
		grant.AttemptID != wake.AttemptID || invokedARN != grant.WorkerARN || !w.invokedVersion(invokedARN) ||
		grant.FunctionARN != w.binding.FunctionARN || grant.Alias != w.binding.Alias || !privateProject.MatchString(grant.RequestID) ||
		!canaryVersion.MatchString(grant.PredecessorVersion) || !canaryVersion.MatchString(grant.CandidateVersion) ||
		grant.PredecessorVersion == grant.CandidateVersion || !canaryRevision.MatchString(grant.PredecessorRevision) ||
		!canaryHex.MatchString(grant.CandidateSHA256) || grant.IssuedAt < now-900 || grant.IssuedAt > now ||
		grant.ExpiresAt <= now || grant.ExpiresAt > grant.IssuedAt+900 {
		return grant, errors.New("canary grant does not match the approved execution")
	}
	return grant, nil
}

func (w canaryWorker) invokedVersion(arn string) bool {
	version, ok := strings.CutPrefix(arn, w.binding.WorkerARN+":")
	return ok && canaryVersion.MatchString(version)
}

func (w canaryWorker) run(ctx context.Context, wake canaryWake) (map[string]string, error) {
	call, ok := lambdacontext.FromContext(ctx)
	if !ok || !w.invokedVersion(call.InvokedFunctionArn) || !canaryRevision.MatchString(call.AwsRequestID) ||
		wake.Project != w.api.project || !privateOperation.MatchString(wake.OperationID) ||
		!privateOperation.MatchString(wake.AttemptID) || !canaryHex.MatchString(wake.Token) {
		return nil, errors.New("invalid canary invocation")
	}
	var envelope canaryEnvelope
	if err := w.api.canaryPOST(ctx, wake.OperationID, "claim", map[string]string{"token": wake.Token}, &envelope); err != nil {
		return nil, err
	}
	grant, err := w.grant(wake, envelope, call.InvokedFunctionArn)
	if err != nil {
		return nil, err
	}
	revision, requestID, err := w.dispatch(ctx, grant)
	if err != nil {
		return nil, err
	}
	if err := w.api.canaryPOST(ctx, wake.OperationID, "report", map[string]string{
		"token": wake.Token, "worker_request_id": call.AwsRequestID,
		"provider_revision": revision, "provider_request_id": requestID,
	}, nil); err != nil {
		return nil, err
	}
	return map[string]string{"status": "canary_completed", "operation_id": wake.OperationID, "provider_revision": revision}, nil
}

func (w canaryWorker) dispatch(ctx context.Context, grant canaryGrant) (string, string, error) {
	function := aws.String(grant.FunctionARN)
	alias := aws.String(grant.Alias)
	before, err := w.provider.GetAlias(ctx, &awslambda.GetAliasInput{FunctionName: function, Name: alias})
	if err != nil || aws.ToString(before.AliasArn) != grant.FunctionARN+":"+grant.Alias ||
		aws.ToString(before.RevisionId) != grant.PredecessorRevision || aws.ToString(before.FunctionVersion) != grant.PredecessorVersion ||
		(before.RoutingConfig != nil && len(before.RoutingConfig.AdditionalVersionWeights) != 0) {
		return "", "", errors.New("canary alias predecessor could not be verified")
	}
	candidate, err := w.provider.GetFunctionConfiguration(ctx, &awslambda.GetFunctionConfigurationInput{
		FunctionName: function, Qualifier: aws.String(grant.CandidateVersion),
	})
	if err != nil {
		return "", "", errors.New("canary candidate version could not be read")
	}
	codeHash, err := base64.StdEncoding.Strict().DecodeString(aws.ToString(candidate.CodeSha256))
	if err != nil || hex.EncodeToString(codeHash) != grant.CandidateSHA256 ||
		aws.ToString(candidate.FunctionArn) != grant.FunctionARN+":"+grant.CandidateVersion ||
		aws.ToString(candidate.Version) != grant.CandidateVersion || w.now().Unix() >= grant.ExpiresAt {
		return "", "", errors.New("canary candidate or expiry does not match signed grant")
	}
	update, err := w.provider.UpdateAlias(ctx, &awslambda.UpdateAliasInput{
		FunctionName: function, Name: alias, FunctionVersion: aws.String(grant.CandidateVersion),
		RevisionId: aws.String(grant.PredecessorRevision),
	})
	if err != nil {
		return "", "", errors.New("canary alias outcome needs reconciliation")
	}
	revision := aws.ToString(update.RevisionId)
	requestID, ok := middleware.GetRequestIDMetadata(update.ResultMetadata)
	if !ok || !canaryRevision.MatchString(requestID) || !canaryRevision.MatchString(revision) ||
		revision == grant.PredecessorRevision || aws.ToString(update.FunctionVersion) != grant.CandidateVersion ||
		aws.ToString(update.AliasArn) != grant.FunctionARN+":"+grant.Alias ||
		(update.RoutingConfig != nil && len(update.RoutingConfig.AdditionalVersionWeights) != 0) {
		return "", "", errors.New("canary alias response needs reconciliation")
	}
	return revision, requestID, nil
}

func (w pausedWorker) canaryPOST(ctx context.Context, operationID, action string, fields map[string]string, destination *canaryEnvelope) error {
	status, value, err := w.privatePOST(ctx, operationID, "canary/"+action, fields)
	if err != nil {
		return err
	}
	if destination == nil && status == http.StatusNoContent {
		return nil
	}
	if destination != nil && status == http.StatusOK && json.Unmarshal(value, destination) == nil {
		return nil
	}
	return fmt.Errorf("Beacon canary %s returned HTTP %d", action, status)
}

func (w pausedWorker) privatePOST(ctx context.Context, operationID, action string, fields any) (int, []byte, error) {
	// Sign the exact HTTP bytes Beacon will receive.
	body, err := json.Marshal(fields)
	if err != nil {
		return 0, nil, err
	}
	path := w.baseURL + "/v1/projects/" + w.project + "/operations/" + operationID + "/" + action
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	credentials, err := w.creds.Retrieve(ctx)
	if err != nil {
		return 0, nil, err
	}
	digest := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(ctx, credentials, req, hex.EncodeToString(digest[:]), "execute-api", w.region, time.Now()); err != nil {
		return 0, nil, err
	}
	// No GetBody or idempotency headers are supplied, preventing client-side POST replay.
	req.GetBody = nil
	response, err := w.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	value, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(value) > 16384 {
		return 0, nil, errors.New("invalid Beacon response body")
	}
	return response.StatusCode, value, nil
}
