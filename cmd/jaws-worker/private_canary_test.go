package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awslambda "github.com/aws/aws-sdk-go-v2/service/lambda"
)

const (
	canaryTestWorker   = "arn:aws:lambda:us-east-1:111122223333:function:worker"
	canaryTestFunction = "arn:aws:lambda:us-east-1:111122223333:function:target"
)

type canaryTestProvider struct {
	t            *testing.T
	updates      int
	fail         bool
	priorVersion string
}

func (p *canaryTestProvider) GetAlias(context.Context, *awslambda.GetAliasInput, ...func(*awslambda.Options)) (*awslambda.GetAliasOutput, error) {
	return &awslambda.GetAliasOutput{AliasArn: aws.String(canaryTestFunction + ":qualify"),
		FunctionVersion: aws.String(p.priorVersion), RevisionId: aws.String("revision-old")}, nil
}

func (p *canaryTestProvider) GetFunctionConfiguration(context.Context, *awslambda.GetFunctionConfigurationInput, ...func(*awslambda.Options)) (*awslambda.GetFunctionConfigurationOutput, error) {
	hash := sha256.Sum256([]byte("candidate"))
	return &awslambda.GetFunctionConfigurationOutput{FunctionArn: aws.String(canaryTestFunction + ":2"),
		Version: aws.String("2"), CodeSha256: aws.String(base64.StdEncoding.EncodeToString(hash[:]))}, nil
}

func (p *canaryTestProvider) UpdateAlias(_ context.Context, input *awslambda.UpdateAliasInput, _ ...func(*awslambda.Options)) (*awslambda.UpdateAliasOutput, error) {
	p.updates++
	if aws.ToString(input.RevisionId) != "revision-old" || aws.ToString(input.FunctionVersion) != "2" ||
		aws.ToString(input.FunctionName) != canaryTestFunction || aws.ToString(input.Name) != "qualify" {
		p.t.Errorf("unbound alias update")
	}
	if p.fail {
		return nil, errors.New("lost acknowledgement")
	}
	out := &awslambda.UpdateAliasOutput{AliasArn: aws.String(canaryTestFunction + ":qualify"),
		FunctionVersion: aws.String("2"), RevisionId: aws.String("revision-new")}
	middleware.SetRequestIDMetadata(&out.ResultMetadata, "provider-request")
	return out, nil
}

func TestCanaryWorkerOneClaimOneRevisionCheckedAction(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	wake := canaryWake{Project: "orchard", OperationID: "12345678-1234-1234-1234-123456789abc",
		AttemptID: "12345678-1234-1234-1234-123456789abd", Token: strings.Repeat("a", 64)}
	ctx := lambdacontext.NewContext(context.Background(), &lambdacontext.LambdaContext{
		InvokedFunctionArn: canaryTestWorker + ":7", AwsRequestID: "request-id",
	})
	candidate := sha256.Sum256([]byte("candidate"))
	grant := canaryGrant{
		RunID: "trial", Project: wake.Project, RequestID: "fixture", OperationID: wake.OperationID,
		AttemptID: wake.AttemptID, WorkerARN: canaryTestWorker + ":7", FunctionARN: canaryTestFunction, Alias: "qualify",
		PredecessorVersion: "1", PredecessorRevision: "revision-old", CandidateVersion: "2",
		CandidateSHA256: fmt.Sprintf("%x", candidate), IssuedAt: now.Unix() - 1, ExpiresAt: now.Unix() + 60,
	}
	cases := []struct {
		name        string
		tweak       func(*canaryGrant)
		prior       string
		lost        bool
		wantAttempt int
		wantReport  int32
	}{
		{name: "success", prior: "1", wantAttempt: 1, wantReport: 1},
		{name: "expired", prior: "1", tweak: func(g *canaryGrant) { g.ExpiresAt = now.Unix() }},
		{name: "other attempt", prior: "1", tweak: func(g *canaryGrant) { g.AttemptID = "other" }},
		{name: "other target", prior: "1", tweak: func(g *canaryGrant) { g.FunctionARN += "-other" }},
		{name: "other Worker version", prior: "1", tweak: func(g *canaryGrant) { g.WorkerARN = canaryTestWorker + ":8" }},
		{name: "other candidate digest", prior: "1", tweak: func(g *canaryGrant) { g.CandidateSHA256 = strings.Repeat("1", 64) }},
		{name: "stale alias", prior: "3"},
		{name: "lost provider acknowledgement", prior: "1", lost: true, wantAttempt: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bound := grant
			if tc.tweak != nil {
				tc.tweak(&bound)
			}
			payload, err := json.Marshal(bound)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(payload)
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			var claims, reports atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
					t.Error("unsigned Worker request")
				}
				if strings.HasSuffix(r.URL.Path, "/claim") {
					if claims.Add(1) > 1 {
						w.WriteHeader(http.StatusConflict)
						return
					}
					err := json.NewEncoder(w).Encode(canaryEnvelope{Payload: string(payload), Signature: base64.StdEncoding.EncodeToString(signature)})
					if err != nil {
						t.Error(err)
					}
					return
				}
				reports.Add(1)
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || body["provider_revision"] != "revision-new" ||
					body["worker_request_id"] != "request-id" || body["provider_request_id"] != "provider-request" ||
					body["token"] != wake.Token {
					t.Error("invalid canary report")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			provider := &canaryTestProvider{t: t, fail: tc.lost, priorVersion: tc.prior}
			worker := canaryWorker{
				api: pausedWorker{project: "orchard", baseURL: server.URL, region: "us-east-1",
					creds: credentials.NewStaticCredentialsProvider("fake", "fake", ""), client: server.Client()},
				binding:  canaryBinding{RunID: "trial", WorkerARN: canaryTestWorker, FunctionARN: canaryTestFunction, Alias: "qualify", Key: &key.PublicKey},
				provider: provider, now: func() time.Time { return now },
			}
			result, err := worker.run(ctx, wake)
			if tc.wantReport == 1 {
				if err != nil || result["status"] != "canary_completed" {
					t.Fatalf("canary did not complete: %v", err)
				}
			} else if err == nil {
				t.Fatal("canary unexpectedly completed")
			}
			if _, err := worker.run(ctx, wake); err == nil {
				t.Fatal("duplicated wake obtained a claim")
			}
			if provider.updates != tc.wantAttempt || reports.Load() != tc.wantReport {
				t.Fatalf("got %d updates, %d reports", provider.updates, reports.Load())
			}
		})
	}
}
