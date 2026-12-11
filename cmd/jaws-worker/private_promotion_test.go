package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

const (
	promotionOperation = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
	approvalID         = "bbbbbbbb-1111-2222-3333-cccccccccccc"
	forwardID          = "cccccccc-1111-2222-3333-dddddddddddd"
	recoveryID         = "dddddddd-1111-2222-3333-eeeeeeeeeeee"
	promotionImage     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	recoveryImage      = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type rehearsedAutomation struct {
	name string
	*rehearsal
}

type rehearsal struct {
	oldRunning, newRunning, lostReply, forwardFails, omitEvidence bool
	started                                                       map[string]string
	startTime                                                     time.Time
	providerCalls, cancelled                                      int
}

func (r *rehearsal) OpenPromotion(_ context.Context, b release.AutomationBinding, approval, _ string) (release.PromotionAutomation, error) {
	if approval != approvalID || (b.Name != "promote-fixture" && b.Name != "recover-fixture") {
		return nil, errors.New("unexpected rehearsal authority")
	}
	r.providerCalls++
	return rehearsedAutomation{name: b.Name, rehearsal: r}, nil
}

func (a rehearsedAutomation) Start(_ context.Context, token string, params map[string][]string) (string, error) {
	if id := a.started[token]; id != "" {
		return id, nil
	}
	if a.name == "promote-fixture" {
		if !a.oldRunning || a.newRunning || params["JawsExpectedDigest"][0] != promotionImage {
			return "", errors.New("fixture cannot safely fence V1")
		}
		a.oldRunning = false
		a.newRunning = true
		a.started[token] = forwardID
		if a.lostReply {
			return "", errors.New("simulated reply loss after launch")
		}
		return forwardID, nil
	}
	if a.oldRunning || !a.newRunning || params["JawsExpectedDigest"][0] != recoveryImage || params["JawsForwardExecution"][0] != forwardID {
		return "", errors.New("fixture cannot safely recover V1")
	}
	a.newRunning = false
	a.oldRunning = true
	a.started[token] = recoveryID
	return recoveryID, nil
}

func (a rehearsedAutomation) Inspect(_ context.Context, id string, _ map[string][]string) (release.PromotionExecution, error) {
	exists := false
	for _, execution := range a.started {
		exists = exists || execution == id
	}
	if !exists {
		return release.PromotionExecution{}, errors.New("fixture execution ID not found")
	}
	observed := promotionImage
	if id == recoveryID {
		observed = recoveryImage
	}
	status := "Success"
	if id == forwardID && a.forwardFails {
		status = "Failed"
	}
	output := map[string][]string{"JawsReceipt.EvidenceDigest": {promotionImage}, "JawsReceipt.ObservedDigest": {observed},
		"JawsReceipt.OtherTargetFenced": {"true"}, "JawsReceipt.ArchiveReadbackVerified": {"true"}, "JawsReceipt.SingleHealthyTarget": {"true"}}
	if id == forwardID && a.omitEvidence {
		delete(output, "JawsReceipt.ArchiveReadbackVerified")
	}
	return release.PromotionExecution{Status: status, Start: a.startTime, End: a.startTime.Add(time.Second), Output: output}, nil
}

func (a rehearsedAutomation) Stop(context.Context, string) error {
	a.cancelled++
	return nil
}

func promotionFixture(t *testing.T, provider *rehearsal, policy ...bool) (promotionWorker, promotionApproval, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	forward := release.AutomationBinding{Account: "111111111111", Region: "us-east-1", Role: "arn:aws:iam::111111111111:role/fixture-caller",
		ServiceRole: "arn:aws:iam::111111111111:role/fixture-runbook", Name: "promote-fixture", Version: "1", SHA256: promotionImage[7:]}
	recovery := forward
	recovery.Name = "recover-fixture"
	binding := promotionBinding{OperationID: promotionOperation, Digest: promotionImage, HeldPolicyDigest: recoveryImage,
		PolicyDigest: promotionImage, StrengthEvidenceDigest: recoveryImage, RecoveryDigest: recoveryImage,
		OwnerPublicKey: base64.StdEncoding.EncodeToString(public), Forward: forward, Recovery: recovery}
	if len(policy) > 0 && policy[0] {
		binding.PolicyEvidenceDigest = binding.StrengthEvidenceDigest
		binding.StrengthEvidenceDigest = ""
	}
	raw, _ := json.Marshal(binding)
	worker, err := preparePromotion(pausedWorker{project: "weather", region: "us-east-1",
		creds: credentials.NewStaticCredentialsProvider("fixture", "fixture", "")}, raw, provider)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	provider.startTime = now
	return worker, promotionApproval{Project: "weather", OperationID: promotionOperation, ApprovalID: approvalID,
		Digest: promotionImage, HeldPolicyDigest: recoveryImage, ExecutionBindingDigest: worker.sha, StrengthEvidenceDigest: binding.StrengthEvidenceDigest, PolicyEvidenceDigest: binding.PolicyEvidenceDigest,
		ApprovedAt: now.Add(-time.Minute), ExecuteBefore: now.Add(time.Minute), RecoverBefore: now.Add(2 * time.Minute)}, private
}

func signedPromotionClaim(a promotionApproval, key ed25519.PrivateKey) promotionClaim {
	c := promotionClaim{Phase: "forward", Version: 1, ClientToken: phaseToken(a.ApprovalID, "forward")}
	payload, _ := json.Marshal(a)
	c.Envelope.Payload = base64.StdEncoding.EncodeToString(payload)
	c.Envelope.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))
	return c
}

func TestPromotionWorkerHTTPRehearsal(t *testing.T) {
	for _, scenario := range []struct {
		name                                    string
		loseReply, fail, omit, tampered, policy bool
	}{
		{name: "accepted with strength evidence"}, {name: "accepted with policy evidence", policy: true}, {name: "failed and restored", loseReply: true, fail: true},
		{name: "missing archive proof restored", omit: true}, {name: "tampered", tampered: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			provider := &rehearsal{oldRunning: true, lostReply: scenario.loseReply, forwardFails: scenario.fail,
				omitEvidence: scenario.omit, started: make(map[string]string)}
			worker, approval, key := promotionFixture(t, provider, scenario.policy)
			claim := signedPromotionClaim(approval, key)
			if scenario.tampered {
				claim.Envelope.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
			}
			var last promotionReport
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Header.Get("Authorization") == "" {
					t.Error("unsigned claim or report")
				}
				if req.URL.Path == "/v1/projects/weather/operations/"+promotionOperation+"/claim" {
					body, _ := io.ReadAll(req.Body)
					if string(body) != `{"promotion":true}` {
						t.Error("invalid promotion claim body")
					}
					_ = json.NewEncoder(w).Encode(claim)
					return
				}
				if err := json.NewDecoder(req.Body).Decode(&last); err != nil {
					t.Error(err)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			worker.api.baseURL, worker.api.client = server.URL, server.Client()
			wake := release.OperationWake{Project: "weather", OperationID: promotionOperation}
			err := worker.run(context.Background(), wake)
			if scenario.tampered {
				if err == nil || provider.providerCalls != 0 || !provider.oldRunning || provider.newRunning {
					t.Fatal("tampered owner envelope reached the provider")
				}
				return
			}
			if scenario.loseReply {
				if err == nil || last.ExecutionID != "" {
					t.Fatal("lost response skipped reconciliation")
				}
				claim.Version++
				err = worker.run(context.Background(), wake)
			}
			if err != nil || last.ExecutionID != forwardID || len(provider.started) != 1 || provider.oldRunning || !provider.newRunning {
				t.Fatalf("unexpected forward start: %+v %v", last, err)
			}
			claim.Version++
			claim.ExecutionID = last.ExecutionID
			if err := worker.run(context.Background(), wake); err != nil {
				t.Fatal(err)
			}
			if scenario.fail || scenario.omit {
				if last.Outcome != "failed" {
					t.Fatal("forward terminal failure did not request recovery")
				}
				claim.Version++
				claim.Phase, claim.ClientToken, claim.ForwardExecutionID, claim.ExecutionID = "recovery", phaseToken(approvalID, "recovery"), forwardID, ""
				if err := worker.run(context.Background(), wake); err != nil || last.ExecutionID != recoveryID {
					t.Fatalf("recovery did not start: %+v %v", last, err)
				}
				claim.Version++
				claim.ExecutionID = recoveryID
				if err := worker.run(context.Background(), wake); err != nil || last.Outcome != "passed" || !provider.oldRunning || provider.newRunning || len(provider.started) != 2 {
					t.Fatalf("recovery did not leave one healthy predecessor: %+v %v", last, err)
				}
			} else if last.Outcome != "passed" || provider.oldRunning || !provider.newRunning {
				t.Fatalf("forward acceptance was not proven: %+v", last)
			}
		})
	}
}

func TestPromotionExpiredUnknownExecutionDoesNotStart(t *testing.T) {
	provider := &rehearsal{oldRunning: true, started: make(map[string]string)}
	worker, approval, key := promotionFixture(t, provider)
	claim := signedPromotionClaim(approval, key)
	worker.now = func() time.Time { return approval.ExecuteBefore }
	r, err := worker.advance(context.Background(), claim, approval)
	if err != nil || r.Outcome != "hold" || provider.providerCalls != 0 {
		t.Fatalf("expired unknown launch caused a provider action: %+v %v", r, err)
	}
}
