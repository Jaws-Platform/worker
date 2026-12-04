package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type fixtureCloud struct {
	t            *testing.T
	mu           sync.Mutex
	hosts        map[string]*fixtureHost
	observations map[string]map[string]any
}

type fixtureHost struct {
	binding         Target
	revision        TargetRevision
	dispatches      int
	deployments     int
	loseResponse    bool
	dropBeforeWrite bool
	wrongIdentity   bool
	seen            map[string]string
	onObservation   func()
}

func newFixtureCloud(t *testing.T) *fixtureCloud {
	f := &fixtureCloud{t: t, hosts: make(map[string]*fixtureHost), observations: make(map[string]map[string]any)}
	for _, test := range []struct{ stage, account, instance string }{
		{"dev", demoDev, "i-22222222222222222"},
		{"stage", demoStage, "i-33333333333333333"},
		{"prod", demoProd, "i-44444444444444444"},
	} {
		base := "arn:aws:ssm:us-east-1:" + test.account + ":document/"
		f.hosts[test.account] = &fixtureHost{
			binding: Target{
				Region: "us-east-1", Instance: test.instance, Role: "arn:aws:iam::" + test.account + ":role/weather-release",
				Observe: Document{ARN: base + "observe-weather", Version: "2", SHA256: strings.Repeat("a", 64)},
				Apply:   Document{ARN: base + "apply-weather", Version: "3", SHA256: strings.Repeat("b", 64)},
			},
			revision: TargetRevision{State: "ready", Revision: "previous-" + test.stage, Image: digest("c")},
			seen:     make(map[string]string),
		}
	}
	return f
}

func fixtureResponse(contentType, body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(strings.NewReader(body)),
	}
}

func (f *fixtureCloud) Do(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasPrefix(req.URL.Host, "sts.") {
		return f.sts(req)
	}
	if strings.HasPrefix(req.URL.Host, "ssm.") {
		return f.ssm(req)
	}
	return nil, fmt.Errorf("unexpected host %s", req.URL.Host)
}

func signedAccount(req *http.Request) string {
	_, key, _ := strings.Cut(req.Header.Get("Authorization"), "Credential=fixture-")
	account, _, _ := strings.Cut(key, "/")
	return account
}

func (f *fixtureCloud) sts(req *http.Request) (*http.Response, error) {
	if err := req.ParseForm(); err != nil {
		return nil, err
	}
	action := req.Form.Get("Action")
	var payload string
	switch action {
	case "AssumeRoleWithWebIdentity":
		if req.Form.Get("RoleArn") != "arn:aws:iam::111111111111:role/verify-weather" ||
			req.Form.Get("RoleSessionName") != "jaws-verify-repository" || req.Form.Get("Policy") == "" {
			return nil, errors.New("unexpected verification request")
		}
		token := req.Form.Get("WebIdentityToken")
		subject := demoSubject
		provider := "token.actions.githubusercontent.com"
		switch token {
		case testToken(demoID), testToken("286201"):
		case "wrong-branch":
			subject = "repo:example-org/weather:ref:refs/heads/pull-test"
		case gitlabToken("true", gitlabPath), gitlabToken("false", gitlabPath), gitlabToken("true", "another/forecast-service"):
			subject, provider = gitlabSub, "git.example.com"
		default:
			return nil, errors.New("invalid OIDC token")
		}
		payload = "<Audience>sts.amazonaws.com</Audience><Provider>arn:aws:iam::111111111111:oidc-provider/" + provider + "</Provider>" +
			"<AssumedRoleUser><Arn>arn:aws:sts::111111111111:assumed-role/verify-weather/jaws-verify-repository</Arn></AssumedRoleUser>" +
			"<SubjectFromWebIdentityToken>" + subject + "</SubjectFromWebIdentityToken>"
	case "AssumeRole":
		role := req.Form.Get("RoleArn")
		p := strings.Split(role, ":")
		if len(p) != 6 || f.hosts[p[4]] == nil {
			return nil, errors.New("unrecognized target role")
		}
		host := f.hosts[p[4]]
		scope := req.Form.Get("Policy")
		if !strings.Contains(scope, host.binding.Observe.ARN) || !strings.Contains(scope, host.binding.Apply.ARN) ||
			!strings.Contains(scope, host.binding.Instance) || role != host.binding.Role {
			return nil, errors.New("target session is missing the approved scope")
		}
		payload = "<Credentials><AccessKeyId>fixture-" + p[4] + "</AccessKeyId><SecretAccessKey>secret</SecretAccessKey>" +
			"<SessionToken>session</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>"
	case "GetCallerIdentity":
		account := signedAccount(req)
		if f.hosts[account] == nil {
			return nil, errors.New("missing target session")
		}
		if f.hosts[account].wrongIdentity {
			account = "999999999999"
		}
		payload = "<Account>" + account + "</Account><Arn>arn:aws:sts::" + account + ":assumed-role/weather-release/jaws-release-target</Arn>"
	default:
		return nil, fmt.Errorf("unexpected STS action %s", action)
	}
	return fixtureResponse("text/xml", "<"+action+"Response><"+action+"Result>"+payload+"</"+action+"Result></"+action+"Response>"), nil
}

func (f *fixtureCloud) ssm(req *http.Request) (*http.Response, error) {
	account := signedAccount(req)
	h := f.hosts[account]
	if h == nil {
		return nil, errors.New("SSM called without the authenticated target account")
	}
	switch req.Header.Get("X-Amz-Target") {
	case "AmazonSSM.SendCommand":
		var in struct {
			DocumentName, DocumentVersion, DocumentHash, DocumentHashType string
			InstanceIds                                                   []string
			Parameters                                                    map[string][]string
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			return nil, err
		}
		if len(in.InstanceIds) != 1 || in.InstanceIds[0] != h.binding.Instance ||
			in.DocumentHashType != "Sha256" || len(in.Parameters["Attempt"]) != 1 {
			return nil, errors.New("Run Command did not identify exactly one bound instance and attempt")
		}
		switch in.DocumentName {
		case h.binding.Observe.ARN:
			if h.binding.Observe.Version != in.DocumentVersion || h.binding.Observe.SHA256 != in.DocumentHash || len(in.Parameters) != 1 {
				return nil, errors.New("observation document or parameters changed")
			}
			id := fmt.Sprintf("00000000-0000-0000-0000-%012d", len(f.observations)+1)
			f.observations[id] = map[string]any{
				"Status": "Success", "CommandId": id, "InstanceId": h.binding.Instance, "DocumentVersion": in.DocumentVersion,
				"StandardOutputContent": string(encode(f.t, h.revision)),
			}
			return fixtureResponse("application/x-amz-json-1.1", `{"Command":{"CommandId":"`+id+`"}}`), nil
		case h.binding.Apply.ARN:
			if h.binding.Apply.Version != in.DocumentVersion || h.binding.Apply.SHA256 != in.DocumentHash ||
				len(in.Parameters["Image"]) != 1 || len(in.Parameters["ExpectedRevision"]) != 1 {
				return nil, errors.New("apply document or parameters changed")
			}
			attempt := in.Parameters["Attempt"][0]
			img := in.Parameters["Image"][0]
			expected := in.Parameters["ExpectedRevision"][0]
			h.dispatches++
			if h.dropBeforeWrite {
				h.dropBeforeWrite = false
				return nil, io.ErrUnexpectedEOF
			}
			original, repeated := h.seen[attempt]
			if repeated && original != img {
				return nil, errors.New("attempt already has a different digest")
			}
			if !repeated {
				if h.revision.State != "ready" || h.revision.Revision != expected {
					return nil, errors.New("target rejected stale predecessor")
				}
				h.seen[attempt] = img
				h.deployments++
				h.revision = TargetRevision{State: "ready", Attempt: attempt, Image: img, Revision: fmt.Sprintf("generation-%d", h.deployments)}
			}
			if h.loseResponse {
				h.loseResponse = false
				return nil, io.ErrUnexpectedEOF
			}
			return fixtureResponse("application/x-amz-json-1.1", `{"Command":{"CommandId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}}`), nil
		default:
			return nil, errors.New("Run Command did not use the reviewed document")
		}
	case "AmazonSSM.GetCommandInvocation":
		var in struct{ CommandId, InstanceId string }
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			return nil, err
		}
		got := f.observations[in.CommandId]
		if in.InstanceId != h.binding.Instance || got == nil || got["InstanceId"] != h.binding.Instance {
			return nil, errors.New("requested a different host or command for observation")
		}
		if h.onObservation != nil {
			h.onObservation()
			h.onObservation = nil
		}
		return fixtureResponse("application/x-amz-json-1.1", string(encode(f.t, got))), nil
	default:
		return nil, errors.New("unexpected SSM action")
	}
}
