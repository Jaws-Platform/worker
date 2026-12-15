package release

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Jaws-Platform/worker/internal/stage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

const (
	stageRepository = demoDev + ".dkr.ecr.us-east-1.amazonaws.com/team/weather"
	stageCommand    = "00000000-0000-4000-8000-000000000001"
)

func sha(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

// stageCloud is one account with a host, a registry and the fixture's STS.
type stageCloud struct {
	*fixtureCloud
	requests []string                    // service action and what it was sent
	policy   string                      // of the assumed role's session
	output   string                      // what the next command prints
	status   string                      // how it ends
	exit     int                         // its exit status
	answer   func() (int, string, error) // replaces the reply to the last action
}

func reply(code int, body string) *http.Response {
	r := fixtureResponse("application/x-amz-json-1.1", body)
	r.StatusCode = code
	return r
}

func (c *stageCloud) Do(req *http.Request) (*http.Response, error) {
	if strings.HasPrefix(req.URL.Host, "sts.") {
		if err := req.ParseForm(); err != nil {
			return nil, err
		}
		if policy := req.Form.Get("Policy"); policy != "" {
			c.policy = policy
		}
		return c.fixtureCloud.Do(req)
	}
	if signedAccount(req) != demoDev {
		return nil, errors.New("called without the stage's own session")
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	action := req.Header.Get("X-Amz-Target")
	_, action, _ = strings.Cut(action, ".")
	c.requests = append(c.requests, action+" "+string(body))
	if c.answer != nil && action != "GetCommandInvocation" {
		code, text, err := c.answer()
		if err != nil {
			return nil, err
		}
		return reply(code, text), nil
	}
	switch action {
	case "SendCommand":
		return reply(200, `{"Command":{"CommandId":"`+stageCommand+`"}}`), nil
	case "GetCommandInvocation":
		var sent struct{ DocumentVersion string }
		_, first, _ := strings.Cut(c.requests[len(c.requests)-2], " ")
		if err := json.Unmarshal([]byte(first), &sent); err != nil {
			return nil, err
		}
		return reply(200, string(encode(c.t, map[string]any{
			"CommandId": stageCommand, "InstanceId": "i-22222222222222222", "DocumentVersion": sent.DocumentVersion,
			"Status": c.status, "ResponseCode": c.exit, "StandardOutputContent": c.output,
		}))), nil
	case "DescribeImages":
		return reply(200, `{"imageDetails":[{"imageDigest":"`+sha("b")+`"}]}`), nil
	}
	return nil, errors.New("unexpected action " + action)
}

func devStage() stage.Stage {
	return stage.Stage{
		Name: "dev", Account: demoDev, Role: "role/weather-release", Instance: "i-22222222222222222", Repository: stageRepository,
		Observe: stage.Document{Name: "observe-weather", Version: "2", SHA256: strings.Repeat("a", 64)},
		Apply:   stage.Document{Name: "apply-weather", Version: "3", SHA256: strings.Repeat("b", 64)},
		Check:   &stage.Document{Name: "check-weather", Version: "4", SHA256: strings.Repeat("c", 64)},
	}
}

func openStage(t *testing.T) (*stageCloud, stage.Target) {
	t.Helper()
	cloud := &stageCloud{fixtureCloud: newFixtureCloud(t), status: "Success"}
	target, err := stageOpener(cloud)(t.Context(), devStage())
	if err != nil {
		t.Fatal(err)
	}
	return cloud, target
}

func stageOpener(client aws.HTTPClient) stage.Opener {
	return AWS{Config: aws.Config{
		Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("fake", "fake", ""), HTTPClient: client,
	}}.Stages("us-east-1")
}

func TestStageSessionReachesOnlyItsStage(t *testing.T) {
	cloud, _ := openStage(t)
	var policy struct {
		Statement []struct {
			Effect, Action string
			Resource       any
		}
	}
	if err := json.Unmarshal([]byte(cloud.policy), &policy); err != nil || len(cloud.policy) > 2048 {
		t.Fatalf("%d characters: %v", len(cloud.policy), err)
	}
	got := map[string]any{}
	for _, s := range policy.Statement {
		if s.Effect != "Allow" {
			t.Errorf("%+v", s)
		}
		got[s.Action] = s.Resource
	}
	documents := "arn:aws:ssm:us-east-1:" + demoDev + ":document/"
	want := map[string]any{
		"ssm:SendCommand": []any{documents + "observe-weather", documents + "apply-weather", documents + "check-weather",
			"arn:aws:ec2:us-east-1:" + demoDev + ":instance/i-22222222222222222"},
		"ssm:GetCommandInvocation": "*",
		"ecr:DescribeImages":       "arn:aws:ecr:us-east-1:" + demoDev + ":repository/team/weather",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the session may do %v", got)
	}

	unchecked := devStage()
	unchecked.Check = nil
	if _, err := stageOpener(cloud)(t.Context(), unchecked); err != nil || strings.Contains(cloud.policy, "check-weather") {
		t.Errorf("a stage without a check: %v %s", err, cloud.policy)
	}
}

func TestStageRefusesAnotherIdentity(t *testing.T) {
	cloud := &stageCloud{fixtureCloud: newFixtureCloud(t)}
	cloud.hosts[demoDev].wrongIdentity = true
	if _, err := stageOpener(cloud)(t.Context(), devStage()); err == nil {
		t.Error("opened a stage in another account")
	}
	cloud.hosts[demoDev].wrongIdentity = false
	another := devStage()
	another.Role = "role/other"
	if _, err := stageOpener(cloud)(t.Context(), another); err == nil {
		t.Error("opened a stage with another role")
	}
}

func TestStageObserve(t *testing.T) {
	seconds := int64(90)
	held := stageRepository + "@" + sha("b")
	for name, tc := range map[string]struct {
		output string
		want   *stage.Host
	}{
		"ready": {`{"revision":"rev-1","attempt":"a-1","image":"` + held + `","state":"ready","running_seconds":90,"outcome":"unknown"}`,
			&stage.Host{State: "ready", Revision: "rev-1", Attempt: "a-1", Image: sha("b"), RunningSeconds: &seconds, Outcome: "unknown"}},
		"stopped": {`{"revision":"rev-1","attempt":"a-1","image":"` + held + `","state":"stopped","running_seconds":null,"outcome":"rejected"}`,
			&stage.Host{State: "stopped", Revision: "rev-1", Attempt: "a-1", Image: sha("b"), Outcome: "rejected"}},
		"busy": {`{"revision":"","attempt":"","image":"","state":"busy","running_seconds":null,"outcome":null}`,
			&stage.Host{State: "busy"}},
		"uncertain": {`{"revision":"","attempt":"","image":"","state":"uncertain","running_seconds":null,"outcome":"open"}`,
			&stage.Host{State: "uncertain", Outcome: "open"}},

		"another repository":    {`{"revision":"rev-1","attempt":"a-1","image":"` + strings.Replace(held, "weather", "other", 1) + `","state":"ready","running_seconds":90,"outcome":"unknown"}`, nil},
		"a tag":                 {`{"revision":"rev-1","attempt":"a-1","image":"` + stageRepository + `:latest","state":"ready","running_seconds":90,"outcome":"unknown"}`, nil},
		"ready, naming nothing": {`{"revision":"","attempt":"","image":"","state":"ready","running_seconds":90,"outcome":"unknown"}`, nil},
		"busy, naming an image": {`{"revision":"rev-1","attempt":"a-1","image":"` + held + `","state":"busy","running_seconds":null,"outcome":null}`, nil},
		"a new state":           {`{"revision":"","attempt":"","image":"","state":"resting","running_seconds":null,"outcome":null}`, nil},
		"a new outcome":         {`{"revision":"","attempt":"","image":"","state":"busy","running_seconds":null,"outcome":"resting"}`, nil},
		"negative seconds":      {`{"revision":"rev-1","attempt":"a-1","image":"` + held + `","state":"ready","running_seconds":-1,"outcome":"unknown"}`, nil},
		"an older adapter":      {`{"revision":"rev-1","attempt":"a-1","image":"` + held + `","state":"ready"}`, nil},
		"a new member":          {`{"revision":"","attempt":"","image":"","state":"busy","running_seconds":null,"outcome":null,"more":1}`, nil},
		"nothing":               {``, nil},
	} {
		cloud, target := openStage(t)
		cloud.output = tc.output
		got, err := target.Observe(t.Context(), "a-2")
		if (err == nil) != (tc.want != nil) || tc.want != nil && !reflect.DeepEqual(got, *tc.want) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}

	cloud, target := openStage(t)
	cloud.status, cloud.exit = "Failed", 1
	if _, err := target.Observe(t.Context(), "a-2"); err == nil {
		t.Error("a failed command answered")
	}
	sent := cloud.requests[0]
	for _, part := range []string{"document/observe-weather", `"DocumentVersion":"2"`, strings.Repeat("a", 64), `"Parameters":{"Attempt":["a-2"]}`, "i-22222222222222222"} {
		if !strings.Contains(sent, part) {
			t.Errorf("%s is not in %s", part, sent)
		}
	}
}

func TestStageApply(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func() (int, string, error)
		sent   bool
		failed bool
	}{
		"accepted":        {nil, true, false},
		"no command ID":   {func() (int, string, error) { return 200, `{}`, nil }, true, true},
		"lost reply":      {func() (int, string, error) { return 0, "", io.ErrUnexpectedEOF }, true, true},
		"fault at AWS":    {func() (int, string, error) { return 500, `{"__type":"InternalServerError"}`, nil }, true, true},
		"refused":         {func() (int, string, error) { return 400, `{"__type":"AccessDeniedException"}`, nil }, false, true},
		"host not there":  {func() (int, string, error) { return 400, `{"__type":"InvalidInstanceId"}`, nil }, false, true},
		"slow at AWS":     {func() (int, string, error) { return 408, `{"__type":"RequestTimeout"}`, nil }, true, true},
		"throttled":       {func() (int, string, error) { return 400, `{"__type":"ThrottlingException"}`, nil }, false, true},
		"a proxy's reply": {func() (int, string, error) { return 403, `<html>`, nil }, true, true},
	} {
		cloud, target := openStage(t)
		cloud.answer = tc.answer
		sent, err := target.Apply(t.Context(), "a-2", "rev-1", sha("b"), "restore")
		if sent != tc.sent || (err != nil) != tc.failed || len(cloud.requests) != 1 {
			t.Errorf("%s: sent %v, %v, %d requests", name, sent, err, len(cloud.requests))
		}
		var in struct {
			DocumentName string
			Parameters   map[string][]string
		}
		_, body, _ := strings.Cut(cloud.requests[0], " ")
		if err := json.Unmarshal([]byte(body), &in); err != nil {
			t.Fatal(err)
		}
		want := map[string][]string{"Attempt": {"a-2"}, "ExpectedRevision": {"rev-1"}, "Image": {stageRepository + "@" + sha("b")}, "Mode": {"restore"}}
		if !strings.HasSuffix(in.DocumentName, "document/apply-weather") || !reflect.DeepEqual(in.Parameters, want) {
			t.Errorf("%s: sent %+v", name, in)
		}
	}
}

func TestStageCheck(t *testing.T) {
	report := func(change ...string) string {
		r := `{"state":"ready","outcome":"pass","attempt":"a-1","image":"` + stageRepository + "@" + sha("b") +
			`","revision":"rev-1","network_mode":"none","details":{"outcome":"fail"},"check":{"outcome":"passed","reason":null}}`
		return strings.NewReplacer(change...).Replace(r)
	}
	fails := []string{`"outcome":"pass"`, `"outcome":"fail"`, `"reason":null`, `"reason":"exit_nonzero"`}
	for name, tc := range map[string]struct {
		output, status string
		exit           int
		outcome        string
		reason         string
	}{
		"passed":                    {report(), "Success", 0, "passed", ""},
		"failed":                    {report(fails...), "Failed", 1, "failed", "exit_nonzero"},
		"an unusual reason":         {report(`"outcome":"pass"`, `"outcome":"fail"`, `"reason":null`, `"reason":"Exit 1!"`), "Failed", 1, "failed", ""},
		"the host held":             {"", "Failed", 1, "", ""},
		"the command timed out":     {report(), "TimedOut", -1, "", ""},
		"it failed, then timed out": {report(fails...), "TimedOut", 1, "", ""},
		"passed and failed":         {report(), "Failed", 1, "", ""},
		"failed and passed":         {report(fails...), "Success", 0, "", ""},
		"another attempt":           {report("a-1", "a-9"), "Success", 0, "", ""},
		"another image":             {report(sha("b"), sha("c")), "Success", 0, "", ""},
		"another revision":          {report("rev-1", "rev-9"), "Success", 0, "", ""},
		"with a network":            {report(`"none"`, `"bridge"`), "Success", 0, "", ""},
		"another outcome":           {report(`"pass"`, `"maybe"`), "Success", 0, "", ""},
	} {
		cloud, target := openStage(t)
		cloud.output, cloud.status, cloud.exit = tc.output, tc.status, tc.exit
		got, err := target.Check(t.Context(), "a-1", sha("b"), "rev-1")
		if tc.outcome == "" {
			if got != nil || err == nil {
				t.Errorf("%s: %+v %v", name, got, err)
			}
			continue
		}
		want := &stage.Check{Outcome: tc.outcome, Reason: tc.reason, CommandID: stageCommand, EvidenceDigest: reportDigest(tc.output)}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestStagePresent(t *testing.T) {
	for name, tc := range map[string]struct {
		answer          func() (int, string, error)
		present, failed bool
	}{
		"there":         {nil, true, false},
		"not there":     {func() (int, string, error) { return 400, `{"__type":"ImageNotFoundException"}`, nil }, false, false},
		"no repository": {func() (int, string, error) { return 400, `{"__type":"RepositoryNotFoundException"}`, nil }, false, true},
		"refused":       {func() (int, string, error) { return 400, `{"__type":"AccessDeniedException"}`, nil }, false, true},
		"another image": {func() (int, string, error) {
			return 200, `{"imageDetails":[{"imageDigest":"` + sha("c") + `"}]}`, nil
		}, false, true},
		"nothing said": {func() (int, string, error) { return 200, `{}`, nil }, false, true},
	} {
		cloud, target := openStage(t)
		cloud.answer = tc.answer
		present, err := target.Present(t.Context(), sha("b"))
		if present != tc.present || (err != nil) != tc.failed {
			t.Errorf("%s: %v %v", name, present, err)
		}
		for _, part := range []string{`"repositoryName":"team/weather"`, `"registryId":"` + demoDev + `"`, `"imageDigest":"` + sha("b") + `"`} {
			if !strings.Contains(cloud.requests[0], part) {
				t.Errorf("%s is not in %s", part, cloud.requests[0])
			}
		}
	}
}
