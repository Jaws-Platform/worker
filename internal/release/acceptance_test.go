package release

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

const (
	demoRepo    = "https://github.com/example-org/weather"
	demoSubject = "repo:example-org/weather:ref:refs/heads/main"
	demoID      = "172650"
	demoImages  = "111111111111.dkr.ecr.us-east-1.amazonaws.com/weather/api"
	demoDev     = "222222222222"
	demoStage   = "333333333333"
	demoProd    = "444444444444"
	gitlabRepo  = "https://git.example.com/engineering/ml/forecast-service"
	gitlabPath  = "engineering/ml/forecast-service"
	gitlabSub   = "project_path:" + gitlabPath + ":ref_type:branch:ref:main"
)

func testToken(repositoryID string) string {
	return "header." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://token.actions.githubusercontent.com","repository_id":"`+repositoryID+`"}`)) + ".signature"
}

func gitlabToken(protected, repoPath string) string {
	return "header." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://git.example.com","project_id":"`+
		demoID+`","project_path":"`+repoPath+`","ref_protected":"`+protected+`"}`)) + ".signature"
}

func digest(digit string) string {
	return demoImages + "@sha256:" + strings.Repeat(digit, 64)
}

type fixture struct {
	t       *testing.T
	clock   atomic.Int64
	runtime Runtime
	policy  Policy
	db      *dynamodb.Client
	table   string
	cloud   *fixtureCloud
}

func newFixture(t *testing.T, route []ReviewStep) *fixture {
	t.Helper()
	endpoint := os.Getenv("JAWS_DYNAMODB_LOCAL")
	if endpoint == "" {
		t.Skip("set JAWS_DYNAMODB_LOCAL to run the release acceptance tests")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		t.Fatal("acceptance tests require loopback DynamoDB Local")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() {
		t.Fatal("acceptance tests require loopback DynamoDB Local")
	}
	f := &fixture{t: t, cloud: newFixtureCloud(t), table: "releases-" + time.Now().Format("150405.000000000")}
	f.clock.Store(1800000000)
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("fake", "fake", "")}
	f.db = dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) { o.BaseEndpoint = aws.String(endpoint) })
	_, err = f.db.CreateTable(t.Context(), &dynamodb.CreateTableInput{
		TableName: aws.String(f.table), BillingMode: ddb.BillingModePayPerRequest,
		AttributeDefinitions: []ddb.AttributeDefinition{
			{AttributeName: aws.String("project"), AttributeType: ddb.ScalarAttributeTypeS},
			{AttributeName: aws.String("release_id"), AttributeType: ddb.ScalarAttributeTypeS},
		},
		KeySchema: []ddb.KeySchemaElement{
			{AttributeName: aws.String("project"), KeyType: ddb.KeyTypeHash},
			{AttributeName: aws.String("release_id"), KeyType: ddb.KeyTypeRange},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.db.DeleteTable(context.Background(), &dynamodb.DeleteTableInput{TableName: aws.String(f.table)}); err != nil {
			t.Error(err)
		}
	})
	cfg.HTTPClient = f.cloud
	adapter := AWS{Config: cfg}
	f.runtime = Runtime{Store: NewStore(f.db, f.table), Auth: adapter, Provider: adapter, Now: func() time.Time {
		return time.Unix(f.clock.Load(), 0)
	}}
	review := Review{
		PolicyRevision: strings.Repeat("a", 64), ToolingAccount: "111111111111",
		Projects: map[string]reviewProject{"weather": {
			Repository: demoRepo, ImageSources: []string{"api-images"},
			Deployments: map[string]reviewDeployment{"api": {Pipeline: "bounded", Service: "forecast-api", Stages: route}},
		}},
	}
	bindings := Bindings{
		Repositories: map[string]CI{"weather": {
			Role: "arn:aws:iam::111111111111:role/verify-weather", RepositoryID: demoID, Subject: demoSubject,
		}},
		ImageSources: map[string]string{"api-images": demoImages},
		Targets:      make(map[string]map[string]Target),
	}
	for _, step := range route {
		node := f.cloud.hosts[step.Account]
		bindings.Targets[step.Account] = map[string]Target{"forecast-api": node.binding}
	}
	policies, err := Compile(review, bindings)
	if err != nil {
		t.Fatal(err)
	}
	f.policy = policies[0]
	f.putPolicy(f.policy)
	return f
}

func (f *fixture) put(i item) {
	f.t.Helper()
	if _, err := f.db.PutItem(f.t.Context(), &dynamodb.PutItemInput{TableName: aws.String(f.table), Item: i}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) putPolicy(p Policy) {
	f.t.Helper()
	meta, err := p.Item()
	if err != nil {
		f.t.Fatal(err)
	}
	i := item{}
	for k, v := range meta {
		i[k] = textAttr(v["S"])
	}
	f.put(i)
}

func (f *fixture) record(id string) Record {
	f.t.Helper()
	r, err := f.runtime.Store.record(f.t.Context(), "weather", id)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f *fixture) submit() Acknowledgement {
	f.t.Helper()
	submission := Submission{
		Project: "weather", Deployment: "api", RequestID: "build-702", Image: digest("a"), Token: testToken(demoID),
	}
	handler := lambda.NewHandler(f.runtime.Submit)
	body := encode(f.t, submission)
	var first Acknowledgement
	for range 2 {
		got, err := handler.Invoke(f.t.Context(), body)
		var a Acknowledgement
		if err != nil || Decode(got, &a) != nil || a.ID == "" || a.Image != digest("a") {
			f.t.Fatalf("admission did not acknowledge the immutable release: %s, %v", got, err)
		}
		if first.ID != "" && a != first {
			f.t.Fatalf("repeat submit returned %+v, want %+v", a, first)
		}
		first = a
	}
	for _, test := range []struct {
		name, value string
		mutate      func(*Submission, string)
	}{
		{"conflicting digest", digest("b"), func(s *Submission, v string) { s.Image = v }},
		{"unapproved repository", demoImages + "-copy@sha256:" + strings.Repeat("a", 64), func(s *Submission, v string) { s.Image, s.RequestID = v, "unapproved" }},
		{"mutable image tag", demoImages + ":latest", func(s *Submission, v string) { s.Image, s.RequestID = v, "mutable" }},
		{"ungranted deployment", "status", func(s *Submission, v string) { s.Deployment, s.RequestID = v, "ungranted" }},
		{"wrong CI branch", "wrong-branch", func(s *Submission, v string) { s.Token = v }},
		{"wrong repository identity", testToken("286201"), func(s *Submission, v string) { s.Token = v }},
	} {
		changed := submission
		test.mutate(&changed, test.value)
		if _, err := handler.Invoke(f.t.Context(), encode(f.t, changed)); err == nil {
			f.t.Errorf("allowed %s", test.name)
		}
	}
	injected := append(append([]byte(nil), body[:len(body)-1]...), []byte(`,"route":["prod"]}`)...)
	if _, err := handler.Invoke(f.t.Context(), injected); err == nil {
		f.t.Fatal("accepted a caller-selected production-only route")
	}
	r := f.record(first.ID)
	if r.Image != first.Image || r.PolicyRevision != first.PolicyRevision || r.Repository != demoRepo ||
		!reflect.DeepEqual(r.Grant, f.policy.Deployments["api"]) {
		f.t.Fatalf("durable admission was altered: %+v", r.Admission)
	}
	return first
}

func (f *fixture) wake(id string) Result {
	f.t.Helper()
	handler := lambda.NewHandler(f.runtime.Wake("weather"))
	out, err := handler.Invoke(f.t.Context(), encode(f.t, Wake{"weather", id}))
	var result Result
	if err != nil || Decode(out, &result) != nil {
		f.t.Fatalf("wake failed: %s, %v", out, err)
	}
	return result
}

func (f *fixture) whenDue(id string) Result {
	f.clock.Store(max(f.clock.Load(), f.record(id).NextCheck))
	return f.wake(id)
}

func (f *fixture) provide(id string, stage int, phase string, index int, duration int64, valid bool) {
	f.t.Helper()
	r := f.record(id)
	k := gateKey(id, stage, phase, index)
	start := f.clock.Load()
	e := Evidence{GateKey: k, AdmissionHash: r.AdmissionHash, Attempt: attemptID(id, stage), Outcome: "passed",
		Source: "controlled-fixture", Started: start, Completed: start + duration}
	if phase == "after" {
		e.ObservedRevision = r.Observed[stage].Revision
	}
	f.clock.Add(duration)
	if !valid {
		e.AdmissionHash = strings.Repeat("b", 64)
	}
	i := key(r.Project, k)
	i["gate_evidence"] = textAttr(string(encode(f.t, e)))
	f.put(i)
}

func TestAdmissionReplayedWakeAndGatedPromotion(t *testing.T) {
	f := newFixture(t, []ReviewStep{
		{Stage: "dev", Alias: "test", Account: demoDev, After: []Gate{{Test: "project.acceptance_test"}, {HealthyFor: "15m"}}},
		{Stage: "prod", Alias: "live", Account: demoProd, Before: []Gate{{Approval: "release-owner"}}},
	})
	a := f.submit()
	t.Logf("repeated submission returned %s and preserved %s across dev and prod", a.ID, a.Image)
	devAttempt := f.record(a.ID).Attempt
	f.cloud.hosts[demoDev].loseResponse = true
	var workers sync.WaitGroup
	start := make(chan struct{})
	body := encode(t, Wake{"weather", a.ID})
	for range 16 {
		workers.Go(func() {
			<-start
			if _, err := lambda.NewHandler(f.runtime.Wake("weather")).Invoke(t.Context(), body); err != nil {
				t.Errorf("concurrent wake: %v", err)
			}
		})
	}
	close(start)
	workers.Wait()
	dev := f.cloud.hosts[demoDev]
	prod := f.cloud.hosts[demoProd]
	if dev.deployments != 1 || dev.dispatches != 1 || dev.revision.Image != a.Image || dev.revision.Attempt != devAttempt ||
		f.record(a.ID).Reason != "deployment response is uncertain" {
		t.Fatalf("uncertain response was not recorded after one deployment: %+v", dev)
	}
	f.wake(a.ID)
	f.whenDue(a.ID)
	if dev.dispatches != 1 || f.record(a.ID).Observed[0].Attempt != devAttempt {
		t.Fatalf("the retry did not reconcile the original attempt: %+v", dev)
	}
	t.Logf("16 concurrent wakes, replay and lost-response reconciliation: dev dispatches=%d deployments=%d attempt=%s",
		dev.dispatches, dev.deployments, devAttempt)
	if result := f.whenDue(a.ID); !strings.Contains(result.Reason, "dev after gate 1") {
		t.Fatalf("missing test should hold: %+v", result)
	}
	f.provide(a.ID, 0, "after", 0, 0, true)
	f.provide(a.ID, 0, "after", 1, 899, true)
	if result := f.whenDue(a.ID); !strings.Contains(result.Reason, "dev after gate 2") {
		t.Fatalf("short bake should hold: %+v", result)
	}
	f.provide(a.ID, 0, "after", 1, 900, true)
	f.whenDue(a.ID)
	if result := f.whenDue(a.ID); !strings.Contains(result.Reason, "prod before gate 1") {
		t.Fatalf("withheld production approval should hold: %+v", result)
	}
	before := prod.revision
	for _, direct := range []string{
		`{"project":"cirrus","release_id":"` + a.ID + `"}`,
		`{"project":"weather","release_id":"` + a.ID + `","stage":"prod","image":"` + digest("b") + `"}`,
	} {
		if _, err := lambda.NewHandler(f.runtime.Wake("weather")).Invoke(t.Context(), []byte(direct)); err == nil {
			t.Fatalf("accepted a direct invocation with caller-controlled authority")
		}
	}
	f.provide(a.ID, 1, "before", 0, 0, false)
	f.whenDue(a.ID)
	if prod.dispatches != 0 || prod.revision != before {
		t.Fatalf("later target changed before valid approval: %+v", prod)
	}
	t.Logf("short route, withheld or mismatched gate and direct invocations: prod stayed on %s with %d dispatches", before.Revision, prod.dispatches)
	f.provide(a.ID, 1, "before", 0, 0, true)
	prod.wrongIdentity = true
	if result := f.whenDue(a.ID); result.Reason != "target identity could not be verified" || prod.dispatches != 0 {
		t.Fatalf("wrong account should hold before mutation: %+v", result)
	}
	prod.wrongIdentity = false
	f.whenDue(a.ID)
	f.whenDue(a.ID)
	f.whenDue(a.ID)
	f.wake(a.ID)
	r := f.record(a.ID)
	if r.Status != "complete" || r.NextCheck != 0 || r.ID != a.ID || r.Image != a.Image ||
		prod.deployments != 1 || prod.dispatches != 1 || prod.revision.Image != a.Image {
		t.Fatalf("original admission did not complete exactly once: %+v, target=%+v", r, prod)
	}
	t.Logf("valid approval on %s promoted original digest; prod dispatches=%d deployments=%d", a.ID, prod.dispatches, prod.deployments)
}

func TestSupportedRouteShapes(t *testing.T) {
	for _, route := range [][]ReviewStep{
		{{Stage: "prod", Alias: "live", Account: demoProd}},
		{{Stage: "dev", Alias: "test", Account: demoDev}, {Stage: "stage", Alias: "preprod", Account: demoStage}, {Stage: "prod", Alias: "live", Account: demoProd}},
	} {
		t.Run(route[0].Stage, func(t *testing.T) {
			f := newFixture(t, route)
			a := f.submit()
			for range 3 * len(route) {
				f.whenDue(a.ID)
			}
			if r := f.record(a.ID); r.Status != "complete" || len(r.Observed) != len(route) {
				t.Fatalf("route did not complete: %+v", r.Progress)
			}
			for _, step := range route {
				if h := f.cloud.hosts[step.Account]; h.deployments != 1 || h.revision.Image != a.Image {
					t.Errorf("stage %s deployed %+v", step.Stage, h)
				}
			}
		})
	}
}

func TestRetryUnappliedAttempt(t *testing.T) {
	f := newFixture(t, []ReviewStep{{Stage: "prod", Alias: "live", Account: demoProd}})
	a := f.submit()
	h := f.cloud.hosts[demoProd]
	h.dropBeforeWrite = true
	f.whenDue(a.ID)
	first := f.record(a.ID)
	if h.deployments != 0 || first.Predecessor != "previous-prod" {
		t.Fatalf("first dispatch should leave recorded predecessor with no deployment: %+v", first)
	}
	h.revision.State = "busy"
	f.whenDue(a.ID)
	if h.dispatches != 1 {
		t.Fatal("retried while target was busy")
	}
	h.revision.State = "ready"
	f.whenDue(a.ID)
	f.whenDue(a.ID)
	f.whenDue(a.ID)
	if h.deployments != 1 || h.dispatches != 2 || h.revision.Attempt != first.Attempt || h.revision.Image != a.Image {
		t.Fatalf("reconciled retry did not preserve identity or deployed twice: %+v", h)
	}
	t.Logf("before-write failure reconciled against original predecessor: %d dispatches, %d deployments", h.dispatches, h.deployments)
}

func TestChangedPolicyHoldsOriginalRoute(t *testing.T) {
	f := newFixture(t, []ReviewStep{
		{Stage: "dev", Alias: "test", Account: demoDev},
		{Stage: "prod", Alias: "live", Account: demoProd},
	})
	a := f.submit()
	original := f.policy
	changed := original
	d := original.Deployments["api"]
	d.Route = d.Route[1:]
	changed.Deployments = map[string]Deployment{"api": d}
	f.putPolicy(changed)
	if result := f.whenDue(a.ID); result.Reason != "active policy does not match admission" {
		t.Fatalf("changed policy should hold: %+v", result)
	}
	if h := f.cloud.hosts[demoProd]; h.dispatches != 0 || h.revision.Revision != "previous-prod" {
		t.Fatalf("new route changed protected revision: %+v", h)
	}
	f.putPolicy(original)
	if got := f.submit(); got != a {
		t.Fatalf("restored policy returned %+v, want %+v", got, a)
	}
}

func TestConcurrentAdmissionReturnsOneIdentity(t *testing.T) {
	f := newFixture(t, []ReviewStep{{Stage: "prod", Alias: "live", Account: demoProd}})
	payload := encode(t, Submission{"weather", "api", "concurrent-build", digest("a"), testToken(demoID)})
	start := make(chan struct{})
	acknowledgements := make(chan Acknowledgement, 12)
	var admissions sync.WaitGroup
	for range cap(acknowledgements) {
		admissions.Go(func() {
			<-start
			got, err := lambda.NewHandler(f.runtime.Submit).Invoke(t.Context(), payload)
			var ack Acknowledgement
			if err != nil || Decode(got, &ack) != nil {
				t.Errorf("concurrent admission: %s, %v", got, err)
				return
			}
			acknowledgements <- ack
		})
	}
	close(start)
	admissions.Wait()
	close(acknowledgements)
	id := releaseID("weather", "concurrent-build")
	for ack := range acknowledgements {
		if ack.ID != id || ack.Image != digest("a") {
			t.Errorf("concurrent admission returned %+v", ack)
		}
	}
	if got := f.record(id); got.Version != 1 || got.Status != "admitted" {
		t.Fatalf("multiple admissions changed the release row: %+v", got)
	}
	t.Logf("12 concurrent submissions returned %s at record version 1", id)
}

func TestGateAndPolicyRecheckedAtDispatch(t *testing.T) {
	f := newFixture(t, []ReviewStep{{Stage: "prod", Alias: "live", Account: demoProd, Before: []Gate{{Approval: "release-owner"}}}})
	a := f.submit()
	h := f.cloud.hosts[demoProd]
	f.provide(a.ID, 0, "before", 0, 0, true)
	h.onObservation = func() { f.provide(a.ID, 0, "before", 0, 0, false) }
	if got := f.whenDue(a.ID); got.Status != "ignored" || h.dispatches != 0 {
		t.Fatalf("evidence changed after observation: result=%+v dispatches=%d", got, h.dispatches)
	}
	f.provide(a.ID, 0, "before", 0, 0, true)
	changed := f.policy
	changed.PolicyRevision = strings.Repeat("b", 64)
	h.onObservation = func() { f.putPolicy(changed) }
	if got := f.whenDue(a.ID); got.Status != "ignored" || h.dispatches != 0 {
		t.Fatalf("authority changed after observation: result=%+v dispatches=%d", got, h.dispatches)
	}
}

func TestGitLabAdmissionBindsCompleteRepositoryPath(t *testing.T) {
	f := newFixture(t, []ReviewStep{{Stage: "prod", Alias: "live", Account: demoProd}})
	p := f.policy
	p.Repository, p.CI.Provider, p.CI.Subject = gitlabRepo, "gitlab", gitlabSub
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	f.putPolicy(p)
	input := Submission{"weather", "api", "nested-repo", digest("a"), gitlabToken("true", gitlabPath)}
	handler := lambda.NewHandler(f.runtime.Submit)
	for _, token := range []string{testToken(demoID), gitlabToken("false", gitlabPath), gitlabToken("true", "another/forecast-service")} {
		bad := input
		bad.Token = token
		if _, err := handler.Invoke(t.Context(), encode(t, bad)); err == nil {
			t.Fatal("admitted the wrong CI provider, branch or repository path")
		}
	}
	got, err := handler.Invoke(t.Context(), encode(t, input))
	var ack Acknowledgement
	if err != nil || Decode(got, &ack) != nil || f.record(ack.ID).Repository != gitlabRepo {
		t.Fatalf("could not admit the enrolled GitLab path: %s, %v", got, err)
	}
}
