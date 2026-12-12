package release

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestReviewedEnvironmentOrder(t *testing.T) {
	cloud := newFixtureCloud(t)
	route := []Stage{
		{ReviewStep: ReviewStep{Stage: "gamma", Alias: "first", Account: demoDev}, Target: cloud.hosts[demoDev].binding},
		{ReviewStep: ReviewStep{Stage: "stage", Alias: "last", Account: demoProd}, Target: cloud.hosts[demoProd].binding},
	}
	p := Policy{ContractVersion: "0.16.0", Project: "weather", Repository: demoRepo, PolicyRevision: strings.Repeat("1", 64),
		Region: "us-east-1", EnvironmentOrder: []string{"gamma", "omega", "stage"}, ToolingAccount: "111111111111",
		CI: CI{Role: "arn:aws:iam::111111111111:role/verify-weather", Subject: demoSubject, RepositoryID: demoID}, ImageSources: []string{demoImages},
		Deployments: map[string]Deployment{"api": {Pipeline: "bounded", Service: "weather", Route: route}}}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Policy){
		"unknown version":   func(q *Policy) { q.ContractVersion = "0.17.0" },
		"unversioned order": func(q *Policy) { q.ContractVersion = "" },
		"legacy route":      func(q *Policy) { q.ContractVersion = ""; q.EnvironmentOrder = nil },
		"missing order":     func(q *Policy) { q.EnvironmentOrder = nil },
		"backwards":         func(q *Policy) { q.EnvironmentOrder = []string{"stage", "gamma"} },
		"repeated":          func(q *Policy) { q.EnvironmentOrder = []string{"gamma", "gamma", "stage"} },
		"out of scope":      func(q *Policy) { q.EnvironmentOrder = []string{"gamma"} },
		"region":            func(q *Policy) { q.Region = "us-west-2" },
		"missing region":    func(q *Policy) { q.Region = "" },
		"management":        func(q *Policy) { q.RestrictedAccounts = []string{demoProd} },
		"tooling": func(q *Policy) {
			q.ToolingAccount = demoDev
			q.CI.Role = "arn:aws:iam::" + demoDev + ":role/verify-weather"
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			mutate(&q)
			if q.validate() == nil {
				t.Fatal("accepted unsafe policy")
			}
		})
	}
	route[0].Stage = "dev"
	p.ContractVersion = ""
	p.EnvironmentOrder = nil
	if p.validate() == nil {
		t.Fatal("terminal legacy stage")
	}
	route[1].Stage = "prod"
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
}

type simulatedAuthorizer struct{}

func (simulatedAuthorizer) Verify(_ context.Context, p Policy, token string) error {
	if p.Project != "atlas-api" || token != "fixture" {
		return errors.New("unexpected principal")
	}
	return nil
}

// Feed the unchanged prepare-policy stdout for Contract's custom example to
// DynamoDB Local. Only the table is real. STS and SSM use the test transport.
func TestPreparedCustomRelease(t *testing.T) {
	path := os.Getenv("JAWS_CUSTOM_POLICY_ITEMS")
	if path == "" {
		t.Skip("supply the prepared custom fixture and JAWS_DYNAMODB_LOCAL")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var items []map[string]map[string]string
	if err := Decode(data, &items); err != nil || len(items) != 1 {
		t.Fatal("invalid policy items", err)
	}
	f := newFixture(t, []ReviewStep{{Stage: "dev", Account: demoDev, Alias: "test"}})
	row := item{}
	for k, v := range items[0] {
		row[k] = textAttr(v["S"])
	}
	f.put(row)
	ctx := t.Context()
	const project = "atlas-api"
	p, _, err := f.runtime.Store.policy(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	route := p.Deployments["release"].Route
	want := []string{"omega", "alpha", "beta", "gamma", "zeta"}
	if len(route) != len(want) || !reflect.DeepEqual(p.EnvironmentOrder, want) || p.Region != "us-west-2" {
		t.Fatal("unexpected policy")
	}
	for i, s := range route {
		if s.Stage != want[i] {
			t.Fatal("altered route")
		}
		f.cloud.hosts[s.Account] = &fixtureHost{binding: s.Target, revision: TargetRevision{State: "ready", Revision: "prior", Image: digest("c")}, seen: map[string]string{}}
	}
	f.runtime.Auth = simulatedAuthorizer{}
	ack, err := f.runtime.Submit(ctx, encode(t, Submission{Project: project, Deployment: "release", RequestID: "run-1", Image: digest("a"), Token: "fixture"}))
	if err != nil {
		t.Fatal(err)
	}
	wake := f.runtime.Wake(project)
	gates := 0
	for range 45 {
		r, err := f.runtime.Store.record(ctx, project, ack.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.Grant.Route, route) {
			t.Fatal("admitted route changed")
		}
		f.clock.Store(max(f.clock.Load(), r.NextCheck))
		result, err := wake(ctx, encode(t, Wake{project, ack.ID}))
		if err != nil {
			t.Fatal(err)
		}
		t.Log(want[r.Stage], result)
		if result.Status == "held" {
			phase := "after"
			if gates == 1 {
				phase = "before"
				if f.cloud.hosts[route[4].Account].dispatches != 0 {
					t.Fatal("early production dispatch")
				}
			}
			if gates > 1 || !strings.Contains(result.Reason, []string{"omega after gate 1", "zeta before gate 1"}[gates]) {
				t.Fatal(result)
			}
			keyID := gateKey(ack.ID, r.Stage, phase, 0)
			e := Evidence{GateKey: keyID, AdmissionHash: r.AdmissionHash, Attempt: r.Attempt, Outcome: "passed", Source: "fixture", Started: f.clock.Load(), Completed: f.clock.Load()}
			if phase == "after" {
				e.ObservedRevision = r.Observed[r.Stage].Revision
			}
			i := key(project, keyID)
			i["gate_evidence"] = textAttr(string(encode(t, e)))
			f.put(i)
			gates++
		}
		if result.Status == "complete" {
			if gates != 2 {
				t.Fatal("missing gate")
			}
			for _, s := range route {
				h := f.cloud.hosts[s.Account]
				if h.dispatches != 1 || h.deployments != 1 || h.revision.Image != ack.Image {
					t.Fatal(s.Stage, h.dispatches)
				}
			}
			return
		}
	}
	t.Fatal("release did not finish")
}
