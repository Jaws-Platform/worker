package stage

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/Jaws-Platform/contract/pipeline"
)

var errSilent = errors.New("no answer")

// modelTarget answers what a test tells it to, and records what it is asked.
type modelTarget struct {
	missing, noRegistry, silent, noVerdict, applyFails, applyRefused bool
	host                                                             Host
	outcomes                                                         map[string]string
	verdict                                                          string
	during                                                           func() // what happens while the check runs
	calls                                                            []string
}

func (m *modelTarget) Present(_ context.Context, image string) (bool, error) {
	m.calls = append(m.calls, "present "+image[7:9])
	if m.noRegistry {
		return false, errSilent
	}
	return !m.missing, nil
}

func (m *modelTarget) Observe(_ context.Context, attempt string) (Host, error) {
	m.calls = append(m.calls, "observe "+attempt)
	if m.silent {
		return Host{}, errSilent
	}
	answer := m.host
	if answer.Outcome == "" && answer.State != "busy" {
		if answer.Outcome = m.outcomes[attempt]; answer.Outcome == "" {
			answer.Outcome = "unknown"
		}
	}
	return answer, nil
}

func (m *modelTarget) Apply(_ context.Context, attempt, expected, image, mode string) (bool, error) {
	m.calls = append(m.calls, fmt.Sprintf("apply %s %s %s %s", mode, attempt, expected, image[7:9]))
	switch {
	case m.applyRefused:
		return false, errors.New("AccessDeniedException")
	case m.applyFails:
		return true, errSilent
	}
	return true, nil
}

func (m *modelTarget) Check(_ context.Context, attempt, image, revision string) (*Check, error) {
	m.calls = append(m.calls, fmt.Sprintf("check %s %s %s", attempt, image[7:9], revision))
	if m.during != nil {
		m.during()
	}
	if m.noVerdict {
		return nil, errSilent
	}
	return &Check{Outcome: m.verdict, CommandID: releaseID, EvidenceDigest: digest("9")}, nil
}

func runs(state, revision, attempt, image string) Host {
	h := Host{State: state, Revision: revision, Attempt: attempt, Image: digest(image)}
	if state == "ready" {
		seconds := int64(9)
		h.RunningSeconds = &seconds
	}
	return h
}

// hosts are a dev stage that runs and passes the new image, and a prod stage that runs the old one.
func hosts() map[string]*modelTarget {
	return map[string]*modelTarget{
		"dev":  {host: runs("ready", "dev-1", "dev-attempt", "b"), verdict: "passed"},
		"prod": {host: runs("ready", "rev-old", "before", "a"), verdict: "passed"},
	}
}

func run(t *testing.T, e Enrollment, i Instruction, targets map[string]*modelTarget) Report {
	t.Helper()
	report, err := e.Run(context.Background(), i, func(_ context.Context, s Stage) (Target, error) {
		if target := targets[s.Name]; target != nil {
			return target, nil
		}
		return nil, errSilent
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if report.ClaimVersion != i.ClaimVersion || report.Attempt != i.Attempt {
		t.Fatalf("the report answers something else: %+v", report)
	}
	return report
}

func TestPrepare(t *testing.T) {
	e := enrolled(t)
	for name, tc := range map[string]struct {
		change  func(*modelTarget)
		refused string
		answers bool
	}{
		"present":            {func(*modelTarget) {}, "", true},
		"missing":            {func(m *modelTarget) { m.missing = true }, ImageMissing, false},
		"silent registry":    {func(m *modelTarget) { m.noRegistry = true }, "", false},
		"silent host":        {func(m *modelTarget) { m.silent = true }, "", false},
		"another repository": {func(m *modelTarget) { m.host.State = "uncertain" }, "", true},
	} {
		targets := hosts()
		tc.change(targets["prod"])
		r := run(t, e, instruction(e, "prod", ActionPrepare), targets)
		if r.Refused != tc.refused || (r.Host != nil) != tc.answers || r.Sent || targets["prod"].calls[0] != "present bb" {
			t.Errorf("%s: %+v %v", name, r, targets["prod"].calls)
		}
	}
	if r := run(t, e, instruction(e, "prod", ActionPrepare), nil); r.Host != nil || r.Refused != "" {
		t.Errorf("a target that cannot be opened answered %+v", r)
	}
}

func TestDeployThatHasNotBegun(t *testing.T) {
	e := enrolled(t)
	const sent = "apply deploy " + attemptA + " rev-old bb"
	for name, tc := range map[string]struct {
		change  func(map[string]*modelTarget, *Instruction)
		refused string
		sent    bool
		answers bool
	}{
		"allowed":                 {func(map[string]*modelTarget, *Instruction) {}, "", true, true},
		"the reply is lost":       {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].applyFails = true }, "", true, true},
		"AWS refuses the command": {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].applyRefused = true }, "", false, true},
		"another revision":        {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].host.Revision = "rev-z" }, TargetChanged, false, true},
		"another image":           {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].host.Image = digest("d") }, TargetChanged, false, true},
		"stopped, naming another image": {func(m map[string]*modelTarget, _ *Instruction) {
			m["prod"].host = runs("stopped", "rev-old", "before", "d")
		}, "", true, true},
		"busy": {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].host = Host{State: "busy"} }, "", false, true},
		"uncertain": {func(m map[string]*modelTarget, _ *Instruction) {
			m["prod"].host = Host{State: "uncertain", Outcome: "unknown"}
		}, "", false, true},
		"uncertain about everything":     {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].host = Host{State: "uncertain"} }, "", false, true},
		"no answer":                      {func(m map[string]*modelTarget, _ *Instruction) { m["prod"].silent = true }, "", false, false},
		"no approval":                    {func(_ map[string]*modelTarget, i *Instruction) { i.Approval = nil }, ApprovalInvalid, false, true},
		"the earlier stage moved on":     {func(m map[string]*modelTarget, _ *Instruction) { m["dev"].host.Image = digest("c") }, EarlierStageChanged, false, true},
		"the earlier stage stopped":      {func(m map[string]*modelTarget, _ *Instruction) { m["dev"].host.State = "stopped" }, EarlierStageChanged, false, true},
		"the earlier stage fails":        {func(m map[string]*modelTarget, _ *Instruction) { m["dev"].verdict = "failed" }, EarlierStageChanged, false, true},
		"the earlier stage is silent":    {func(m map[string]*modelTarget, _ *Instruction) { m["dev"].silent = true }, "", false, false},
		"the earlier stage is busy":      {func(m map[string]*modelTarget, _ *Instruction) { m["dev"].host = Host{State: "busy"} }, "", false, false},
		"the earlier stage cannot say":   {func(m map[string]*modelTarget, _ *Instruction) { m["dev"].noVerdict = true }, "", false, false},
		"the earlier stage is not there": {func(m map[string]*modelTarget, _ *Instruction) { delete(m, "dev") }, "", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			targets, i := hosts(), instruction(e, "prod", ActionDeploy)
			i.Approval = signed(t, e, ownerKey, nil)
			tc.change(targets, &i)
			r := run(t, e, i, targets)
			applied := 0
			for _, call := range targets["prod"].calls {
				if len(call) > 5 && call[:5] == "apply" {
					applied++
					if call != sent {
						t.Errorf("sent %q", call)
					}
				}
			}
			if r.Refused != tc.refused || r.Sent != tc.sent || (r.Host != nil) != tc.answers || (applied == 1) != (tc.sent || targets["prod"].applyRefused) {
				t.Fatalf("%+v, %d applied", r, applied)
			}
		})
	}
}

// The expiry decides when a deploy may begin, and the earlier stage's check
// takes time.
func TestAnApprovalThatExpiresDuringTheEarlierCheck(t *testing.T) {
	e, targets := enrolled(t), hosts()
	clock := now
	targets["dev"].during = func() { clock = clock.Add(time.Minute) }
	i := instruction(e, "prod", ActionDeploy)
	i.Approval = signed(t, e, ownerKey, func(a *pipeline.Approval) { a.ExpiresAt = now.Add(30 * time.Second).Unix() })
	r, err := e.Run(context.Background(), i, func(_ context.Context, s Stage) (Target, error) { return targets[s.Name], nil }, func() time.Time { return clock })
	if err != nil || r.Sent || r.Refused != ApprovalExpired || len(targets["prod"].calls) != 1 {
		t.Fatalf("%+v %v %v", r, err, targets["prod"].calls)
	}
}

// The signed revision, the one that Beacon expects and the one that the host
// names must all be the same.
func TestADeployNamesOneRevision(t *testing.T) {
	e := enrolled(t)
	for name, change := range map[string]func(*Instruction){
		"Beacon expects another":   func(i *Instruction) { i.ExpectedRevision = "rev-other" },
		"the signature is another": func(i *Instruction) { i.ReplacesRevision = "rev-other" },
	} {
		targets, i := hosts(), instruction(e, "prod", ActionDeploy)
		change(&i)
		i.Approval = signed(t, e, ownerKey, func(a *pipeline.Approval) { a.ReplacesRevision = i.ReplacesRevision })
		if r := run(t, e, i, targets); r.Sent || r.Refused != TargetChanged {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestADeployLooksAtTheStageRightBefore(t *testing.T) {
	e, err := Parse([]byte(enrollmentJSON(devJSON(), stageJSON("qa", "444444444444", "i-44444444444444444", ""), prodJSON())))
	if err != nil {
		t.Fatal(err)
	}
	targets, i := hosts(), instruction(e, "prod", ActionDeploy)
	targets["qa"] = &modelTarget{host: runs("ready", "qa-1", "qa-attempt", "c")}
	i.Approval = signed(t, e, ownerKey, nil)
	if r := run(t, e, i, targets); r.Sent || r.Refused != EarlierStageChanged || len(targets["dev"].calls) != 0 {
		t.Fatalf("%+v %v", r, targets["dev"].calls)
	}
	targets["qa"].host.Image = digest("b")
	if r := run(t, e, i, targets); !r.Sent {
		t.Fatalf("%+v", r)
	}
}

func TestTheFirstStageDependsOnNoOther(t *testing.T) {
	e, targets := enrolled(t), hosts()
	targets["dev"].host = runs("ready", "rev-old", "before", "a")
	if r := run(t, e, instruction(e, "dev", ActionDeploy), targets); !r.Sent || len(targets["prod"].calls) != 0 {
		t.Fatalf("%+v %v", r, targets["prod"].calls)
	}
}

func TestDeployThatHasBegun(t *testing.T) {
	e := enrolled(t)
	for _, tc := range []struct {
		state, outcome string
		sent           bool
	}{
		{"uncertain", "open", true}, {"busy", "", false}, {"ready", "ready", false}, {"ready", "failed", false},
		{"ready", "rolled-back", false}, {"ready", "rejected", false}, {"stopped", "failed", false},
	} {
		targets, i := hosts(), instruction(e, "prod", ActionDeploy)
		// The approval expired while the old container drained. That no longer matters.
		i.Approval = signed(t, e, ownerKey, func(a *pipeline.Approval) { a.ExpiresAt = now.Add(-time.Minute).Unix() })
		targets["prod"].host = Host{State: tc.state, Outcome: tc.outcome}
		r := run(t, e, i, targets)
		want := []string{"observe " + attemptA}
		if tc.sent {
			want = append(want, "apply deploy "+attemptA+" rev-old bb")
		}
		if r.Sent != tc.sent || r.Refused != "" || r.Host == nil || !reflect.DeepEqual(targets["prod"].calls, want) || len(targets["dev"].calls) != 0 {
			t.Errorf("%s %s: %+v %v", tc.state, tc.outcome, r, targets["prod"].calls)
		}
	}
	// The earlier stage's check names what that stage runs.
	targets, i := hosts(), instruction(e, "prod", ActionDeploy)
	i.Approval = signed(t, e, ownerKey, nil)
	run(t, e, i, targets)
	if want := []string{"observe " + attemptA, "check dev-attempt bb dev-1"}; !reflect.DeepEqual(targets["dev"].calls, want) {
		t.Errorf("asked the earlier stage %v", targets["dev"].calls)
	}

	// An approval for something else never continues a deploy. It is not reported
	// as a refusal, because Beacon would take the host as untouched.
	targets, i = hosts(), instruction(e, "prod", ActionDeploy)
	i.Approval = signed(t, e, ownerKey, func(a *pipeline.Approval) { a.Image = digest("c") })
	targets["prod"].host = Host{State: "uncertain", Outcome: "open"}
	if r := run(t, e, i, targets); r.Sent || r.Refused != "" || r.Host == nil {
		t.Errorf("%+v", r)
	}
}

func TestCheck(t *testing.T) {
	e := enrolled(t)
	i := instruction(e, "dev", ActionCheck)
	for name, tc := range map[string]struct {
		change  func(*modelTarget)
		outcome string
		answers bool
	}{
		"passed":            {func(*modelTarget) {}, "passed", true},
		"failed":            {func(m *modelTarget) { m.verdict = "failed" }, "failed", true},
		"no verdict":        {func(m *modelTarget) { m.noVerdict = true }, "", true},
		"another container": {func(m *modelTarget) { m.host.Attempt = "other" }, "", true},
		"another image":     {func(m *modelTarget) { m.host.Image = digest("c") }, "", true},
		"stopped":           {func(m *modelTarget) { m.host.State = "stopped" }, "", true},
		"silent":            {func(m *modelTarget) { m.silent = true }, "", false},
	} {
		targets := hosts()
		targets["dev"].host.Attempt = attemptA
		tc.change(targets["dev"])
		r := run(t, e, i, targets)
		outcome := ""
		if r.Check != nil {
			outcome = r.Check.Outcome
		}
		if outcome != tc.outcome || (r.Host != nil) != tc.answers || r.Refused != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestObserveOnlyObserves(t *testing.T) {
	e, targets := enrolled(t), hosts()
	if r := run(t, e, instruction(e, "prod", ActionObserve), targets); r.Host == nil || !reflect.DeepEqual(targets["prod"].calls, []string{"observe " + attemptA}) || len(targets["dev"].calls) != 0 {
		t.Fatalf("%+v %v", r, targets["prod"].calls)
	}
}

// After its deploy limit, Beacon asks what became of an attempt and sends
// nothing more. That attempt may be a restore.
func TestObserveARestore(t *testing.T) {
	e, targets := enrolled(t), hosts()
	i := instruction(e, "prod", ActionRestore)
	i.Action = ActionObserve
	if r := run(t, e, i, targets); r.Host == nil || r.Sent || !reflect.DeepEqual(targets["prod"].calls, []string{"observe " + i.Attempt}) {
		t.Fatalf("%+v %v", r, targets["prod"].calls)
	}
}

func TestRestore(t *testing.T) {
	e := enrolled(t)
	restore := pipeline.RestoreAttempt(attemptA, 1)
	apply := "apply restore " + restore + " rev-new aa"
	for name, tc := range map[string]struct {
		host    Host
		change  func(*Instruction)
		refused string
		sent    bool
	}{
		"over the deploy":           {runs("ready", "rev-new", attemptA, "b"), nil, "", true},
		"over the stopped deploy":   {runs("stopped", "rev-new", attemptA, "b"), nil, "", true},
		"over an earlier restore":   {runs("stopped", "rev-new", pipeline.RestoreAttempt(attemptA, 1), "a"), func(i *Instruction) { i.Attempt = pipeline.RestoreAttempt(attemptA, 2) }, "", true},
		"over the host's rollback":  {runs("stopped", "rev-new", "rollback-"+attemptA, "a"), nil, "", true},
		"over what ran before":      {runs("stopped", "rev-old", "before", "a"), func(i *Instruction) { i.ExpectedRevision = "rev-old" }, "", true},
		"over what still runs":      {runs("ready", "rev-old", "before", "a"), func(i *Instruction) { i.ExpectedRevision = "rev-old" }, NotOurs, false},
		"at another revision":       {runs("ready", "rev-later", attemptA, "b"), nil, "", false},
		"over someone else's":       {runs("ready", "rev-new", "manual", "d"), nil, NotOurs, false},
		"over another release's":    {runs("ready", "rev-new", pipeline.RestoreAttempt(attemptB, 1), "d"), nil, NotOurs, false},
		"without the approval":      {runs("ready", "rev-new", attemptA, "b"), func(i *Instruction) { i.Approval = nil }, NotOurs, false},
		"to an image nobody signed": {runs("ready", "rev-new", attemptA, "b"), func(i *Instruction) { i.Image = digest("c") }, NotOurs, false},
		"begun and interrupted":     {Host{State: "uncertain", Outcome: "open"}, nil, "", true},
		"begun, with no approval":   {Host{State: "uncertain", Outcome: "open"}, func(i *Instruction) { i.Approval = nil }, "", false},
		"begun, to another image":   {Host{State: "uncertain", Outcome: "open"}, func(i *Instruction) { i.Image = digest("c") }, "", false},
		"begun and busy":            {Host{State: "busy"}, nil, "", false},
		"finished":                  {Host{State: "ready", Revision: "rev-back", Attempt: restore, Image: digest("a"), Outcome: "ready"}, nil, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			targets, i := hosts(), instruction(e, "prod", ActionRestore)
			i.Approval = signed(t, e, ownerKey, func(a *pipeline.Approval) { a.ExpiresAt = now.Add(-time.Hour).Unix() + 1800 })
			targets["prod"].host = tc.host
			if tc.change != nil {
				tc.change(&i)
			}
			r := run(t, e, i, targets)
			calls := targets["prod"].calls
			sent := len(calls) == 2 && calls[1] == "apply restore "+i.Attempt+" "+i.ExpectedRevision+" aa"
			if r.Refused != tc.refused || r.Sent != tc.sent || sent != tc.sent || r.Host == nil || len(targets["dev"].calls) != 0 {
				t.Fatalf("%+v %v, want %s", r, calls, apply)
			}
		})
	}
}

func TestRunRefusesWhatItWasNotConfiguredFor(t *testing.T) {
	e := enrolled(t)
	for name, change := range map[string]func(*Instruction){
		"schema":                           func(i *Instruction) { i.Schema = "jaws.step/2" },
		"project":                          func(i *Instruction) { i.Project = "other" },
		"deployment":                       func(i *Instruction) { i.Deployment = "other" },
		"enrollment":                       func(i *Instruction) { i.Enrollment = digest("9") },
		"stage":                            func(i *Instruction) { i.Stage = "qa" },
		"action":                           func(i *Instruction) { i.Action = "destroy" },
		"image":                            func(i *Instruction) { i.Image = "latest" },
		"attempt":                          func(i *Instruction) { i.Attempt = "a b" },
		"version":                          func(i *Instruction) { i.ClaimVersion = 0 },
		"a check in a stage that has none": func(i *Instruction) { i.Action = ActionCheck },
		"a restore that is not one":        func(i *Instruction) { i.Action, i.Image = ActionRestore, digest("a") },
		"a deploy with another attempt":    func(i *Instruction) { i.Attempt = attemptB },
		"an observe of another attempt":    func(i *Instruction) { i.Action, i.Attempt = ActionObserve, attemptB },
		"a deploy of a restore":            func(i *Instruction) { i.Attempt = pipeline.RestoreAttempt(attemptA, 1) },
	} {
		i := instruction(e, "prod", ActionDeploy)
		change(&i)
		_, err := e.Run(context.Background(), i, func(context.Context, Stage) (Target, error) {
			t.Errorf("%s: a target was opened", name)
			return nil, errSilent
		}, func() time.Time { return now })
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
