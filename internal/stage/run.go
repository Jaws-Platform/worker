package stage

import (
	"context"
	"errors"
	"log"
	"regexp"
	"time"

	"github.com/Jaws-Platform/contract/pipeline"
)

// What the host adapter answers.
const (
	hostReady     = "ready"
	hostStopped   = "stopped"
	hostUncertain = "uncertain"

	outcomeUnknown = "unknown" // the host never heard of the attempt
	outcomeOpen    = "open"    // it began and has not finished

	modeDeploy  = "deploy"
	modeRestore = "restore"
)

var (
	imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	attemptName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
)

// Target is the host and registry of one stage, reached with its own role.
type Target interface {
	// Present reports whether the stage's registry has an image digest.
	Present(ctx context.Context, image string) (bool, error)
	// Observe asks the host what it runs, and what became of one attempt.
	Observe(ctx context.Context, attempt string) (Host, error)
	// Apply sends a change and does not wait for it. It reports whether the
	// host may have received it, which a lost reply leaves open.
	Apply(ctx context.Context, attempt, expected, image, mode string) (sent bool, err error)
	// Check runs the image's check in the container. An error means that there
	// is no verdict.
	Check(ctx context.Context, attempt, image, revision string) (*Check, error)
}

// Opener reaches a stage's target.
type Opener func(ctx context.Context, s Stage) (Target, error)

// Run takes the one action that an instruction asks for, and returns what to
// report. A target that gives no answer is reported as a missing host, so that
// Beacon asks again soon. Run returns an error only for an instruction that
// this Worker was not configured for. It touches nothing then.
func (e Enrollment) Run(ctx context.Context, i Instruction, open Opener, now func() time.Time) (Report, error) {
	index, err := e.expected(i)
	if err != nil {
		return Report{}, err
	}
	r := Report{ClaimVersion: i.ClaimVersion, Attempt: i.Attempt}
	s := step{enrollment: e, Instruction: i, index: index, open: open, now: now, report: &r}
	if err := s.take(ctx); err != nil {
		log.Printf("%s in %s: no answer: %v", i.Action, i.Stage, err)
		r.Host, r.Check = nil, nil
	}
	return r, nil
}

// expected checks an instruction against the enrollment and returns the index
// of its stage.
func (e Enrollment) expected(i Instruction) (int, error) {
	index, found := e.find(i.Stage)
	named := attemptName.MatchString(i.Attempt) && attemptName.MatchString(i.DeployAttempt)
	restores := pipeline.RestoreOf(i.Attempt, i.DeployAttempt)
	switch i.Action {
	case ActionRestore:
		named = named && restores
	case ActionObserve:
		named = named && (restores || i.Attempt == i.DeployAttempt)
	default:
		named = named && i.Attempt == i.DeployAttempt
	}
	switch {
	case i.Schema != InstructionSchema || i.Project != e.Project || i.Deployment != e.Deployment || i.Enrollment != e.Digest || !found:
		return 0, errors.New("the instruction is for another enrollment")
	case !named || i.ClaimVersion < 1 || !imageDigest.MatchString(i.Image):
		return 0, errors.New("the instruction is malformed")
	}
	switch i.Action {
	case ActionPrepare, ActionDeploy, ActionObserve, ActionRestore:
		return index, nil
	case ActionCheck:
		if e.Stages[index].Check != nil {
			return index, nil
		}
	}
	return 0, errors.New("the stage has no such action")
}

// step is one instruction being carried out.
type step struct {
	enrollment Enrollment
	Instruction
	index  int
	open   Opener
	now    func() time.Time
	report *Report
}

// take carries the instruction out. An error means that something it depends
// on gave no answer, and that nothing was sent.
func (s step) take(ctx context.Context) error {
	target, err := s.open(ctx, s.enrollment.Stages[s.index])
	if err != nil {
		return err
	}
	if s.Action == ActionPrepare {
		present, err := target.Present(ctx, s.Image)
		if err != nil {
			return err
		}
		if !present {
			s.report.Refused = ImageMissing
			return nil
		}
	}
	host, err := target.Observe(ctx, s.Attempt)
	if err != nil {
		return err
	}
	s.report.Host = &host
	switch s.Action {
	case ActionDeploy:
		return s.deploy(ctx, target, host)
	case ActionRestore:
		s.restore(ctx, target, host)
	case ActionCheck:
		if host.State != hostReady || host.Attempt != s.Attempt || host.Image != s.Image {
			return nil
		}
		verdict, err := target.Check(ctx, s.Attempt, s.Image, host.Revision)
		if err != nil {
			log.Printf("check in %s: no verdict: %v", s.Stage, err)
			return nil
		}
		s.report.Check = verdict
	}
	return nil
}

func notBegun(h Host) bool {
	return (h.State == hostReady || h.State == hostStopped) && h.Outcome == outcomeUnknown
}

// abandoned reports whether the host began this attempt and stopped waiting
// for it. Sending the same attempt again continues it, with no second signal.
func abandoned(h Host) bool { return h.State == hostUncertain && h.Outcome == outcomeOpen }

func (s step) deploy(ctx context.Context, target Target, host Host) error {
	refused := s.enrollment.deployRefused(s.index, s.Instruction, s.now())
	if abandoned(host) {
		// The expiry decides when a deploy may begin, not when it may finish.
		// Any other fault is not a refusal, because the host is not untouched.
		if refused == "" || refused == ApprovalExpired {
			s.send(ctx, target, modeDeploy)
		} else {
			log.Printf("deploy in %s: the host began this attempt and stopped waiting, and it cannot continue: %s", s.Stage, refused)
		}
		return nil
	}
	if !notBegun(host) {
		return nil
	}
	// A stopped host names the image to go back to, so only its revision counts.
	if host.Revision != s.ExpectedRevision || host.Revision != s.ReplacesRevision || host.State == hostReady && host.Image != s.ReplacesImage {
		refused = TargetChanged
	}
	if refused == "" && s.index > 0 {
		good, err := s.earlierStage(ctx)
		if err != nil {
			return err
		}
		if !good {
			refused = EarlierStageChanged
		} else {
			// That took time, and the approval may have expired.
			refused = s.enrollment.deployRefused(s.index, s.Instruction, s.now())
		}
	}
	if refused != "" {
		s.report.Refused = refused
		return nil
	}
	s.send(ctx, target, modeDeploy)
	return nil
}

// earlierStage confirms that the stage before runs this same image now and,
// where it has a check, passes it again. Beacon cannot skip a stage for us.
func (s step) earlierStage(ctx context.Context) (bool, error) {
	before := s.enrollment.Stages[s.index-1]
	target, err := s.open(ctx, before)
	if err != nil {
		return false, err
	}
	host, err := target.Observe(ctx, s.Attempt)
	if err != nil {
		return false, err
	}
	switch host.State {
	case hostReady:
	case hostStopped:
		return false, nil
	default:
		return false, errors.New("the earlier stage is " + host.State)
	}
	if host.Image != s.Image || before.Check == nil {
		return host.Image == s.Image, nil
	}
	verdict, err := target.Check(ctx, host.Attempt, host.Image, host.Revision)
	if err != nil {
		return false, err
	}
	return verdict.Outcome == "passed", nil
}

func (s step) restore(ctx context.Context, target Target, host Host) {
	allowed := s.enrollment.restoreAllowed(s.index, s.Instruction)
	if abandoned(host) {
		if allowed {
			s.send(ctx, target, modeRestore)
		} else {
			log.Printf("restore in %s: the host began this attempt and stopped waiting, and its approval does not allow it to continue", s.Stage)
		}
		return
	}
	if !notBegun(host) {
		return
	}
	// What this release deployed, restored or the host rolled back. Or what ran
	// before, if it stopped by itself. Nothing restarts a host that runs it.
	ours := host.Attempt == s.DeployAttempt || pipeline.RestoreOf(host.Attempt, s.DeployAttempt) ||
		host.Attempt == "rollback-"+s.DeployAttempt || host.State == hostStopped && host.Revision == s.ReplacesRevision
	if !allowed || !ours {
		s.report.Refused = NotOurs
		return
	}
	if host.Revision != s.ExpectedRevision {
		return // Beacon learns the new revision from the answer.
	}
	s.send(ctx, target, modeRestore)
}

// send applies the instruction. A lost reply still counts as sent, and the
// next observation settles it.
func (s step) send(ctx context.Context, target Target, mode string) {
	sent, err := target.Apply(ctx, s.Attempt, s.ExpectedRevision, s.Image, mode)
	if s.report.Sent = sent; err != nil {
		log.Printf("%s in %s: sent %v: %v", mode, s.Stage, sent, err)
	}
}
