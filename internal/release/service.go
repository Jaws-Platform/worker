package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

const (
	checkInterval = 30 * time.Second
	claimInterval = 70 * time.Second
	workLimit     = 50 * time.Second
)

type Authorizer interface {
	Verify(context.Context, Policy, string) error
}

type Provider interface {
	Open(context.Context, Stage) (DeploymentTarget, error)
}

type DeploymentTarget interface {
	Observe(context.Context, string) (TargetRevision, error)
	Deploy(context.Context, string, string, string) error
}

type TargetRevision struct {
	State    string `json:"state"`
	Revision string `json:"revision"`
	Attempt  string `json:"attempt"`
	Image    string `json:"image"`
}

type Runtime struct {
	Store    *Store
	Auth     Authorizer
	Provider Provider
	Now      func() time.Time
}

type Submission struct {
	Project    string `json:"project"`
	Deployment string `json:"deployment"`
	RequestID  string `json:"request_id"`
	Image      string `json:"image"`
	Token      string `json:"oidc_token"`
}

type Acknowledgement struct {
	ID             string `json:"release_id"`
	Image          string `json:"image"`
	PolicyRevision string `json:"policy_revision"`
}

func (s Runtime) Submit(ctx context.Context, raw json.RawMessage) (Acknowledgement, error) {
	var in Submission
	if len(raw) > 32*1024 || Decode(raw, &in) != nil || !validProject(in.Project) ||
		!policyName.MatchString(in.Deployment) || !label.MatchString(in.RequestID) || in.Token == "" || len(in.Token) > 20000 {
		return Acknowledgement{}, errors.New("invalid release submission")
	}
	p, policyHash, err := s.Store.policy(ctx, in.Project)
	if err != nil || s.Auth.Verify(ctx, p, in.Token) != nil {
		return Acknowledgement{}, errors.New("repository authentication failed")
	}
	id := releaseID(in.Project, in.RequestID)
	admission := Admission{
		ID: id, Project: in.Project, RequestID: in.RequestID, Repository: p.Repository,
		Deployment: in.Deployment, Image: in.Image, PolicyRevision: p.PolicyRevision,
		PolicyHash: policyHash, Grant: p.Deployments[in.Deployment],
	}
	for attempt := range 6 {
		// A released acknowledgement remains retrievable with valid authority after
		// a policy update. Execution itself always checks the active revision.
		r, err := s.Store.record(ctx, in.Project, id)
		if err == nil {
			if r.Image != in.Image || r.Deployment != in.Deployment || r.Repository != p.Repository {
				return Acknowledgement{}, errors.New("request ID already binds a different release")
			}
			return acknowledge(r.Admission), nil
		}
		if !errors.Is(err, errNotFound) {
			return Acknowledgement{}, fmt.Errorf("read admitted release: %w", err)
		}
		if len(admission.Grant.Route) == 0 || !imageAllowed(p.ImageSources, in.Image) {
			return Acknowledgement{}, errors.New("deployment or image is outside the reviewed grant")
		}
		err = s.Store.admit(ctx, admission, s.Now().Unix())
		if err == nil {
			return acknowledge(admission), nil
		}
		if !errors.Is(err, errChanged) {
			return Acknowledgement{}, fmt.Errorf("admission result is uncertain, retry with the original request ID: %w", err)
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Acknowledgement{}, ctx.Err()
		case <-timer.C:
		}
	}
	return Acknowledgement{}, errors.New("admission changed concurrently; retry with the original request ID")
}

func acknowledge(a Admission) Acknowledgement {
	return Acknowledgement{ID: a.ID, Image: a.Image, PolicyRevision: a.PolicyRevision}
}

type Wake struct {
	Project string `json:"project"`
	ID      string `json:"release_id"`
}

type Result struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

func (s Runtime) Wake(project string) func(context.Context, json.RawMessage) (Result, error) {
	return func(ctx context.Context, raw json.RawMessage) (Result, error) {
		var wake Wake
		if len(raw) > 4096 || Decode(raw, &wake) != nil || wake.Project != project || !validProject(project) {
			return Result{}, errors.New("invalid project-scoped wake")
		}
		suffix, ok := strings.CutPrefix(wake.ID, "r-")
		if !ok || !hexDigest.MatchString(suffix) {
			return Result{}, errors.New("invalid release ID")
		}
		ctx, cancel := context.WithTimeout(ctx, workLimit)
		defer cancel()
		return s.work(ctx, wake)
	}
}

func (s Runtime) work(ctx context.Context, wake Wake) (Result, error) {
	r, err := s.Store.record(ctx, wake.Project, wake.ID)
	if errors.Is(err, errNotFound) {
		return Result{Status: "ignored", Reason: "unknown release"}, nil
	}
	if err != nil {
		return Result{}, err
	}
	now := s.Now()
	if r.NextCheck == 0 || r.NextCheck > now.Unix() {
		return status(r), nil
	}
	p, policyHash, err := s.Store.policy(ctx, wake.Project)
	if err != nil && !errors.Is(err, errNotFound) {
		return Result{}, err
	}
	if policyHash != r.PolicyHash || p.PolicyRevision != r.PolicyRevision || p.Repository != r.Repository ||
		!imageAllowed(p.ImageSources, r.Image) || !reflect.DeepEqual(p.Deployments[r.Deployment], r.Grant) {
		return s.finish(ctx, r, r.Progress, "held", "active policy does not match admission", checkInterval, "")
	}

	lease := now.Add(claimInterval).Unix()
	progress := r.Progress
	progress.Status, progress.Reason = "claimed", ""
	r, err = s.Store.save(ctx, r, progress, lease, policyHash)
	if err != nil {
		return raceOrError(err)
	}

	checks, reason, err := s.prerequisites(ctx, r)
	if err != nil {
		return Result{}, err
	}
	if reason != "" {
		return s.finish(ctx, r, r.Progress, "held", reason, checkInterval, policyHash)
	}
	if len(r.Observed) > r.Stage {
		return s.advance(ctx, r)
	}

	target, err := s.Provider.Open(ctx, r.Grant.Route[r.Stage])
	if err != nil {
		return s.finish(ctx, r, r.Progress, "held", "target identity could not be verified", checkInterval, policyHash)
	}
	observed, err := target.Observe(ctx, r.Attempt)
	if err != nil || observed.State != "ready" || !label.MatchString(observed.Revision) {
		return s.finish(ctx, r, r.Progress, "held", "target outcome is uncertain", checkInterval, policyHash)
	}
	if observed.Attempt == r.Attempt {
		if r.Predecessor == "" || observed.Image != r.Image || observed.Revision == r.Predecessor {
			return s.finish(ctx, r, r.Progress, "held", "target receipt conflicts with the recorded attempt", checkInterval, policyHash)
		}
		progress = r.Progress
		progress.Observed = append(progress.Observed, Observation{Attempt: r.Attempt, Revision: observed.Revision, At: s.Now().Unix()})
		progress.Predecessor = ""
		return s.finish(ctx, r, progress, "checking", "", time.Second, policyHash)
	}
	if r.Predecessor != "" && r.Predecessor != observed.Revision {
		return s.finish(ctx, r, r.Progress, "held", "target moved outside the recorded attempt", checkInterval, policyHash)
	}

	// Record the predecessor before any write. The provider fences on this
	// revision and the stable attempt ID, including after a lost response.
	progress = r.Progress
	progress.Predecessor = observed.Revision
	progress.Status = "deploying"
	r, err = s.Store.save(ctx, r, progress, lease, policyHash, checks...)
	if err != nil {
		return raceOrError(err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	status, reason := "checking", "awaiting target observation"
	if err := target.Deploy(ctx, r.Attempt, r.Predecessor, r.Image); err != nil {
		status, reason = "held", "deployment response is uncertain"
	}
	return s.finish(ctx, r, progress, status, reason, checkInterval, policyHash)
}

func (s Runtime) advance(ctx context.Context, r Record) (Result, error) {
	_, reason, err := s.checkGates(ctx, r, r.Stage, "after", r.Grant.Route[r.Stage].After)
	if err != nil {
		return Result{}, err
	}
	if reason != "" {
		return s.finish(ctx, r, r.Progress, "held", reason, checkInterval, r.PolicyHash)
	}
	if r.Stage+1 == len(r.Grant.Route) {
		return s.finish(ctx, r, r.Progress, "complete", "", 0, r.PolicyHash)
	}
	progress := r.Progress
	progress.Stage++
	return s.finish(ctx, r, progress, "checking", "", time.Second, r.PolicyHash)
}

func (s Runtime) finish(ctx context.Context, old Record, p Progress, state, reason string, delay time.Duration, policyHash string) (Result, error) {
	p.Status, p.Reason = state, reason
	var next int64
	if delay > 0 {
		next = s.Now().Add(delay).Unix()
	}
	r, err := s.Store.save(ctx, old, p, next, policyHash)
	if err != nil {
		return raceOrError(err)
	}
	return status(r), nil
}

func status(r Record) Result {
	return Result{Status: r.Status, Reason: r.Reason}
}

func raceOrError(err error) (Result, error) {
	if errors.Is(err, errChanged) {
		return Result{Status: "ignored", Reason: "release or policy changed concurrently"}, nil
	}
	return Result{}, err
}
