package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/Jaws-Platform/worker/internal/stage"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/aws/aws-sdk-go-v2/aws"
)

// Beacon hands a step to another Worker 3 minutes after the claim, and wants
// the report within 150 seconds. The claim and the report take up to 8 each.
const (
	stepTime   = 130 * time.Second
	reportTime = 10 * time.Second
)

// A published version cannot change, so what runs is what the owner released.
var publishedWorker = regexp.MustCompile(`^arn:aws:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]{1,64}:[1-9][0-9]{0,15}$`)

// privateReleaseWorker takes one step of a release at each wake.
type privateReleaseWorker struct {
	api        pausedWorker
	enrollment stage.Enrollment
	open       stage.Opener
	now        func() time.Time
}

func startReleaseWorker(api pausedWorker, cfg aws.Config) error {
	cfg.BaseEndpoint = nil
	cfg.EndpointResolver = nil
	cfg.EndpointResolverWithOptions = nil
	w, err := newReleaseWorker(api, os.Getenv("JAWS_RELEASE_ENROLLMENT"), release.AWS{Config: cfg}.Stages)
	if err != nil {
		return err
	}
	log.Printf("release Worker of %s/%s, enrollment %s", w.enrollment.Project, w.enrollment.Deployment, w.enrollment.Digest)
	lambda.Start(w.run)
	return nil
}

func newReleaseWorker(api pausedWorker, raw string, stages func(region string) stage.Opener) (privateReleaseWorker, error) {
	enrollment, err := stage.Parse([]byte(raw))
	if err != nil {
		return privateReleaseWorker{}, fmt.Errorf("JAWS_RELEASE_ENROLLMENT: %w", err)
	}
	if enrollment.Project != api.project {
		return privateReleaseWorker{}, errors.New("JAWS_RELEASE_ENROLLMENT is for another project than PROJECT")
	}
	return privateReleaseWorker{api: api, enrollment: enrollment, open: stages(enrollment.Region), now: time.Now}, nil
}

func (w privateReleaseWorker) run(ctx context.Context, wake release.OperationWake) error {
	invoked, ok := lambdacontext.FromContext(ctx)
	if !ok || !publishedWorker.MatchString(invoked.InvokedFunctionArn) {
		return errors.New("invoke the Worker by a published numeric version")
	}
	if wake.Project != w.api.project || !privateOperation.MatchString(wake.OperationID) {
		return errors.New("the wake does not name a release of this project")
	}
	status, raw, err := w.api.privatePOST(ctx, wake.OperationID, "claim", map[string]string{"enrollment": w.enrollment.Digest})
	if err != nil || status == http.StatusNoContent {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("Beacon refused the claim with HTTP %d %s", status, beaconError(raw))
	}
	var instruction stage.Instruction
	if err := release.Decode(raw, &instruction); err != nil {
		return fmt.Errorf("Beacon sent an instruction that this Worker does not know: %w", err)
	}
	if instruction.OperationID != wake.OperationID {
		return errors.New("Beacon sent an instruction for another release")
	}
	report, err := w.step(ctx, instruction)
	if err != nil {
		return err
	}
	status, raw, err = w.api.privatePOST(ctx, wake.OperationID, "report", report)
	switch {
	case err != nil:
		return err
	case status == http.StatusNoContent:
		return nil
	case status == http.StatusConflict && beaconError(raw) == "stale_claim":
		// Beacon has given the step to a later claim. Waking again helps nobody.
		log.Printf("%s in %s: the report was too late", instruction.Action, instruction.Stage)
		return nil
	}
	return fmt.Errorf("Beacon refused the report with HTTP %d %s", status, beaconError(raw))
}

// step leaves enough of the function's time for the report. A step that ran
// out of time reports that it has no answer.
func (w privateReleaseWorker) step(ctx context.Context, i stage.Instruction) (stage.Report, error) {
	if end, limited := ctx.Deadline(); limited {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, end.Add(-reportTime))
		defer cancel()
	}
	ctx, cancel := context.WithTimeout(ctx, stepTime)
	defer cancel()
	return w.enrollment.Run(ctx, i, w.open, w.now)
}

// beaconError returns the code in an error body, or nothing.
func beaconError(raw []byte) string {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	return body.Error
}
