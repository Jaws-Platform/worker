package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// Only trusted Tooling gate recorders may write evidence. Each receipt
// identifies the admission and the exact gate slot, including the attempt.
type Evidence struct {
	GateKey          string `json:"gate_key"`
	AdmissionHash    string `json:"admission_sha256"`
	Attempt          string `json:"attempt"`
	Outcome          string `json:"outcome"`
	Source           string `json:"source"`
	ObservedRevision string `json:"observed_revision,omitempty"`
	Started          int64  `json:"started_at"`
	Completed        int64  `json:"completed_at"`
}

func gateKey(id string, stage int, phase string, index int) string {
	return fmt.Sprintf("gate#%s#%d#%s#%d", id, stage, phase, index)
}

func (s Runtime) prerequisites(ctx context.Context, r Record) ([]ddb.TransactWriteItem, string, error) {
	var checks []ddb.TransactWriteItem
	for stage := 0; stage <= r.Stage; stage++ {
		step := r.Grant.Route[stage]
		got, reason, err := s.checkGates(ctx, r, stage, "before", step.Before)
		if reason != "" || err != nil {
			return nil, reason, err
		}
		checks = append(checks, got...)
		if stage < r.Stage {
			got, reason, err = s.checkGates(ctx, r, stage, "after", step.After)
			if reason != "" || err != nil {
				return nil, reason, err
			}
			checks = append(checks, got...)
		}
	}
	return checks, "", nil
}

func (s Runtime) checkGates(ctx context.Context, r Record, stage int, phase string, gates []Gate) ([]ddb.TransactWriteItem, string, error) {
	var checks []ddb.TransactWriteItem
	for index, gate := range gates {
		if gate.Evaluation != nil {
			return nil, "verified evaluation needs a qualified evidence verifier", nil
		}
		id := gateKey(r.ID, stage, phase, index)
		reason := fmt.Sprintf("%s %s gate %d is awaiting valid evidence", r.Grant.Route[stage].Stage, phase, index+1)
		i, err := s.Store.get(ctx, r.Project, id)
		if errors.Is(err, errNotFound) {
			return nil, reason, nil
		}
		if err != nil {
			return nil, "", err
		}
		doc, err := readText(i, "gate_evidence")
		var e Evidence
		if err != nil || Decode([]byte(doc), &e) != nil ||
			e.GateKey != id || e.AdmissionHash != r.AdmissionHash || e.Attempt != attemptID(r.ID, stage) ||
			e.Outcome != "passed" || e.Source == "" || e.Started < 1 || e.Started > e.Completed || e.Completed > s.Now().Unix() {
			return nil, reason, nil
		}
		if phase == "after" && (e.ObservedRevision != r.Observed[stage].Revision || e.Started < r.Observed[stage].At) {
			return nil, reason, nil
		}
		if gate.HealthyFor != "" {
			minimum, _ := time.ParseDuration(gate.HealthyFor)
			if float64(e.Completed-e.Started) < minimum.Seconds() {
				return nil, reason, nil
			}
		}
		checks = append(checks, ddb.TransactWriteItem{ConditionCheck: &ddb.ConditionCheck{
			TableName: aws.String(s.Store.table), Key: key(r.Project, id),
			ConditionExpression:       aws.String("gate_evidence = :evidence"),
			ExpressionAttributeValues: item{":evidence": textAttr(doc)},
		}})
	}
	return checks, "", nil
}
