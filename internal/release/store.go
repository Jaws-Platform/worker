package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

var (
	errChanged  = errors.New("release or active policy changed")
	errNotFound = errors.New("record not found")
)

type dynamo interface {
	GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	UpdateItem(context.Context, *dynamodb.UpdateItemInput, ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
	TransactWriteItems(context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error)
}

type Store struct {
	client dynamo
	table  string
}

func NewStore(client *dynamodb.Client, table string) *Store {
	return &Store{client: client, table: table}
}

type Admission struct {
	ID             string     `json:"release_id"`
	Project        string     `json:"project"`
	RequestID      string     `json:"request_id"`
	Repository     string     `json:"repository"`
	Deployment     string     `json:"deployment"`
	Image          string     `json:"image"`
	PolicyRevision string     `json:"policy_revision"`
	PolicyHash     string     `json:"runtime_policy_sha256"`
	Grant          Deployment `json:"grant"`
}

type Observation struct {
	Attempt  string `json:"attempt"`
	Revision string `json:"revision"`
	At       int64  `json:"confirmed_at"`
}

type Progress struct {
	Stage       int           `json:"stage_index"`
	Predecessor string        `json:"expected_target_revision,omitempty"`
	Observed    []Observation `json:"observed,omitempty"`
	Status      string        `json:"status"`
	Reason      string        `json:"reason,omitempty"`
}

type Record struct {
	Admission
	Progress
	Version       int64
	NextCheck     int64
	Attempt       string
	AdmissionHash string
}

func releaseID(project, requestID string) string {
	return "r-" + hash([]byte(project+"\x00"+requestID))
}

func attemptID(id string, stage int) string {
	return "a-" + hash([]byte(id+"\x00"+strconv.Itoa(stage)))
}

type item = map[string]ddb.AttributeValue

func textAttr(value string) ddb.AttributeValue {
	return &ddb.AttributeValueMemberS{Value: value}
}

func numberAttr(value int64) ddb.AttributeValue {
	return &ddb.AttributeValueMemberN{Value: strconv.FormatInt(value, 10)}
}

func key(project, id string) item {
	return item{"project": textAttr(project), "release_id": textAttr(id)}
}

func readText(i item, field string) (string, error) {
	if v, ok := i[field].(*ddb.AttributeValueMemberS); ok && v.Value != "" {
		return v.Value, nil
	}
	return "", fmt.Errorf("missing or invalid record field %s", field)
}

func readNumber(i item, field string) (int64, error) {
	if v, ok := i[field].(*ddb.AttributeValueMemberN); ok {
		return strconv.ParseInt(v.Value, 10, 64)
	}
	return 0, fmt.Errorf("missing or invalid record field %s", field)
}

func (s *Store) get(ctx context.Context, project, id string) (item, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(s.table), Key: key(project, id), ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, errNotFound
	}
	return out.Item, nil
}

func (p Policy) Item() (map[string]map[string]string, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return map[string]map[string]string{
		"project":     {"S": p.Project},
		"release_id":  {"S": policyKey},
		"policy":      {"S": string(raw)},
		"policy_hash": {"S": hash(raw)},
	}, nil
}

func (s *Store) policy(ctx context.Context, project string) (Policy, string, error) {
	i, err := s.get(ctx, project, policyKey)
	if err != nil {
		return Policy{}, "", err
	}
	doc, err := readText(i, "policy")
	if err != nil {
		return Policy{}, "", err
	}
	checksum, err := readText(i, "policy_hash")
	if err != nil || checksum != hash([]byte(doc)) {
		return Policy{}, "", errors.New("active policy document does not match its checksum")
	}
	var p Policy
	if err := Decode([]byte(doc), &p); err != nil {
		return Policy{}, "", err
	}
	if p.Project != project {
		return Policy{}, "", errors.New("active policy belongs to another project")
	}
	return p, checksum, p.validate()
}

func (s *Store) record(ctx context.Context, project, id string) (Record, error) {
	i, err := s.get(ctx, project, id)
	if err != nil {
		return Record{}, err
	}
	doc, err := readText(i, "admission")
	if err != nil {
		return Record{}, err
	}
	state, err := readText(i, "progress")
	if err != nil {
		return Record{}, err
	}
	r := Record{AdmissionHash: hash([]byte(doc))}
	if err := Decode([]byte(doc), &r.Admission); err != nil {
		return Record{}, err
	}
	if err := Decode([]byte(state), &r.Progress); err != nil {
		return Record{}, err
	}
	r.Version, err = readNumber(i, "version")
	if err != nil || r.Version < 1 {
		return Record{}, errors.New("invalid release record version")
	}
	r.Attempt, err = readText(i, "current_attempt")
	if err != nil {
		return Record{}, err
	}
	if _, scheduled := i["next_check_at"]; scheduled {
		r.NextCheck, err = readNumber(i, "next_check_at")
		if err != nil || r.NextCheck < 1 {
			return Record{}, errors.New("invalid release check time")
		}
	}
	if r.Project != project || r.ID != id || id != releaseID(project, r.RequestID) ||
		r.Stage < 0 || r.Stage >= len(r.Grant.Route) || r.Attempt != attemptID(id, r.Stage) ||
		len(r.Observed) < r.Stage || len(r.Observed) > r.Stage+1 {
		return Record{}, errors.New("inconsistent admitted release or recorded attempt")
	}
	for index, observed := range r.Observed {
		if observed.Attempt != attemptID(id, index) || !label.MatchString(observed.Revision) || observed.At < 1 {
			return Record{}, errors.New("invalid observed deployment receipt")
		}
	}
	return r, nil
}

func (s *Store) policyCheck(project, checksum string) ddb.TransactWriteItem {
	return ddb.TransactWriteItem{ConditionCheck: &ddb.ConditionCheck{
		TableName: aws.String(s.table), Key: key(project, policyKey),
		ConditionExpression:       aws.String("policy_hash = :hash"),
		ExpressionAttributeValues: item{":hash": textAttr(checksum)},
	}}
}

func (s *Store) transact(ctx context.Context, writes ...ddb.TransactWriteItem) error {
	_, err := s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: writes})
	var canceled *ddb.TransactionCanceledException
	if errors.As(err, &canceled) {
		for _, reason := range canceled.CancellationReasons {
			if code := aws.ToString(reason.Code); code == "ConditionalCheckFailed" || code == "TransactionConflict" {
				return errChanged
			}
		}
	}
	var conflict *ddb.TransactionConflictException
	if errors.As(err, &conflict) {
		return errChanged
	}
	return err
}

func (s *Store) admit(ctx context.Context, admission Admission, now int64) error {
	admitted, err := json.Marshal(admission)
	if err != nil {
		return err
	}
	i := key(admission.Project, admission.ID)
	i["admission"] = textAttr(string(admitted))
	i["progress"] = textAttr(`{"stage_index":0,"status":"admitted"}`)
	i["version"] = numberAttr(1)
	i["current_attempt"] = textAttr(attemptID(admission.ID, 0))
	i["next_check_at"] = numberAttr(now)
	put := ddb.TransactWriteItem{Put: &ddb.Put{
		TableName: aws.String(s.table), Item: i, ConditionExpression: aws.String("attribute_not_exists(#project)"),
		ExpressionAttributeNames: map[string]string{"#project": "project"},
	}}
	return s.transact(ctx, s.policyCheck(admission.Project, admission.PolicyHash), put)
}

// save updates only mutable fields. A racing or expired holder cannot write
// after another invocation has advanced the record's version.
func (s *Store) save(ctx context.Context, old Record, p Progress, next int64, policyHash string, checks ...ddb.TransactWriteItem) (Record, error) {
	progress, err := json.Marshal(p)
	if err != nil {
		return old, err
	}
	attempt := attemptID(old.ID, p.Stage)
	values := item{
		":version": numberAttr(old.Version), ":next_version": numberAttr(old.Version + 1),
		":attempt": textAttr(old.Attempt), ":next_attempt": textAttr(attempt), ":progress": textAttr(string(progress)),
	}
	update := "SET #version = :next_version, current_attempt = :next_attempt, #progress = :progress"
	if next > 0 {
		update += ", next_check_at = :next"
		values[":next"] = numberAttr(next)
	} else {
		update += " REMOVE next_check_at"
	}
	u := ddb.Update{
		TableName: aws.String(s.table), Key: key(old.Project, old.ID),
		UpdateExpression:          aws.String(update),
		ConditionExpression:       aws.String("#version = :version AND current_attempt = :attempt"),
		ExpressionAttributeNames:  map[string]string{"#version": "version", "#progress": "progress"},
		ExpressionAttributeValues: values,
	}
	if policyHash == "" {
		_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName: u.TableName, Key: u.Key, UpdateExpression: u.UpdateExpression, ConditionExpression: u.ConditionExpression,
			ExpressionAttributeNames: u.ExpressionAttributeNames, ExpressionAttributeValues: u.ExpressionAttributeValues,
		})
		var conditional *ddb.ConditionalCheckFailedException
		if errors.As(err, &conditional) {
			err = errChanged
		}
	} else {
		writes := []ddb.TransactWriteItem{s.policyCheck(old.Project, policyHash), {Update: &u}}
		err = s.transact(ctx, append(writes, checks...)...)
	}
	if err != nil {
		return old, err
	}
	old.Progress = p
	old.Attempt = attempt
	old.NextCheck = next
	old.Version++
	return old, nil
}
