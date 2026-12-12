package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
)

const (
	policyKey                = "policy"
	maxDispatchPrerequisites = 98 // DynamoDB also checks policy and updates the release.
)

var (
	label      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
	policyName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	accountID  = regexp.MustCompile(`^[0-9]{12}$`)
	hexDigest  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ecrSource  = regexp.MustCompile(`^[0-9]{12}[.]dkr[.]ecr[.][a-z0-9-]+[.]amazonaws[.]com/[a-z0-9]+([._/-][a-z0-9]+)*$`)
	githubRepo = regexp.MustCompile(`^https://github[.]com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$`)
	dnsHost    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	iamRole    = regexp.MustCompile(`^role/([A-Za-z0-9_+=,.@-]+/)*[A-Za-z0-9_+=,.@-]+$`)
	regionName = regexp.MustCompile(`^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z0-9]+-[0-9]+$`)
	instanceID = regexp.MustCompile(`^i-([0-9a-f]{8}|[0-9a-f]{17})$`)
	docName    = regexp.MustCompile(`^document/[A-Za-z0-9_.-]{3,128}$`)
	docVersion = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// Review is the release enrollment emitted by Core's prepare-tooling command.
type Review struct {
	ContractVersion    string                   `json:"contract_version,omitempty"`
	RestrictedAccounts []string                 `json:"restricted_accounts,omitempty"`
	Status             string                   `json:"status"`
	PolicyRevision     string                   `json:"policy_revision"`
	ToolingAccount     string                   `json:"tooling_account"`
	Projects           map[string]reviewProject `json:"projects"`
}

type reviewProject struct {
	Region           string                      `json:"region,omitempty"`
	EnvironmentOrder []string                    `json:"environment_order,omitempty"`
	Repository       string                      `json:"repository"`
	NamePrefix       string                      `json:"name_prefix,omitempty"`
	ImageSources     []string                    `json:"image_sources"`
	Deployments      map[string]reviewDeployment `json:"deployments"`
}

type reviewDeployment struct {
	Pipeline string       `json:"pipeline"`
	Service  string       `json:"service"`
	Stages   []ReviewStep `json:"stages"`
}

type ReviewStep struct {
	Stage   string `json:"target"`
	Alias   string `json:"account_alias"`
	Account string `json:"aws_account_id"`
	Before  []Gate `json:"before_deploy,omitempty"`
	After   []Gate `json:"after_deploy,omitempty"`
}

type Gate struct {
	Test       string          `json:"test,omitempty"`
	Approval   string          `json:"approval,omitempty"`
	HealthyFor string          `json:"healthy_for,omitempty"`
	Evaluation json.RawMessage `json:"verified_evaluation,omitempty"`
}

// Bindings is owner-supplied runtime configuration. Its physical identities
// are resolved against the entire reviewed enrollment before policy is emitted.
type Bindings struct {
	ManagementID string                       `json:"verified_management_account_id,omitempty"`
	Repositories map[string]CI                `json:"repositories"`
	ImageSources map[string]string            `json:"image_sources"`
	Targets      map[string]map[string]Target `json:"targets"`
}

type CI struct {
	Provider     string `json:"provider,omitempty"`
	Role         string `json:"verification_role"`
	Subject      string `json:"subject"`
	RepositoryID string `json:"repository_id"`
}

type Target struct {
	Region   string   `json:"region"`
	Instance string   `json:"instance_id"`
	Role     string   `json:"deployment_role"`
	Observe  Document `json:"observe_document"`
	Apply    Document `json:"apply_document"`
}

type Document struct {
	ARN     string `json:"arn"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type Policy struct {
	Region             string                `json:"region,omitempty"`
	EnvironmentOrder   []string              `json:"environment_order,omitempty"`
	ContractVersion    string                `json:"contract_version,omitempty"`
	RestrictedAccounts []string              `json:"restricted_accounts,omitempty"`
	Project            string                `json:"project"`
	Repository         string                `json:"repository"`
	PolicyRevision     string                `json:"policy_revision"`
	ToolingAccount     string                `json:"tooling_account"`
	CI                 CI                    `json:"ci"`
	ImageSources       []string              `json:"image_sources"`
	Deployments        map[string]Deployment `json:"deployments"`
}

type Deployment struct {
	Pipeline string  `json:"pipeline"`
	Service  string  `json:"service"`
	Route    []Stage `json:"route"`
}

type Stage struct {
	ReviewStep
	Target Target `json:"binding"`
}

func Decode(data []byte, value any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	return nil
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func Compile(review Review, bindings Bindings) ([]Policy, error) {
	if len(review.Projects) == 0 || !sameKeys(review.Projects, bindings.Repositories) {
		return nil, errors.New("CI bindings must cover exactly the reviewed projects")
	}
	usedImages := make(map[string]bool)
	usedHosts := make(map[[2]string]bool)
	hostServices := make(map[[3]string]string)
	accountStages := make(map[string]string)
	aliases := map[string]string{}
	accounts := map[string]string{}
	var policies []Policy
	for _, project := range slices.Sorted(maps.Keys(review.Projects)) {
		entry := review.Projects[project]
		p := Policy{
			ContractVersion: review.ContractVersion, RestrictedAccounts: slices.Clone(review.RestrictedAccounts),
			Region: entry.Region, EnvironmentOrder: slices.Clone(entry.EnvironmentOrder),
			Project: project, Repository: entry.Repository, CI: bindings.Repositories[project],
			PolicyRevision: review.PolicyRevision, ToolingAccount: review.ToolingAccount,
			Deployments: make(map[string]Deployment),
		}
		if bindings.ManagementID != "" {
			if !accountID.MatchString(bindings.ManagementID) || bindings.ManagementID == review.ToolingAccount {
				return nil, errors.New("invalid protected management identity")
			}
			p.RestrictedAccounts = append(p.RestrictedAccounts, bindings.ManagementID)
		}
		for _, source := range entry.ImageSources {
			usedImages[source] = true
			p.ImageSources = append(p.ImageSources, bindings.ImageSources[source])
		}
		slices.Sort(p.ImageSources)
		for name, deploy := range entry.Deployments {
			d := Deployment{Pipeline: deploy.Pipeline, Service: deploy.Service}
			for _, step := range deploy.Stages {
				if previous := accountStages[step.Account]; previous != "" && previous != step.Stage {
					return nil, fmt.Errorf("workload account %s has conflicting stage bindings", step.Account)
				}
				if review.ContractVersion == "0.16.0" {
					if !policyName.MatchString(step.Alias) || (aliases[step.Account] != "" && aliases[step.Account] != step.Alias) || (accounts[step.Alias] != "" && accounts[step.Alias] != step.Account) {
						return nil, errors.New("inconsistent physical account alias in reviewed stages")
					}
					aliases[step.Account] = step.Alias
					accounts[step.Alias] = step.Account
				}
				accountStages[step.Account] = step.Stage
				target := bindings.Targets[step.Account][deploy.Service]
				usedHosts[[2]string{step.Account, deploy.Service}] = true
				host := [3]string{step.Account, target.Region, target.Instance}
				if previous := hostServices[host]; previous != "" && previous != deploy.Service {
					return nil, fmt.Errorf("services %s and %s select the same dedicated host", previous, deploy.Service)
				}
				hostServices[host] = deploy.Service
				d.Route = append(d.Route, Stage{ReviewStep: step, Target: target})
			}
			p.Deployments[name] = d
		}
		if err := p.validate(); err != nil {
			return nil, fmt.Errorf("project %s: %w", project, err)
		}
		policies = append(policies, p)
	}
	if !sameKeys(bindings.ImageSources, usedImages) {
		return nil, errors.New("image source bindings must cover exactly the reviewed aliases")
	}
	for account, targets := range bindings.Targets {
		if len(targets) == 0 {
			return nil, errors.New("target account has no service bindings")
		}
		for service := range targets {
			if !usedHosts[[2]string{account, service}] {
				return nil, fmt.Errorf("unreviewed service binding %s/%s", account, service)
			}
		}
	}
	return policies, nil
}

func sameKeys[A, B any](a map[string]A, b map[string]B) bool {
	return slices.Equal(slices.Sorted(maps.Keys(a)), slices.Sorted(maps.Keys(b)))
}

func (p Policy) validate() error {
	if !validProject(p.Project) || !hexDigest.MatchString(p.PolicyRevision) || !accountID.MatchString(p.ToolingAccount) {
		return errors.New("invalid reviewed project, policy revision or Tooling account")
	}
	if _, err := p.identity(); err != nil {
		return err
	}
	if len(p.ImageSources) == 0 || len(p.Deployments) == 0 {
		return errors.New("policy needs approved image repositories and named deployments")
	}
	for _, repo := range p.ImageSources {
		if !ecrSource.MatchString(repo) {
			return errors.New("image source must be an exact private ECR repository URI")
		}
	}
	order := map[string]int{"dev": 1, "stage": 2, "prod": 3}
	switch p.ContractVersion {
	case "":
		if p.EnvironmentOrder != nil {
			return errors.New("an unversioned policy cannot set environment order")
		}
	case "0.16.0":
		if !regionName.MatchString(p.Region) || len(p.EnvironmentOrder) == 0 {
			return errors.New("reviewed region and environment order are required")
		}
		order = map[string]int{}
		for i, name := range p.EnvironmentOrder {
			if !policyName.MatchString(name) || order[name] != 0 {
				return errors.New("invalid or repeated reviewed environment")
			}
			order[name] = i + 1
		}
	default:
		return fmt.Errorf("unsupported contract version %q", p.ContractVersion)
	}
	for _, id := range p.RestrictedAccounts {
		if !accountID.MatchString(id) {
			return errors.New("invalid restricted account")
		}
	}
	stages := map[string]string{}
	byAccount := map[string]string{}
	for name, d := range p.Deployments {
		if !policyName.MatchString(name) || !policyName.MatchString(d.Pipeline) || !policyName.MatchString(d.Service) ||
			len(d.Route) == 0 || (p.ContractVersion == "" && d.Route[len(d.Route)-1].Stage == "stage") {
			return fmt.Errorf("deployment %s needs a named service and complete route", name)
		}
		last := 0
		prerequisites := 0
		accounts := make(map[string]bool)
		for _, step := range d.Route {
			if step.Account == p.ToolingAccount || slices.Contains(p.RestrictedAccounts, step.Account) ||
				p.Region != "" && step.Target.Region != p.Region {
				return fmt.Errorf("deployment %s has a protected account or region mismatch", name)
			}
			if p.ContractVersion != "" {
				if prev := stages[step.Stage]; prev != "" && prev != step.Account || byAccount[step.Account] != "" && byAccount[step.Account] != step.Stage {
					return errors.New("inconsistent reviewed environment binding")
				}
				stages[step.Stage] = step.Account
				byAccount[step.Account] = step.Stage
			}
			if order[step.Stage] <= last || accounts[step.Account] || step.Alias == "" || !step.Target.valid(step.Account) {
				return fmt.Errorf("deployment %s has an invalid %s account or target binding", name, step.Stage)
			}
			last = order[step.Stage]
			accounts[step.Account] = true
			prerequisites += len(step.Before)
			if prerequisites > maxDispatchPrerequisites {
				return fmt.Errorf("deployment %s exceeds %d prerequisite gates at dispatch", name, maxDispatchPrerequisites)
			}
			prerequisites += len(step.After)
			for _, gate := range slices.Concat(step.Before, step.After) {
				if err := gate.validate(); err != nil {
					return fmt.Errorf("deployment %s: %w", name, err)
				}
			}
		}
	}
	return nil
}

func validProject(project string) bool {
	return len(project) <= 2048 && policyName.MatchString(project)
}

type repositoryIdentity struct {
	issuer, repositoryPath string
}

func (p Policy) identity() (repositoryIdentity, error) {
	if !docVersion.MatchString(p.CI.RepositoryID) || !validRole(p.CI.Role, p.ToolingAccount) ||
		strings.ContainsAny(p.CI.Subject, "*?\r\n") || strings.HasSuffix(p.CI.Subject, ":") || strings.HasSuffix(p.CI.Subject, "/") {
		return repositoryIdentity{}, errors.New("CI requires an exact subject, a numeric repository ID and a Tooling verification role")
	}
	switch p.CI.Provider {
	case "", "github":
		repo := strings.TrimPrefix(p.Repository, "https://github.com/")
		context, ok := strings.CutPrefix(p.CI.Subject, "repo:"+repo+":")
		if githubRepo.MatchString(p.Repository) && ok && (strings.HasPrefix(context, "ref:refs/heads/") || strings.HasPrefix(context, "environment:")) {
			return repositoryIdentity{"https://token.actions.githubusercontent.com", repo}, nil
		}
	case "gitlab":
		u, err := url.Parse(p.Repository)
		if err != nil || u.Scheme != "https" || !dnsHost.MatchString(u.Host) || u.User != nil ||
			u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
			return repositoryIdentity{}, errors.New("GitLab CI requires a canonical HTTPS repository URL")
		}
		repo := strings.TrimPrefix(u.Path, "/")
		parts := strings.Split(repo, "/")
		if len(parts) < 2 {
			return repositoryIdentity{}, errors.New("GitLab repository must include a namespace and project")
		}
		for _, part := range parts {
			if !policyName.MatchString(part) {
				return repositoryIdentity{}, errors.New("invalid GitLab repository path")
			}
		}
		if strings.HasPrefix(p.CI.Subject, "project_path:"+repo+":ref_type:branch:ref:") {
			return repositoryIdentity{"https://" + u.Host, repo}, nil
		}
	}
	return repositoryIdentity{}, errors.New("CI subject must name the enrolled repository and an exact branch or environment")
}

func validRole(value, account string) bool {
	a, err := arn.Parse(value)
	return err == nil && a.Partition == "aws" && a.Service == "iam" && a.Region == "" &&
		accountID.MatchString(account) && a.AccountID == account && iamRole.MatchString(a.Resource)
}

func (t Target) valid(account string) bool {
	return regionName.MatchString(t.Region) && instanceID.MatchString(t.Instance) && validRole(t.Role, account) &&
		t.Observe.ARN != t.Apply.ARN && t.Observe.valid(account, t.Region) && t.Apply.valid(account, t.Region)
}

func (d Document) valid(account, region string) bool {
	a, err := arn.Parse(d.ARN)
	return err == nil && a.Partition == "aws" && a.Service == "ssm" && a.Region == region && a.AccountID == account &&
		docName.MatchString(a.Resource) && docVersion.MatchString(d.Version) && hexDigest.MatchString(d.SHA256)
}

func (g Gate) validate() error {
	count := 0
	for _, s := range []string{g.Approval, g.Test, g.HealthyFor, string(g.Evaluation)} {
		if s != "" {
			count++
		}
	}
	if count != 1 {
		return errors.New("expected exactly one gate kind")
	}
	if g.HealthyFor != "" {
		if duration, err := time.ParseDuration(g.HealthyFor); err != nil || duration <= 0 {
			return errors.New("invalid health gate duration")
		}
	}
	return nil
}

func imageAllowed(sources []string, image string) bool {
	repo, digest, ok := strings.Cut(image, "@sha256:")
	return ok && hexDigest.MatchString(digest) && slices.Contains(sources, repo)
}
