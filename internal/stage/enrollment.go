// Package stage performs one step of one stage of a release that Beacon runs.
// Beacon says what is due. This package decides for itself whether it may be
// done: which host, which image, over what, and with whose approval. It knows
// nothing about AWS or HTTP.
package stage

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Jaws-Platform/contract/pipeline"
)

// EnrollmentSchema names the form of the owner's configuration.
const EnrollmentSchema = "jaws.enrollment/1"

var (
	label      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	accountID  = regexp.MustCompile(`^[0-9]{12}$`)
	regionName = regexp.MustCompile(`^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z0-9]+-[0-9]+$`)
	roleName   = regexp.MustCompile(`^role/([A-Za-z0-9_+=,.@-]+/)*[A-Za-z0-9_+=,.@-]{1,64}$`)
	instanceID = regexp.MustCompile(`^i-([0-9a-f]{8}|[0-9a-f]{17})$`)
	repository = regexp.MustCompile(`^[a-z0-9]+([._/-][a-z0-9]+)*$`)
	docName    = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,128}$`)
	docVersion = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
	docHash    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Document is an SSM Command document that the stage's account owns, pinned by
// version and by the SHA-256 that AWS reports for that version.
type Document struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// Approver is the person whose signature a stage needs.
type Approver struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	key       ed25519.PublicKey
}

// Stage is one stage's target.
type Stage struct {
	Name       string    `json:"name"`
	Account    string    `json:"account"`
	Role       string    `json:"role"` // "role/" and its path and name
	Instance   string    `json:"instance"`
	Repository string    `json:"repository"`
	Observe    Document  `json:"observe"`
	Apply      Document  `json:"apply"`
	Check      *Document `json:"check,omitempty"`    // only in the first stage
	Approver   *Approver `json:"approver,omitempty"` // a deploy here needs this signature
}

// Enrollment is everything the owner configured for one deployment. Its digest
// ties this Worker, Beacon's configuration and each approval together.
type Enrollment struct {
	Schema     string  `json:"schema"`
	Project    string  `json:"project"`
	Deployment string  `json:"deployment"`
	Region     string  `json:"region"`
	Stages     []Stage `json:"stages"`
	Digest     string  `json:"-"`
}

// Parse reads and checks an enrollment. Its digest covers the exact bytes.
func Parse(raw []byte) (Enrollment, error) {
	var e Enrollment
	if err := strict(raw, &e); err != nil {
		return Enrollment{}, fmt.Errorf("enrollment: %w", err)
	}
	if err := e.check(); err != nil {
		return Enrollment{}, fmt.Errorf("enrollment: %w", err)
	}
	e.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	return e, nil
}

func (e Enrollment) check() error {
	switch {
	case e.Schema != EnrollmentSchema:
		return errors.New("unsupported schema")
	case !label.MatchString(e.Project):
		return errors.New("invalid project")
	case !label.MatchString(e.Deployment):
		return errors.New("invalid deployment")
	case !regionName.MatchString(e.Region):
		return errors.New("invalid region")
	case len(e.Stages) == 0:
		return errors.New("it needs at least one stage")
	}
	names, hosts := map[string]bool{}, map[string]bool{}
	for i := range e.Stages {
		s := &e.Stages[i]
		if err := s.check(e.Region, i == 0); err != nil {
			return fmt.Errorf("stage %s: %w", s.Name, err)
		}
		if names[s.Name] {
			return fmt.Errorf("stage %s: the name is used twice", s.Name)
		}
		if hosts[s.Instance] {
			return fmt.Errorf("stage %s: another stage has the same instance", s.Name)
		}
		names[s.Name], hosts[s.Instance] = true, true
	}
	return nil
}

func (s *Stage) check(region string, first bool) error {
	source, named := strings.CutPrefix(s.Repository, s.Account+".dkr.ecr."+region+".amazonaws.com/")
	switch {
	case !label.MatchString(s.Name):
		return errors.New("invalid name")
	case !accountID.MatchString(s.Account):
		return errors.New("invalid account")
	case !roleName.MatchString(s.Role):
		return errors.New("invalid role")
	case !instanceID.MatchString(s.Instance):
		return errors.New("invalid instance")
	case !named || !repository.MatchString(source):
		return errors.New("the repository must be in the stage's account and region")
	case s.Check != nil && !first:
		return errors.New("only the first stage can run a check")
	}
	used := map[string]bool{}
	for _, d := range []*Document{&s.Observe, &s.Apply, s.Check} {
		if d == nil {
			continue
		}
		if !docName.MatchString(d.Name) || !docVersion.MatchString(d.Version) || !docHash.MatchString(d.SHA256) || used[d.Name] {
			return errors.New("it needs different documents, each with a version and a SHA-256")
		}
		used[d.Name] = true
	}
	if s.Approver != nil {
		key, err := pipeline.ParsePublicKey(s.Approver.PublicKey)
		if err != nil || !label.MatchString(s.Approver.Name) {
			return errors.New("invalid approver or public key")
		}
		s.Approver.key = key
	}
	return nil
}

// DocumentARN names one of the stage's documents.
func (s Stage) DocumentARN(region string, d Document) string {
	return "arn:aws:ssm:" + region + ":" + s.Account + ":document/" + d.Name
}

// find returns a stage and its place in the pipeline.
func (e Enrollment) find(name string) (int, bool) {
	for i, s := range e.Stages {
		if s.Name == name {
			return i, true
		}
	}
	return 0, false
}
