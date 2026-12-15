package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
)

var (
	privateProject   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	privateOperation = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	privateGateway   = regexp.MustCompile(`^[a-z0-9]+\.execute-api\.([a-z0-9-]+)\.amazonaws\.com$`)
	privateStage     = regexp.MustCompile(`^/[A-Za-z0-9_-]{1,128}/?$`)
)

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

type pausedWorker struct {
	project string
	baseURL string
	region  string
	creds   aws.CredentialsProvider
	client  *http.Client
}

func privateBaseURL(value, region string) (string, error) {
	parsed, err := url.Parse(value)
	if err == nil && parsed.Scheme == "https" && parsed.User == nil && parsed.RawPath == "" &&
		parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" && privateStage.MatchString(parsed.Path) {
		host := privateGateway.FindStringSubmatch(parsed.Host)
		if len(host) == 2 && host[1] == region {
			return strings.TrimSuffix(value, "/"), nil
		}
	}
	return "", errors.New("BEACON_URL must be a regional HTTPS execute-api URL with one stage")
}

// privateHandler returns the handler of a private Beacon API mode.
func privateHandler() (any, error) {
	if os.Getenv("BEACON_DISPATCH_ENABLED") != "false" {
		return nil, errors.New("private Beacon Worker requires BEACON_DISPATCH_ENABLED=false")
	}
	project := os.Getenv("PROJECT")
	if !privateProject.MatchString(project) {
		return nil, errors.New("PROJECT must be a valid project label")
	}
	mode := os.Getenv("JAWS_WORKER_MODE")
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		return nil, err
	}
	origin, err := privateBaseURL(os.Getenv("BEACON_URL"), cfg.Region)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	w := pausedWorker{project: project, baseURL: origin, region: cfg.Region, creds: cfg.Credentials, client: &http.Client{
		Transport:     transport,
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if mode == "private-api-release" {
		return releaseHandler(w, cfg)
	}
	return w.observe, nil
}

func (w pausedWorker) observe(ctx context.Context, wake release.OperationWake) (map[string]string, error) {
	if wake.Project != w.project || !privateOperation.MatchString(wake.OperationID) {
		return nil, errors.New("invalid project or operation reference")
	}
	path := w.baseURL + "/v1/projects/" + w.project + "/operations/" + wake.OperationID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	credentials, err := w.creds.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	if err = v4.NewSigner().SignHTTP(ctx, credentials, req, emptySHA256, "execute-api", w.region, time.Now()); err != nil {
		return nil, err
	}
	response, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Beacon status returned HTTP %d", response.StatusCode)
	}
	var observed release.OperationWake
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(body) > 16384 || json.Unmarshal(body, &observed) != nil || observed != wake {
		return nil, errors.New("Beacon status returned an unbound operation")
	}
	return map[string]string{"project": observed.Project, "operation_id": observed.OperationID, "status": "dispatch_paused"}, nil
}

func (w pausedWorker) privatePOST(ctx context.Context, operationID, action string, fields any) (int, []byte, error) {
	// Sign the exact HTTP bytes Beacon will receive.
	body, err := json.Marshal(fields)
	if err != nil {
		return 0, nil, err
	}
	path := w.baseURL + "/v1/projects/" + w.project + "/operations/" + operationID + "/" + action
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	credentials, err := w.creds.Retrieve(ctx)
	if err != nil {
		return 0, nil, err
	}
	digest := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(ctx, credentials, req, hex.EncodeToString(digest[:]), "execute-api", w.region, time.Now()); err != nil {
		return 0, nil, err
	}
	// No GetBody or idempotency headers are supplied, preventing client-side POST replay.
	req.GetBody = nil
	response, err := w.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	value, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(value) > 16384 {
		return 0, nil, errors.New("invalid Beacon response body")
	}
	return response.StatusCode, value, nil
}
