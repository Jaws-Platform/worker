package gpuaws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"strings"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// GPUStore is bound by the installation, never by a wake or manifest.
// The journal has a separate bucket from trainer data. Its IAM policy must
// deny deletion, version suspension and unconditional writes.
type GPUStore struct {
	Client        *s3.Client
	Bucket, Owner string
}

func (s GPUStore) get(ctx context.Context, key, version string) (*s3.GetObjectOutput, error) {
	if !api.Path(key) || s.Bucket == "" || s.Owner == "" {
		return nil, errors.New("invalid storage binding")
	}
	in := &s3.GetObjectInput{Bucket: &s.Bucket, ExpectedBucketOwner: &s.Owner, Key: &key}
	if version != "" {
		in.VersionId = &version
	}
	out, err := s.Client.GetObject(ctx, in)
	if err != nil {
		var response *smithyhttp.ResponseError
		var missing smithy.APIError
		if errors.As(err, &response) && response.HTTPStatusCode() == 404 && response.Response.Header.Get("X-Amz-Delete-Marker") == "" && errors.As(err, &missing) && (missing.ErrorCode() == "NoSuchKey" || version != "" && missing.ErrorCode() == "NoSuchVersion") {
			return nil, fs.ErrNotExist
		}
		return nil, err
	}
	v := aws.ToString(out.VersionId)
	if !validVersion(v) || version != "" && v != version || aws.ToBool(out.DeleteMarker) {
		out.Body.Close()
		return nil, errors.New("unverified S3 version")
	}
	return out, nil
}

func validVersion(v string) bool {
	return v != "" && v != "null" && strings.TrimSpace(v) == v && !strings.ContainsAny(v, "\r\n\x00")
}

func (s GPUStore) OpenVersion(ctx context.Context, key, version string) (io.ReadCloser, error) {
	if !validVersion(version) {
		return nil, errors.New("exact S3 version required")
	}
	out, err := s.get(ctx, key, version)
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}

func (s GPUStore) put(ctx context.Context, key string, data []byte) (string, error) {
	if !api.Path(key) || s.Bucket == "" || s.Owner == "" || len(data) == 0 {
		return "", errors.New("invalid storage write")
	}
	h := sha256.Sum256(data)
	checksum := base64.StdEncoding.EncodeToString(h[:])
	out, err := s.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.Bucket, ExpectedBucketOwner: &s.Owner, Key: &key, Body: bytes.NewReader(data),
		IfNoneMatch: aws.String("*"), ChecksumSHA256: &checksum,
	}, func(o *s3.Options) { o.Retryer = aws.NopRetryer{} })
	if err != nil {
		return "", err
	}
	v := aws.ToString(out.VersionId)
	if !validVersion(v) || aws.ToString(out.ChecksumSHA256) != checksum {
		return "", errors.New("unverified S3 write")
	}
	return v, nil
}

type GPUJournal struct {
	// Store is the read-only Tooling archive and activation journal.
	// Permits is a separate, write-once workload account bucket.
	Store, Permits GPUStore
	Context        context.Context
	Supervisor     bool
}

func (j GPUJournal) Create(key string, value []byte) error {
	worker := !j.Supervisor && strings.HasPrefix(key, "send/")
	supervisor := j.Supervisor && (strings.HasPrefix(key, "run/") || strings.HasPrefix(key, "start/") || strings.HasPrefix(key, "write/"))
	if !worker && !supervisor && !strings.HasPrefix(key, "provider/") {
		return errors.New("unauthorized journal writer")
	}
	ctx, cancel := context.WithTimeout(j.Context, 4*time.Second)
	defer cancel()
	_, err := j.Permits.put(ctx, key, value)
	return err
}

func (j GPUJournal) Read(key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(j.Context, 4*time.Second)
	defer cancel()
	store := j.Store
	prefix, _, _ := strings.Cut(key, "/")
	switch prefix {
	case "provider", "send", "start", "write", "run":
		store = j.Permits
	}
	out, err := store.get(ctx, key, "")
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(out.Body, 8<<20+1))
	if err != nil || len(raw) == 0 || len(raw) > 8<<20 {
		return nil, errors.New("invalid journal record")
	}
	return raw, nil
}

// Put stages a single immutable part. The supervisor checks grants before
// passing any trainer bytes here. It never exposes this client to trainers.
func (s GPUStore) Put(ctx context.Context, role, key string, raw []byte) (api.Object, error) {
	v, err := s.put(ctx, key, raw)
	if err != nil {
		return api.Object{}, err
	}
	return api.Object{Role: role, Key: key, Version: v, Bytes: int64(len(raw)), SHA256: api.Sum(raw)}, nil
}
