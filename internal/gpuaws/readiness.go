package gpuaws

import (
	"context"
	"crypto/rand"
	"os"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
)

// No path, checker digest, object key or execution parameters come from the caller.
type inspectionTarget struct {
	Account, Region, Bucket, Image string
}

func (i Inspector) target() inspectionTarget {
	return inspectionTarget{Account: i.Account, Region: i.Region, Bucket: i.Store.Bucket, Image: i.Image}
}

func (r CheckReport) rejection() bool {
	return r.Rejected && !r.Loaded && !r.Compatible && r.Next == 0 && r.Reference == ""
}

// probe exercises the same executable, digest, scratch, environment and reply
// checks as an inspection. A fresh challenge prevents a cached response from
// passing. An empty restore can never prove compatibility or issue a pass.
func (i Inspector) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "jaws-ready-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	input := CheckInput{Kind: "restore", Project: i.Project, Image: i.Image, Plan: api.Sum(nonce[:]), Config: map[string]float64{}, Files: []LocalFile{}}
	report, err := i.run(ctx, dir, input)
	if err != nil || ctx.Err() != nil || !report.rejection() {
		return badWork
	}
	return nil
}

// CheckInspector exercises a local package with no SDK configuration, storage
// access or signing authority. Run under the same identity as the inspector.
func CheckInspector(ctx context.Context, path, project, region string) error {
	i, err := loadInspector(path, project, region)
	if err != nil {
		return err
	}
	return i.probe(ctx)
}
