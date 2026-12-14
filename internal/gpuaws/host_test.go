package gpuaws

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	api "github.com/Jaws-Platform/contract/gpu"
	"github.com/Jaws-Platform/worker/internal/gpu"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestExclusiveInstanceClaim(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ObserverConfig{Project: "rook", Account: "222222222222", Region: "us-west-2", ToolingAccount: "111111111111", Bucket: "samples", Observer: pub}
	var mu sync.Mutex
	var stored []byte
	creates := 0
	// Both observers see an unused host before either conditional write.
	var racing sync.WaitGroup
	racing.Add(2)
	reads := 0
	transport := testConfig(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Amz-Expected-Bucket-Owner") != cfg.ToolingAccount || r.URL.Path != "/host-use/222222222222/us-west-2/i-00000000000000001" {
			return nil, fmt.Errorf("wrong scope: %s", r.URL)
		}
		mu.Lock()
		if r.Method == "GET" {
			reads++
			first := reads <= 2
			body := string(stored)
			mu.Unlock()
			if first {
				racing.Done()
				racing.Wait()
			}
			if body == "" {
				return response(404, "<Error><Code>NoSuchKey</Code></Error>"), nil
			}
			reply := response(200, body)
			reply.Header.Set("X-Amz-Version-Id", "v1")
			return reply, nil
		}
		defer mu.Unlock()
		if r.Method != "PUT" || r.Header.Get("If-None-Match") != "*" {
			return nil, errors.New("unguarded write")
		}
		creates++
		if stored != nil {
			return response(412, "<Error><Code>PreconditionFailed</Code></Error>"), nil
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		stored = raw
		return nil, errors.New("reply lost after create")
	})
	store := func() GPUStore { return GPUStore{s3.NewFromConfig(transport), cfg.Bucket, cfg.ToolingAccount} }
	sample := func(id string) Measurements {
		m := Measurements{ExclusiveHost: true, Host: "i-00000000000000001", Job: id, Task: "task/" + id, ContainerInstance: "node", Cluster: "cluster", Project: cfg.Project, Account: cfg.Account, Region: cfg.Region, Queue: "q", Correlation: api.Hash(id), Placement: api.Hash("config"), Controls: api.Hash("controls"), Hardware: "g5", Market: "spot", DiskGiB: 100, Runtime: "dev", At: 100, StartedMS: 99000}
		m.Workspace = api.Hash([]string{m.Host, m.Job, m.Correlation})
		return m
	}
	bind := func(m Measurements) error {
		c := cfg
		c.Project = m.Project
		_, _, err := c.BindMeasurement(t.Context(), store(), m, key, m.At)
		return err
	}
	a := Auditor{Source: store(), Observer: pub}
	var result [2]error
	tasks := [2]Measurements{sample("one"), sample("two")}
	var workers sync.WaitGroup
	for n, m := range tasks {
		workers.Add(1)
		go func() { defer workers.Done(); result[n] = bind(m) }()
	}
	workers.Wait()
	if (result[0] == nil) == (result[1] == nil) || creates != 2 {
		t.Fatal("expected one owner across lost reply and conflicting write", result, creates)
	}
	win := 0
	if result[1] == nil {
		win = 1
	}
	winner := tasks[win]
	if bind(winner) != nil || a.checkHostBinding(t.Context(), winner) != nil || a.checkHostBinding(t.Context(), tasks[1-win]) == nil {
		t.Fatal("claim did not survive restart or accepted another job")
	}
	winner.At++
	winner.StoppedMS = 101000
	winner.TaskGoneMS = 101000
	winner.WriterClosedMS = 101000
	if bind(winner) != nil || a.checkHostBinding(t.Context(), winner) != nil {
		t.Fatal("legitimate terminal evidence lost")
	}
	for _, change := range []func(*Measurements){
		func(m *Measurements) { m.Task = "task/other" },
		func(m *Measurements) { m.StartedMS-- },
		func(m *Measurements) { m.Project = "fern" },
		func(m *Measurements) { m.Controls = api.Hash("other") },
		func(m *Measurements) { m.Cluster = "other" },
		func(m *Measurements) { m.Queue = "other" },
		func(m *Measurements) { m.InitialFiles = 1 },
	} {
		m := winner
		change(&m)
		if bind(m) == nil || a.checkHostBinding(t.Context(), m) == nil {
			t.Fatal("identity changed")
		}
	}
	stored[0] ^= 1
	if bind(winner) == nil || a.checkHostBinding(t.Context(), winner) == nil {
		t.Fatal("tampered claim")
	}
	stored = nil
	if bind(winner) == nil || a.checkHostBinding(t.Context(), winner) == nil || creates != 2 {
		t.Fatal("recreated missing claim after retirement")
	}
}

func TestGuardChecksLocalIdentityAndRevokesIdleChannel(t *testing.T) {
	p := &Provider{Queues: map[string]Placement{"one": {GuardChannel: isolatedHost}}}
	l := Launcher{Provider: p, Host: "i-00000000000000001"}
	j := gpu.Job{Host: l.Host, Request: api.Request{Profile: api.Profile{Queue: "one"}}}
	if !l.localHost(j) {
		t.Fatal("matched host rejected")
	}
	j.Host = "i-00000000000000002"
	if l.localHost(j) {
		t.Fatal("foreign local guard")
	}
	j.Host = ""
	l.Host = ""
	if l.localHost(j) {
		t.Fatal("missing local identity")
	}
	l.Host = "i-00000000000000001"
	p.Batch = batch.NewFromConfig(testConfig(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/describejobs" {
			return nil, errors.New("unexpected route")
		}
		return response(200, "{}"), nil
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	l.monitorHost(ctx, gpu.Supervisor{ID: "job"}, "key", cancel)
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("lost idle evidence did not close the channel")
	}
}
