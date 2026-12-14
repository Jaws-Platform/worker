package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Jaws-Platform/worker/internal/gpuaws"
	"github.com/Jaws-Platform/worker/internal/release"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) == 2 && os.Args[1] == "gpu-observe" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := gpuaws.PublishMeasurement(ctx, os.Getenv("JAWS_GPU_CONFIG")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "gpu-transfer" {
		if err := gpuaws.Transfer(context.Background(), os.Getenv("JAWS_GPU_INPUTS"), os.Args[2:], os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "gpu-guard" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := gpuaws.RunGuard(ctx, os.Getenv("JAWS_GPU_CONFIG"), os.Getenv("AWS_BATCH_JOB_ID"), os.Getenv("JAWS_GPU_CORRELATION"), os.Getenv("JAWS_GPU_INPUTS")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 {
		if os.Args[1] != "prepare-policy" {
			log.Fatal("expected prepare-policy, or run without arguments in Lambda")
		}
		if err := preparePolicy(os.Args[2:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
			log.Fatal(err)
		}
		return
	}
	if mode := os.Getenv("JAWS_WORKER_MODE"); mode == "private-gpu-verifier" || mode == "private-gpu-inspector" {
		constructor := gpuaws.NewAuditor
		if mode == "private-gpu-inspector" {
			constructor = gpuaws.NewInspector
		}
		handler, err := constructor(context.Background(), os.Getenv("JAWS_GPU_CONFIG"), os.Getenv("PROJECT"), os.Getenv("AWS_REGION"))
		if err != nil {
			log.Fatal(err)
		}
		lambda.Start(handler)
		return
	}
	if os.Getenv("JAWS_WORKER_MODE") == "private-gpu-watchdog" {
		handler, err := gpuaws.NewWatchdog(context.Background(), os.Getenv("JAWS_GPU_CONFIG"), os.Getenv("PROJECT"), os.Getenv("AWS_REGION"))
		if err != nil {
			log.Fatal(err)
		}
		lambda.Start(handler)
		return
	}
	if os.Getenv("JAWS_WORKER_MODE") == "private-gpu" {
		handler, err := gpuaws.NewHandler(context.Background(), os.Getenv("JAWS_GPU_CONFIG"), os.Getenv("PROJECT"), os.Getenv("AWS_REGION"))
		if err != nil {
			log.Fatal(err)
		}
		lambda.Start(handler)
		return
	}
	if mode := os.Getenv("JAWS_WORKER_MODE"); mode == "private-api-paused" || mode == "private-api-canary" || mode == "private-api-ssm" || mode == "private-api-promotion" || mode == "private-api-release" {
		if err := startPausedWorker(); err != nil {
			log.Fatal(err)
		}
		return
	}
	table, project, mode := os.Getenv("RELEASE_TABLE"), os.Getenv("PROJECT"), os.Getenv("JAWS_RELEASE_MODE")
	if table == "" || os.Getenv("AWS_REGION") == "" {
		log.Fatal("RELEASE_TABLE and AWS_REGION are required")
	}
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	aws := release.AWS{Config: cfg}
	runtime := release.Runtime{
		Store: release.NewStore(dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) { o.BaseEndpoint = nil }), table),
		Auth:  aws, Provider: aws, Now: time.Now,
	}
	switch mode {
	case "admission":
		lambda.Start(runtime.Submit)
	case "", "worker":
		if project == "" {
			log.Fatal("PROJECT is required in worker mode")
		}
		lambda.Start(runtime.Wake(project))
	default:
		log.Fatal("invalid JAWS_RELEASE_MODE")
	}
}

func preparePolicy(args []string, out io.Writer) error {
	set := flag.NewFlagSet("prepare-policy", flag.ContinueOnError)
	reviewFile := set.String("review", "", "Core enrollment-review.json")
	bindingsFile := set.String("bindings", "", "private owner-controlled runtime bindings JSON")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *reviewFile == "" || *bindingsFile == "" || set.NArg() != 0 {
		return fmt.Errorf("usage: jaws-worker prepare-policy --review FILE --bindings FILE")
	}
	var review release.Review
	var bindings release.Bindings
	for _, input := range []struct {
		path  string
		value any
	}{{*reviewFile, &review}, {*bindingsFile, &bindings}} {
		data, err := os.ReadFile(input.path)
		if err != nil {
			return err
		}
		if err := release.Decode(data, input.value); err != nil {
			return fmt.Errorf("read %s: %w", input.path, err)
		}
	}
	policies, err := release.Compile(review, bindings)
	if err != nil {
		return err
	}
	var items []map[string]map[string]string
	for _, p := range policies {
		i, err := p.Item()
		if err != nil {
			return err
		}
		items = append(items, i)
	}
	return json.NewEncoder(out).Encode(items)
}
