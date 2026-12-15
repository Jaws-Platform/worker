// Command jaws-gpu-transfer sends one update to a local guard.
package main

import (
	"context"
	"log"
	"os"

	"github.com/Jaws-Platform/worker/internal/gputransfer"
)

func main() {
	log.SetFlags(0)
	if err := gputransfer.TransferForJob(context.Background(), os.Getenv("JAWS_GPU_INPUTS"), os.Args[1:], os.Stdin, os.Stdout, os.Getenv("AWS_BATCH_JOB_ID"), os.Getenv("JAWS_GPU_CORRELATION")); err != nil {
		log.Fatal(err)
	}
}
