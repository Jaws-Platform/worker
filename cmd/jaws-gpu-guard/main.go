// Command jaws-gpu-guard is the dedicated supervisor for one local host.
package main

import (
	"log"
	"os"

	"github.com/Jaws-Platform/worker/internal/gpuaws"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 1 {
		log.Fatal("jaws-gpu-guard accepts no arguments")
	}
	if err := gpuaws.RunInstalledGuard(); err != nil {
		log.Fatal(err)
	}
}
