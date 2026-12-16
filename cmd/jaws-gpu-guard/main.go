// Command jaws-gpu-guard is the dedicated supervisor for one local host.
package main

import (
	"log"
	"os"

	"github.com/Jaws-Platform/worker/internal/gpuaws"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "prepare", "verify", "serve":
			if err := gpuaws.InstalledHost(os.Args[1]); err != nil {
				log.Fatal(err)
			}
			return
		}
	}
	if len(os.Args) != 1 {
		log.Fatal("jaws-gpu-guard expects prepare, verify, serve or no arguments")
	}
	if err := gpuaws.RunInstalledGuard(); err != nil {
		log.Fatal(err)
	}
}
