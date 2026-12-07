IMAGE ?= jaws-worker:local
IMAGE_ARCH ?= amd64
GO_TEST_FLAGS ?=

.PHONY: test check-go image

test:
	go test $(GO_TEST_FLAGS) ./...

check-go:
	@test -z "$$(gofmt -l cmd internal)"
	go mod tidy -diff
	go vet ./...

image:
	mkdir -p .build
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_ARCH) go build -trimpath -o .build/bootstrap ./cmd/jaws-worker
	docker build --platform linux/$(IMAGE_ARCH) --provenance=false --sbom=false -t "$(IMAGE)" .
