IMAGE ?= jaws-worker:local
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
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o .build/bootstrap ./cmd/jaws-worker
	docker build --platform linux/amd64 --provenance=false --sbom=false -t "$(IMAGE)" .
