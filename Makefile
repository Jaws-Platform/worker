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

.PHONY: gpu-tools
gpu-tools:
	@case "$(IMAGE_ARCH)" in amd64|arm64) ;; *) echo "expected amd64 or arm64" >&2; exit 2 ;; esac
	mkdir -p .build/gpu/linux-$(IMAGE_ARCH)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_ARCH) go build -mod=readonly -trimpath -buildvcs=false -o .build/gpu/linux-$(IMAGE_ARCH)/ ./cmd/jaws-gpu-guard ./cmd/jaws-gpu-transfer

# Stage an image overlay only. Never install units on the build machine.
.PHONY: gpu-host
gpu-host: gpu-tools
	mkdir -p .build/gpu/linux-$(IMAGE_ARCH)/host/usr/libexec .build/gpu/linux-$(IMAGE_ARCH)/host/etc/systemd/system/ecs.service.d
	install -m 0555 .build/gpu/linux-$(IMAGE_ARCH)/jaws-gpu-guard .build/gpu/linux-$(IMAGE_ARCH)/host/usr/libexec/
	install -m 0444 packaging/gpu/jaws-gpu-* .build/gpu/linux-$(IMAGE_ARCH)/host/etc/systemd/system/
	install -m 0444 packaging/gpu/ecs.service.d/10-jaws-gpu.conf .build/gpu/linux-$(IMAGE_ARCH)/host/etc/systemd/system/ecs.service.d/
