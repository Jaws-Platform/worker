# worker

Worker is the Go Lambda runtime for JAWS release admission and project-scoped deployments. Build an image once, submit its digest and follow the resulting release as it moves through the owner-reviewed route.

This runtime implements the Beacon v0.1.0 wake contract and consumes the enrollment review and worker configuration from Core v0.9.0. Beacon sends the project label and release ID to the installed worker. The worker rereads and conditionally claims the due attempt, checks the active grant and gate evidence, authenticates the target account and reconciles the observed revision before dispatch. [Beacon wake contract](https://github.com/Jaws-Platform/beacon/tree/v0.1.0#core-integration) · [Core Tooling guide](https://github.com/Jaws-Platform/core/tree/v0.9.0/examples/release-tooling)

The [managed GPU Worker](docs/managed-gpu.md) verifies and reconciles operations using [Contract v0.21.0](https://github.com/Jaws-Platform/contract/tree/v0.21.0/gpu). Separate opt-in modes handle private GPU wakes, [verification, artifact transfers and workload shutdown](docs/gpu-workloads.md). Existing release modes cannot dispatch GPU jobs.

The mode `private-api-release` [runs the steps of a release](docs/releases.md) that Beacon takes through a pipeline's stages. Pipeline releases replace the modes `private-api-ssm`, `private-api-promotion` and `private-api-canary`, which were removed. A function set to one of them stops at startup with an error that names the mode.

The local image build defaults to Linux/amd64. Each release pushes the Linux/arm64 Tooling image to JAWS's ECR Public repository `jaws-worker` (tag `vX.Y.Z`), with the digest in the release's `oci-manifests.txt`. [.jaws/jaws.hcl](.jaws/jaws.hcl) ([owner review](.jaws/README.md)) declares that repository and the publish job to JAWS, which creates them and the role the release workflow assumes. During installation, mirror the chosen digest (an ECR pull-through cache rule for `public.ecr.aws` does it) into private ECR in the Tooling region and pass the mirrored URI by digest as Core's `worker_image`. [AWS Lambda image requirements](https://docs.aws.amazon.com/lambda/latest/dg/images-create.html) · [Runtime configuration and permissions](docs/runtime.md)

## Verify locally

Run the test suite with Go 1.25 or later. Point it at a loopback DynamoDB Local endpoint to exercise the Lambda handlers with the controlled STS and deployment target. The tests cover repeated and concurrent submissions, concurrent and replayed wakes, a lost deployment response, one- to three-account routes and a protected stage that advances only after valid evidence.

```sh
docker run --rm -p 127.0.0.1:8000:8000 \
  amazon/dynamodb-local@sha256:d89f8fcc6b1a39cb35976c248ed42a28c66ae00dc043099210f5571e42648ab4 \
  -jar DynamoDBLocal.jar -inMemory -sharedDb
```

```sh
JAWS_DYNAMODB_LOCAL=http://127.0.0.1:8000 make test GO_TEST_FLAGS="-race -count=1 -v"
make image
```

## Paused Beacon API Worker

Set `JAWS_WORKER_MODE=private-api-paused` and
`BEACON_DISPATCH_ENABLED=false` with the enrolled project and private
`BEACON_URL`. This mode uses the Lambda role to sign a project-scoped
status request to the versioned API. It returns `dispatch_paused` and
has no claim, report, or provider call path.

Use `make image IMAGE_ARCH=arm64` for the paired Tooling installation.
