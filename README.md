# worker

Worker is the Go Lambda runtime for JAWS release admission and project-scoped deployments. Build an image once, submit its digest and follow the resulting release as it moves through the owner-reviewed route.

This runtime implements the Beacon v0.1.0 wake contract and consumes the enrollment review and worker configuration from Core v0.9.0. Beacon sends the project label and release ID to the installed worker. The worker rereads and conditionally claims the due attempt, checks the active grant and gate evidence, authenticates the target account and reconciles the observed revision before dispatch. [Beacon wake contract](https://github.com/Jaws-Platform/beacon/tree/v0.1.0#core-integration) · [Core Tooling guide](https://github.com/Jaws-Platform/core/tree/v0.9.0/examples/release-tooling)

The [managed GPU Worker](docs/managed-gpu.md) verifies and reconciles operations using [Contract v0.21.0](https://github.com/Jaws-Platform/contract/tree/v0.21.0/gpu). Separate opt-in modes handle private GPU wakes, [verification, artifact transfers and workload shutdown](docs/gpu-workloads.md). Existing release modes cannot dispatch GPU jobs.

The mode `private-api-release` [runs the steps of a release](docs/releases.md) that Beacon takes through a pipeline's stages.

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

### Private one-operation qualification

Set `JAWS_WORKER_MODE=private-api-canary` with the same private endpoint and
`BEACON_DISPATCH_ENABLED=false`. Bind the run, unqualified Worker function ARN,
target function ARN, target alias, explicitly scoped provider role and the KMS
issuer's base64-encoded DER SubjectPublicKeyInfo with the `JAWS_CANARY_*` inputs
documented by Tooling. Publish the Worker version while concurrency is zero
and configure Beacon to invoke that exact numbered version.

A canary invocation claims the one authorized operation through Beacon, verifies
the RSA signature and the exact invoked Worker version, then assumes the
configured provider role. The Worker reads the current alias revision and the
numbered candidate version's code hash before issuing one conditional
`UpdateAlias` call. AWS SDK retries are disabled. An uncertain result leaves
the operation held for independent reconciliation. Successful reports include
the Worker invocation ID, the AWS provider request ID and the new alias revision.

### Private SSM qualification

Use `JAWS_WORKER_MODE=private-api-ssm` with the project, private Beacon URL,
and general dispatch disabled. Tooling constructs `JAWS_SSM_BINDING` from the
project, deployment, policy revision, workload account, exact source ECR
repository, unqualified Worker ARN and IAM role ID, and the enrolled EC2
instance and deployment role. Pin all three account-owned SSM documents
(Observe, Apply and offline Smoke) by ARN, numeric version and AWS SHA-256.

Stage the Worker at zero concurrency. After reviewing its exact image and
binding, configure Beacon to invoke the published numeric version and grant the
Worker access to the project's private claim and report endpoints and the
exact deployment role. That role's session permits Run Command only for the
three documents on the enrolled instance. The Worker first verifies a retained
offline predecessor, then issues Apply once. If a response is lost, later
wakes inspect the original attempt. The Worker reports completion only after
the exact candidate and running revision pass the pinned offline Smoke
document with networking disabled.

The host decides whether its Smoke passes, for example by running the
[check that the image names](https://github.com/Jaws-Platform/contract/blob/v0.19.0/docs/image-check.md).
The Worker requires the report to name the attempt, image and revision it
asked about, with state `ready`, outcome `pass` and network mode `none`, in at
most 8,192 bytes. It stores the report's digest and never reads `details`,
which is project output.

### Governed promotion execution

Run a numbered Lambda version in `private-api-promotion` mode with
`BEACON_DISPATCH_ENABLED=false`. Set `BEACON_PROMOTION_BINDING` to the
owner-controlled JSON for one held operation. The binding includes
`operation_id`, `digest`, `held_policy_digest`, `policy_digest`,
one policy evidence digest, `recovery_digest`, base64 Ed25519
`owner_public_key`, and `forward` and `recovery` documents. Each document
binds `account`, `region`, `role`, `service_role`, `name`, numeric
`version`, raw `sha256`, and a map of approved non-secret `parameters`.
Use an empty map when the document needs only platform parameters.
The binding and signed approval use the same evidence field and digest.
Use `policy_evidence_digest` to pass `JawsPolicyEvidenceDigest`.
Existing strength-gated bindings use `strength_evidence_digest` to pass
`JawsStrengthEvidenceDigest`. Each binding uses exactly one evidence field.

The signed approval binds the held intent and the SHA-256 of those exact
configuration bytes to a forward window and a later recovery deadline. The
Worker verifies it before assuming the role. Each runbook receives
`AutomationAssumeRole`, `JawsAttempt`, `JawsOperation`, `JawsImageDigest`,
`JawsPolicyDigest`, `JawsExpectedDigest` and the selected evidence parameter
and `JawsDeadline`. Recovery also receives `JawsForwardExecution`. Define
these as strings. The runbooks must check the window before effects,
reconcile any in-flight host commands, verify the inactive target’s fence,
and preserve records before enabling the other target.

A passing runbook produces single-valued outputs `JawsReceipt.EvidenceDigest`
(SHA-256), `JawsReceipt.ObservedDigest` (equal to `JawsExpectedDigest`),
`JawsReceipt.OtherTargetFenced`, `JawsReceipt.ArchiveReadbackVerified`, and
`JawsReceipt.SingleHealthyTarget`. The last three outputs must be `true`.
The verified receipt digest refers to the independent workload evidence.
A forward success without the required receipt follows the failed-forward
recovery path once AWS has confirmed the execution is terminal.

The execution account’s deployer must protect numeric runbook versions from
deletion or replacement, authorize the start role only for the reviewed
documents and their exact service roles, and scope the service roles to the
enrolled workload effects. The Worker applies a further session policy
for each start and each known execution read or cancellation. Review live
IAM effects and the runbooks separately from the Worker’s controller logic.
