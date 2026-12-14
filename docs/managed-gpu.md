# Project GPU Worker

[Runtime.Wake](../internal/gpu/runtime.go) accepts a project and operation ID. Each invocation has a 25-second context. The [client](../internal/gpu/client.go) uses mutual TLS for private operations. Existing release modes are unchanged. Offline tests use synthetic authorities and intercept signed SDK requests at the HTTP transport.

The Worker independently verifies the enrollment, admission window, human and spend signatures, optional recovery review, restore pass, exact object versions and current Batch definition. It stages the frozen inputs, confirms the claim through Beacon and consumes the independent authorization before a single submit. The [AWS adapter](../internal/gpuaws/batch.go) disables submission retries and redirects. The [workload guard](../internal/gpu/workload.go) checks the archived admission, claim and confirmation and consumes an atomic, durable correlation fence outside Beacon. The [startup and supervisor checks](../internal/gpu/guard.go) shorten the permitted interval at actual start and stop on cancellation, expired time or clock regression.

Reconciliation compares all request fields on described candidates across pages. An empty, contradictory or ambiguous inventory cannot authorize another send. Queued work uses cancellation. Starting and running jobs require termination. No settlement occurs before writer fencing and drain. Capacity recovery requires a matching host, loss reason and timing. Checkpoints are read by immutable version, with complete role inventories and compatible lineage. Models require an exact result manifest, load and compatibility checks, provenance and verified parts.

The caller must provide independent, bounded inspection and shutdown paths. An adapter timeout leaves the attempt due for observation. Hardware identity, watchdog tolerance, cross-account permissions, large-object throughput and a protected attestation service require separate qualification.

The [authenticated wake handler](../internal/gpu/handler.go) permits a bounded project and operation identifier only. The provider boundary exposes raw storage, job and profile observations. The guard checks staged input versions, predecessor duration, cancellation and the actual host at startup. An independent supervisor can terminate a job through its stop capability. The installation supplies the trusted clock and runs the supervisor even during a controller outage.

The [trainer interface](../internal/gpu/training.go) builds provenance, scopes writes to the current attempt and streams a pinned restore into provisional state. A trainer must discard failed loads and report the restored cursor before making an update. Qualification has no candidate prefix. The [qualification verifier](../internal/gpu/qualification.go) compares protected host evidence, next update, negative control, resource use and shutdown before a separate issuer signs. The Worker independently checks the signed result against the stored evidence.

## Independent cutoff

Each product guard checks the signed project activation and the durable cutoff marker at consumption, before transport, at startup and during supervision. A missing or untrusted activation denies launch. The supervisor stops a running task on cutoff independently of Beacon. The write capability checks the cutoff, timeout, cancellation, positive numeric checkpoint directory and current attempt prefix. It consumes each object key before transport. A failed acknowledgement cannot authorize a second write. The storage adapter also needs conditional creation to protect against external writers, and a dedicated read-only recovery identity must retain earlier versions.

Before each training send the Worker retrieves the original qualification admission from the independent archive. It checks both provider requests against that receipt and verifies the exact checkpoint manifest and every required state version. The Worker needs version-scoped read access to this evidence. Training containers receive no such access. Missing or corrupt evidence stops the launch even if the restore signature remains valid. The qualification's original spend window can expire without requiring a new test.

## Private project Worker

A dedicated Lambda uses `JAWS_WORKER_MODE=private-gpu`, `PROJECT`, `AWS_REGION` and an owner-controlled JSON file at `JAWS_GPU_CONFIG`. Restrict invocation to the enrolled controller. The only wake fields are `project` and `operation_id` (UUID). A wake does not authorize spend. The [installation](../internal/gpuaws/install.go) fixes these values outside the wake.

| Field | Value |
| --- | --- |
| `Project`, `Region`, `ToolingAccount`, `Account` | Project, region and distinct 12-digit Tooling and workload accounts |
| `Origin`, `CA`, `Certificate`, `Key` | Private HTTPS origin without a path, followed by paths to PEM server CA, Worker chain and key |
| `Enrollment`, `Root` | Signed enrollment file path and base64 Ed25519 installation public key |
| `WorkloadRole`, `Verifier` | Workload role name and independent Tooling verifier Lambda ARN ending in a positive numeric version |
| `JournalBucket`, `PermitBucket` | Read-only Tooling journal and a dedicated conditional-write permit bucket in the workload account |
| `Bucket`, `DatasetBucket`, `DatasetAccount`, `DatasetPrefix` | Versioned workload artifact bucket and owner-pinned immutable input placement |
| `Queues` | Queue names mapped to `Repository` (workload ECR path), `PullRole` (execution role name) and `Pools` (all attached compute environment ARNs mapped to launch template `ID`, numeric string `Version`, `Runtime` and integer `DiskGiB`) |

Keep the policy and credential files outside project control. Refresh signed policy files atomically. Restrict the Tooling identity to the required reads, invocation of the exact verifier and assumption of the named workload role for 15 minutes. Restrict that role to the reviewed Batch resources, narrowly scoped role passing, project inputs, evidence, staged manifests and permit records. Use separate roles for image pulls, trainer, supervisor, watchdog, issuer and recovery. Deny deletes, lifecycle expiry, version suspension and unconditional writes in storage policy. Journal readers need enough visibility to distinguish absent keys from access denial. The AWS adapter refuses an unversioned object.

The [Batch adapter](../internal/gpuaws/batch.go) checks queue membership, market, hardware, pinned template, numbered definition, roles, resources and image digest. The definition must have a fixed image entry point and one attempt. Only the correlation is passed as a container environment override. The request carries a bounded timeout and identity tags. After an uncertain response, reconcile every page of matching names against the exact permit. No verifier result can create another send permission.

## Independent workload controls

Use distinct workload identities without assume-role or submission privileges. The [guard and watchdog](../internal/gpuaws/guard.go) take the same installation file with `Origin`, `CA`, `Certificate` and `Key` omitted. They use their own AWS credentials directly. Restrict Batch writes to cancel and terminate. Only the guard may record startup and consume output keys. The Worker consumes send keys. Both may bind a provider ID. The watchdog requires only reads for those records.

* The host launches `jaws-worker gpu-guard` with trusted `AWS_BATCH_JOB_ID`, `JAWS_GPU_CORRELATION`, `JAWS_GPU_CONFIG` and an absolute new `JAWS_GPU_INPUTS` path. Isolate its credentials and process from project code. Use a fresh supervisor-owned directory with a dedicated read group and a read-only trainer view. After verifying the running job, host, pinned manifest and current policy, the guard links a complete mode 0440 input file without replacement. The fixed trainer entry point must wait for release and abort on guard failure. No arbitrary program is launched by this command.
* The guard watches cancellation, activation, UTC and monotonic time. It requests termination at cutoff or on shutdown. Use `JAWS_WORKER_MODE=private-gpu-watchdog` in a separate Lambda bound to the project and region. Supply one `job_id` per invocation via trusted events and periodic inventory including queued jobs. Each hint triggers fresh description and permit checks. Repeat until provider shutdown and writer fencing are verified. The installation supplies the event source and periodic scan.
* The project-specific trusted loader and uploader must integrate [Supervisor.Load and Write](../internal/gpu/training.go) and [GPUStore.Upload](../internal/gpuaws/launcher.go) with the fixed image. The guard command releases the manifest and watches time. It does not package a trainer, stage arbitrary datasets or expose a storage server. Qualify the host isolation, transfer sizes, shutdown margin and restoration behavior before enabling dispatch.

## Independent verifier protocol

The [verifier client](../internal/gpuaws/observe.go) invokes a separately administered numeric Lambda version synchronously. Send JSON `EvidenceRequest` with `Action`, `Project`, `Digest` and base64 `Payload`. Digest is the Contract SHA-256 string of the decoded JSON bytes. Maximum encoded request size is 6 MiB. The verifier must independently check the installation and evidence, echo the first three fields, and set `Verified` in `EvidenceReply`. Timeout is six seconds. Only the expected executed version and response type are accepted.

| Action | Decoded payload | Required evidence |
| --- | --- | --- |
| `placement` | `Request`, `Placement` | Check actual host image, runtime, disk, isolation, watchdog and effective grants |
| `observe` | `ObservedJob` with Batch ID, status, task, container instance, request and millisecond timestamps | Return `Observation` with independently verified host, loss attribution, restore cursor, artifact versions, writer fence and drain as applicable |
| `load` | Contract `Result` | Independently load the exact candidate and check compatibility |
| `attest` | `Receipt`, `Attempt`, `Job` | Return a separately signed Contract `Pass` with versioned qualification evidence |

During a restore, Batch may already show a running container before the first trainer update. Only an explicit `Restoring` observation with no cursor, progress, writes or conflicting evidence permits the Worker to wait. The original timers keep running. An absent cursor after loading, conflicting progress or a load failure triggers a stop.

The verifier service, host collection, signer and model-specific load checks are installation dependencies. Never grant their signing capabilities to the Worker or accept trainer status as proof. Missing independent evidence blocks startup or settlement. A positively identified running job can still be stopped during verifier outages.
