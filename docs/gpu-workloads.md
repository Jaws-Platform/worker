# Managed GPU verification and workload transfer

The [project Worker](managed-gpu.md) handles an admitted attempt. Separate installations of the executable have narrower jobs. Never give a trainer the Worker role, signing keys, permit bucket, service credentials or authority to choose the job definition. These modes install no infrastructure and confer no spending approval.

## Trust boundaries

| Mode | Protected configuration at `JAWS_GPU_CONFIG` | Required access |
| --- | --- | --- |
| `private-gpu-verifier` | [VerificationConfig](../internal/gpuaws/services.go) | Read the Tooling journal and measurements, invoke one numbered inspector, assume the separate AuditRole, use the qualification signing seed |
| `private-gpu-inspector` | [InspectionConfig](../internal/gpuaws/services.go) | Read exact project artifact versions and execute the installed checker in isolated scratch. No signing keys |
| `gpu-observe` command | [ObserverConfig](../internal/gpuaws/observer.go) | Read protected local infrastructure telemetry and its dedicated measurement seed, conditionally publish only the project's telemetry |
| `gpu-guard` command | Worker installation without Beacon connection fields | Read current activation, cutoff and permits, describe jobs, invoke the verifier, read exact inputs, create attempt parts and guard records, terminate this job |
| `private-gpu-watchdog` | Same configuration shape as the guard | List and describe bound Batch jobs, read fences, invoke verifier, cancel or terminate jobs. No submit or journal writes |
| `gpu-transfer` command | Only `JAWS_GPU_INPUTS` | Read local files and connect to the guard socket. No cloud access |

For each Lambda select the corresponding `JAWS_WORKER_MODE`, `PROJECT` and `AWS_REGION`. Pin each invocation to an immutable numbered function. Restrict who can invoke each function. Give the verifier a dedicated read-only inspection role in the workload account with a single write exception for conditional creation of qualification evidence. It needs Batch description, ECS task and container-instance description, permit and guard record reads, and evidence readback. Deny it submission, shutdown and trainer writes.

`VerificationConfig.Base` uses the project installation shape without `Origin`, `CA`, `Certificate` or `Key`. Set `AuditRole` to the independent role name, `Inspector` to its complete Tooling function ARN, `MeasurementBucket` to a separate versioned Tooling bucket and `Observer` to the base64 measurement public key. Set `Controls` to the approved SHA-256 of the installation's immutable control inventory including host image, isolation, effective IAM grants and stop mechanisms. Only the independently measured current digest may match. `SeedFile` is an owner-only regular file containing a raw 32-byte Ed25519 seed matching the signed policy's proof key. Mount seeds through protected storage. Keep them out of image layers, the trainer, event payloads and logs.

## Infrastructure observations

The installation supplies an independent telemetry collector. Feed verified inventory, host and shutdown events to a protected `SampleFile` outside the workload. Run `jaws-worker gpu-observe` on the collector only. Its JSON configuration contains `Project`, `Region`, workload `Account`, `ToolingAccount`, telemetry `Bucket`, `SeedFile`, `SampleFile` and base64 `Observer`. Sample and seed must be owner-only regular files. Use a separate measurement seed. No project-controlled value may choose the file or determine a loss event.

Use the [Measurements fields](../internal/gpuaws/audit.go) without a signature. Match placement to the Contract hash of the complete queue binding. Record measured market, hardware, runtime, disk, controls, project, region, account and UTC sample seconds in `At`. A queue reading has an empty `Job`. A host reading binds the Batch job ID, correlation, ECS cluster, task and container-instance ARNs, EC2 host, exact Batch timestamps in milliseconds and the initial count of files in fresh scratch. Identify the workspace with the Contract hash of the string array containing host, job and correlation. Use long-form ECS ARNs. Update the readings on change and refresh within 60 seconds, including for the first qualification job until the second is attested.

Record `TaskGoneMS` and `WriterClosedMS` when teardown and writer exclusion are independently confirmed against the terminal interval. An unobserved start needs positive evidence in `NoTask`. The capacity events `ec2-spot-termination` and `ec2-host-failure` require actual loss, the exact `LossHost` and `LossMS` in the running interval. Set `Conflict` for contradictory facts. A warning is insufficient. Publish the signed sample under `placement/PROJECT/QUEUE` or `hosts/PROJECT/JOB`. The writer requires conditional creation or the previous ETag, a version ID and a matching checksum. Retain prior versions. Never use these refresh permissions on an archive, artifact or grant bucket.

The verifier independently re-reads Batch placement and job details. Before startup it resolves the running ECS task and container instance to the measured host. Later it compares the durable startup binding and guard records. The verifier rechecks both qualification jobs, the admission archive, provider bindings, exact checkpoint and negative control. It reads back the conditional evidence write before signing. An identical replay uses the same version and completion time. The model path requires a drained successful job and the exact committed manifest.

## Build the Linux guard and client

From a reviewed Worker revision with a verified Go module cache, build the two Linux executables offline. Select the architecture for the host and container, independently of the Lambda runtime.

```sh
GOPROXY=off GOWORK=off GOTOOLCHAIN=local make gpu-tools IMAGE_ARCH=amd64
GOPROXY=off GOWORK=off GOTOOLCHAIN=local make gpu-tools IMAGE_ARCH=arm64
```

Record the revision, exact toolchain and both SHA-256 digests. Install only the matching binaries from `.build/gpu/linux-<architecture>/` after verifying them against independently trusted pins.

* Run `jaws-gpu-guard` without arguments under the protected host supervisor. It uses the same environment and signal handling as `jaws-worker gpu-guard`. Keep it and its configuration outside the trainer.
* Put only `jaws-gpu-transfer` in the trainer image. It uses the local socket protocol and depends on no AWS SDK, Lambda runtime or Worker service package. It requires the Batch-provided `AWS_BATCH_JOB_ID` and the Worker-supplied `JAWS_GPU_CORRELATION` and matches both before printing a notice. Supply the absolute path of the guard's regular, immutable inputs file in `JAWS_GPU_INPUTS`. For a checkpoint or model the new client also checks the manifest role, exact key under that attempt, digest format, size and version. A restore acknowledgement instead binds the previous manifest digest and next step. The client does not retrieve objects or verify model compatibility. Existing callers of `jaws-worker gpu-transfer` should continue to check these fields themselves. Task identity, metadata access and network isolation remain infrastructure responsibilities.

These local builds do not install services or publish artifacts. Pin the resulting trainer image and requalify any changed workload before dispatch.

## Trainer interface

Start the guard outside the Batch task under an independent identity. Supply `AWS_BATCH_JOB_ID`, `JAWS_GPU_CORRELATION`, `JAWS_GPU_CONFIG` and a fresh absolute `JAWS_GPU_INPUTS` file path. Its parent must be a short, supervisor-owned private directory with a dedicated trainer group and no trainer write access. Allow socket connections and read-only access to the staged files. Place no other job data there. Stop the task if the guard cannot run. Keep the independent watchdog active during startup and after any process failure.

The fixed entry point waits for the input file. The [staging code](../internal/gpuaws/session.go) verifies each input and restore part, placing them beside the input file under `staged/`. The `index.json` file in that directory lists `Data`, `State` and `Next` with generated names, roles, sizes and SHA-256 values. Resolve names only inside that directory. The input contains the original configuration and permitted identities. Qualification uses the approved fixture in the image. The launcher must check the image's approved executable and fixture pins, load only the listed files, discard failed imports and never resume at a different cursor.

Run `jaws-gpu-transfer` (or the existing `jaws-worker gpu-transfer` command) in the trainer identity with a JSON [Update](../internal/gpuaws/session.go) on stdin. Supply files as positional arguments in the same order as the parts. The following checkpoint example assumes two enrolled roles. Use the digest of the actual reference update.

```sh
printf '%s\n' '{"Kind":"checkpoint","Step":8,"Reference":"sha256:REPLACE","Parts":[{"Role":"weights"},{"Role":"optimizer"}]}' |
  jaws-gpu-transfer weights.bin optimizer.bin
```

* `restore` must be first for a continuation. Supply the exact manifest digest in `Restored`, the verified next cursor in `Step` and the observed reference digest in `Reference`. Supply no files. Qualification must report its required negative control in `Negative`. Withhold other output until acknowledgement.
* `checkpoint` requires an increasing positive step and the entire state inventory. For a qualification reference, the next update must match the approved test cursor.
* `model` uses all declared result roles and `"Checks":{"load":true,"compatibility":true}`. Independent inspection remains mandatory. Only a training attempt can publish a candidate.

The client computes sizes and digests and checks any supplied pins. The guard accepts only a length-prefixed JSON frame and part bytes over `commit.sock`. It constructs keys and provenance, writes all parts before the manifest and records the exact versions under `run/CORRELATION/SEQUENCE`. A successful call returns the JSON notice. An error or lost acknowledgement must end the attempt without replay. Transfer limits are 128 MiB per part, 4,096 parts per update, 1 MiB of header, 1,024 notices per attempt and two minutes per connection. The original grant, monotonic timer and deadline still apply. Keep checkpoint parts and all associated versions indefinitely.

## Model and restore inspection

Supply `Project`, `Region`, `Account`, artifact `Bucket`, pinned trainer `Image`, absolute checker `Program` and its SHA-256 `Digest` in the inspector configuration. Install a trusted read-only checker built for the particular format. Run it in a separate restricted execution identity. The inspector verifies the manifest and streams the pinned parts into a fresh directory. It invokes the program directly in that directory with a minimal environment. It never executes a file from the candidate.

The program reads [CheckInput](../internal/gpuaws/inspect.go) JSON on stdin and writes one JSON `CheckReport` within 4 KiB on stdout. Bind `Digest` to the Contract hash of the decoded input. Successful model loading must return both `Loaded` and `Compatible`. A restore must also reproduce the exact `Next` and `Reference`. The inspector removes the first required part and repeats the restore check. Explicit `Rejected` with no successful fields is required. A crash or timeout never counts as rejection. Keep the inspector within four seconds and verifier within 5.5 seconds. The client waits six seconds. Measure actual throughput and cold starts before activation.

### Check the installed inspector before dispatch

Run the following command as the inspector user with the same read-only files, environment and scratch space used by the service. Supply a trusted configuration and pinned checker. The command executes that program, so run it inside the same restricted environment. The Worker needs no SDK credentials for this local test.

```sh
PROJECT=rook AWS_REGION=us-west-2 JAWS_GPU_CONFIG=/mnt/jaws/inspector.json jaws-worker gpu-inspector-check
```

The inspector checks the program at cold start and before every invocation. Use a clean absolute path to a nonempty regular executable with no set-ID bits and no group or world write permission. A symlink at the leaf is refused. Keep the whole tree, dependencies and configuration immutable to both the task and the runtime. On Linux the inspector executes its verified file descriptor via `/proc/self/fd/3`. Mount procfs and test packages in that exact runtime. Scripts must tolerate a descriptor path as their entry point. A missing descriptor path fails the probe. The local macOS command relies on the immutable installation path. Neither mechanism protects a writable executable or its dependencies.

Before staging each new launch, the Worker requires a `placement-ready` response from the numbered verifier. This includes both qualification phases, initial training and every recovery. The verifier checks placement and sends the enrolled project, account, region, artifact bucket and trainer image to the independently pinned inspector. The inspector must match them to its installation. It runs a negative restore control with a fresh SHA-256 challenge in `Plan`, empty `Format`, empty configuration object, zero step and an empty file list. Require exit zero and the exact input digest with only `Rejected` true. Timeouts, malformed replies and positive fields block dispatch. No storage read, pass or model verdict is issued by this probe. A checker that rejects every input still fails actual restore qualification.

Keep admission closed during upgrades. Install and test the checker and numbered inspector first, then the verifier, then the Worker, guard and watchdog. A new Worker never falls back to the previous placement action. The updated verifier also probes the inspector on legacy placement calls. Test the negative control against each package before activation. Preserve working observation and shutdown services for in-flight operations during rollback.

None of the above provisions credentials, a host agent, a scheduler, a trainer image or cloud resources. Verify IAM isolation, storage policies, host telemetry accuracy, watchdog latency and the real model checker separately before activation.

## Dedicated host guard channel

**Review candidate, disabled by default.** Existing queues omit `GuardChannel` and continue to reject every volume and mount. Nothing here creates a host or enables dispatch. The deployment owner must independently verify single-use hosts, task placement, supervisor identity, host retirement and prevention of concurrent or successive access. Do not choose this mode for shared or reusable hosts.

The proposed queue setting `"GuardChannel":"isolated-host-v1"` must agree across the Worker, verifier, guard and watchdog. It changes the placement digest. Each signed queue and host sample must include `"ExclusiveHost":true` from the protected infrastructure observer. The observer must establish that placement prevents co-tenancy for the full lifetime, including before startup and after loss. A momentary task count cannot prove this. The independent verifier also checks the ECS instance for an active connected agent, one running task and zero pending tasks. Absent evidence blocks channel use.

Use the following exact additional container properties on a numbered EC2 definition. Only this single read-only mount is accepted. Leave all other existing placement restrictions in force.

```json
{
  "user": "65532:65532",
  "volumes": [{"name": "jaws-guard", "host": {"sourcePath": "/run/jaws-gpu"}}],
  "mountPoints": [{"sourceVolume": "jaws-guard", "containerPath": "/run/jaws-gpu", "readOnly": true}]
}
```

Provision an empty Linux directory at `/run/jaws-gpu` on the fresh host before scheduling. The independent guard owns the directory, with a UID distinct from the trainer, GID 65532, and mode 2750. Use no symlinks or task-writable parent components. The directory must contain no credentials, executable, unrelated data or files from another task. Keep the supervisor's credentials and configuration outside the mount. The trainer role must have no cloud access. Isolate the instance metadata endpoint and prevent host or supervisor credential access independently.

Set `JAWS_GPU_INPUTS=/run/jaws-gpu/inputs.json` in the guard environment and bake it into the approved trainer image. No task-supplied overrides are permitted. Use the long-lived guard command. The direct staging helper refuses this mode. The guard rechecks independent evidence before exposing staged files or publishing inputs, before accepting each frame and before recording a durable notice. A failed check can leave uncommitted parts. Keep the original versions and never treat those parts as a checkpoint. The independent watchdog and local cutoff still apply.

A socket test can establish Linux filesystem permissions and frame delivery only. Qualify the actual provider response shapes, protected host lifecycle, placement controls and uninterrupted isolation separately. Retire each host after its single attempt. Do not reuse its workspace. Roll back by keeping dispatch closed, draining in-flight work, retaining journals and checkpoints, then returning to the previous reviewed configuration and image together.

### Bind an isolated instance once

For this mode, the protected host bootstrap supplies the guard's local EC2 instance ID in `GuardHost` in the guard configuration. Use the full lowercase ID with 17 hexadecimal digits after the prefix. Obtain it independently from the task and the job hint. A missing or different host identity blocks startup before the one-use startup record is consumed. The Worker, auditor and watchdog configurations omit this host-specific field.

All observers for a workload account and region must share a protected, versioned Tooling measurement bucket. Before publishing the first running sample, the observer conditionally creates `host-use/<account>/<region>/<instance-id>`. The value is the observer's domain-separated signature over the project, placement, controls, queue, instance, ECS identities, job, correlation, workspace and start timestamp. It is independent of sample refresh time. A competing project or job on the same host cannot claim a different key. The observer reads back the exact signature even if the write reply was lost. The verifier checks the record independently on active and terminal observations. A final sample cannot create a missing record. Replacing a signer, bucket or installation requires preserving prior claims and retiring the affected fleet.

Permit only the observer to create the exact host record with `If-None-Match: *`. Permit the observer and verifier to read it. Deny overwrites, delete markers, deletion of any version, lifecycle expiry and version suspension. Preserve this namespace independently of mutable samples. Keep it inaccessible to the task and guard. The bucket policy must enforce these rules even when a role has broader permissions.

### Confirm the isolated channel is usable

On an isolated host the entire setup must fit within the existing 25-second window from provider RUNNING. Measure dataset staging, restore, verification and object store latency before selecting a workload. If the site cannot meet this limit, keep it disabled.

The guard first reserves startup with `start/CORRELATION`. Only after the staged inputs are verified, the socket is listening and the inputs file has been published does the guard conditionally create `run/CORRELATION/0`. This receipt identifies the job, host, correlation, input digest, start and release time. Grant only the guard create-once access and the verifier read access to slot zero. Preserve the existing artifact notice sequence from one onward. A write error stops the guard without retry. Once the window closes, active observations must find the exact matching receipt. Terminal evidence retains the original format for historical review.

Drain running isolated jobs before upgrading. Earlier guards do not produce slot zero. Verify the numbered verifier and guard pair before opening admission. This receipt does not monitor process health after startup.

While a mounted task runs, the local supervisor polls identity every three seconds with an eight-second observation deadline alongside the existing independent cutoff. An inconclusive or conflicting active observation cancels the channel and requests a stop. On shutdown the guard restricts the directory to its owner. At the end of the window the external watchdog requests a stop on observing absent host or startup evidence. Ordinary Worker reconciliation also requests a stop when the verifier confirms missing startup. Polling and provider latency affect actual stop time. A startup record alone cannot demonstrate continuous guard health. Do not infer completed shutdown from a stop request.

These checks can reject a second assignment and detect loss of evidence. They cannot prevent a scheduler from placing another process on the host, invalidate a previously opened file descriptor or revoke bytes already read. Require infrastructure-enforced exclusivity, protected continuous telemetry, independent stopping and final retirement before considering this mode for a live site.

## Prepare a one-use Linux host

The supervised mode uses the dedicated guard CLI. Existing no-argument callers retain their previous interface. Never supply a task-selected guard command or fall back to the legacy entry point on failure.

```sh
GOPROXY=off GOTOOLCHAIN=local make gpu-host IMAGE_ARCH=amd64
```

Select amd64 or arm64 for the actual host. The host tree under .build/gpu/linux-ARCH/host contains one executable, a prepare service, a path watcher, a serve service and an ECS dependency drop-in. This is an offline image overlay. Building it never installs or starts services. Staging refuses unexpected overlay entries and symlinks. Use a clean, trusted build directory. Review the [unit files](../packaging/gpu) against the target image. Keep the transfer binary in the trainer image only. Verify the digests of both binaries, all units, image and boot chain independently.

1. An owner-controlled boot process must authenticate the instance and mount only the Core guard directory read-only at /mnt/jaws. Use UID 65531, mode 0700 and exactly host.json, guard.json and enrollment with mode 0400. Never bake identities or populated state into a reusable image.
2. Before ECS can start, supply a root-owned /run/jaws-host directory, mode 0755, with single-link, root-owned 0444 files instance-id and package-sha256. Use the independently confirmed full EC2 ID and Core PackageSHA, each optionally ending in a newline. Do not derive the expected digest from the mount itself. The directory must be inaccessible to the trainer. Order the private delivery service before jaws-gpu-prepare.service.
3. The prepare unit creates the channel and state directories. The guard runs as 65531:65532 with no capabilities. The empty channel /run/jaws-gpu must be mode 2750. Keep /var/lib/jaws-gpu mode 0700 on durable local storage through process restarts and reboots. Preparation refuses a pre-existing assignment or a volatile tmpfs or ramfs state volume. Independently verify that the backing disk survives reboots. The prepare command checks identity, boot ID, executable, enrollment, directory ownership and package pins. It writes an exclusive, synced prepared record. Failure blocks ECS startup.
4. An independent observer must first establish exclusive host ownership and publish its signed running measurement. The owner-controlled relay must atomically deliver those exact signed bytes to assignment.json in the root-owned directory. Reject overwrites. Keep the observer key off the host. Only the task-independent observer can supply the validated assignment. The verify command checks it locally without consuming a claim or contacting AWS.
5. The path unit invokes serve. It checks the signed measurement, ECS identifiers, profile, placement, controls, workspace, host and original 25-second window. It reserves claimed before using the supervisor identity. Every running Batch observation must agree with the assigned task, container instance, profile and exact millisecond start. Delayed verifier responses consume the original startup window. The guard verifies the exact enrollment bytes covered by the package pin on each policy read. The regular guard still checks Batch, permits, independent verification, deadlines and cancellation. Only /run/jaws-gpu goes into the trainer as a read-only mount. Block metadata, credential and host control access from the trainer.
6. Monitor the unit, observer, channel receipt, watchdog, deadlines and provider lifecycle independently. On normal return or error after a claim, the guard attempts to revoke channel access and write retire-required. A crash can leave only a partial record. Any failure, ambiguous state, unexpected service exit or reboot requires immediate quarantine, provider stop, verified retirement and reconciliation. Never remove a record to reuse a host. The local records cannot certify termination or replace the permanent observer claim.

These units depend on an existing systemd ECS image, protected package and identity delivery, a timely trusted observer relay, a restricted guard identity and independent placement and retirement controls. Test those on an authorized target before enabling dispatch. A Linux container cannot qualify the boot ordering, GPU isolation, provider latency, task exclusivity or teardown of a physical instance.
