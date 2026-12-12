# Release runtime

## Prepare the reviewed policy

Run a compatible Core build `service prepare-tooling` against the owner-controlled platform. Supply the private worker image URI by digest and keep the generated `enrollment-review.json` in the owner workspace. Bind every reviewed repository, image source alias and physical account/service tuple in a private runtime bindings file. From a Worker checkout, compile the bindings and full ordered routes into DynamoDB items.

```sh
umask 077
go run ./cmd/jaws-worker prepare-policy \
  --review "$tooling_bundle/enrollment-review.json" \
  --bindings "$runtime_bindings" > "$private_dir/policy-items.json"
```

For Contract 0.16.0, Core includes the contract version, restricted account IDs, the regional placement and each project's filtered `environment_order`. The route must be a distinct forward subsequence. A missing version keeps the original dev, stage and prod ordering and forbids a final stage named stage. Unknown versions fail. A supplied region must match every service binding.

The compiler and policy loader enforce these constraints. Every wake checks the admission against the complete stored deployment, revision and policy hash. Drain old work or retain its pinned policy and readers. Never edit the active policy to resume an old release.

The bindings document has three maps and an optional `verified_management_account_id` from the trusted organization binding. That ID adds a destination exclusion. Key `repositories` by project and supply `verification_role`, `repository_id` and `subject` for each project. Set `provider` to `github` (the default) or `gitlab`. Bind the repository's immutable numeric ID and an exact protected branch or GitHub deployment environment to a Tooling IAM OIDC role with no application permissions. Typical subjects are `repo:example-org/forecast:ref:refs/heads/main` for GitHub and `project_path:engineering/ml/forecast-service:ref_type:branch:ref:main` for GitLab. Register the provider and the `sts.amazonaws.com` audience in Tooling and restrict trust to the exact subject and repository ID where the provider exposes both as IAM conditions. Admission verifies the token through STS, checks the immutable repository ID and requires the signed protected-branch claim for GitLab. It then uses its own execution role to write the release. [GitHub OIDC role trust](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html) · [GitLab ID token claims](https://docs.gitlab.com/ci/secrets/id_token_authentication/)

Key `image_sources` by reviewed source alias and supply the exact private ECR repository URI for each source. Key `targets` by physical account ID, then by reviewed service name. Each target has `region`, `instance_id`, `deployment_role`, `observe_document` and `apply_document`. Each document binding has its exact SSM `arn`, numeric string `version` and lowercase hexadecimal `sha256` document hash. [Fictional bindings](../examples/bindings.json)

An owner-controlled installer writes each generated item to the Core release table. The active policy uses sort key `policy` in that project's partition. An admission records the Core policy revision and a hash covering all runtime bindings. Changing either holds admissions made under the previous authority until the owner recovers the relevant policy or reviews a fresh release.

## Run admission and workers in Tooling

Core v0.9.0 supplies the table and each worker's `PROJECT` and `RELEASE_TABLE`. Runtime installation adds the worker's conditional-write and assume-role permissions and configures a function timeout of at least 60 seconds. Run a separate synchronous admission function with the same image, `RELEASE_TABLE` and `JAWS_RELEASE_MODE=admission`. The invoking CI role needs `lambda:InvokeFunction` for the admission function. Beacon's role invokes only the mapped project functions.

| Principal | Authorized calls |
| --- | --- |
| Admission execution role | `dynamodb:GetItem`, transactional `PutItem` and `ConditionCheckItem` for the exact release table and enrolled partitions. Restrict writes to the release attributes below. |
| Project worker role | `dynamodb:GetItem`, `UpdateItem` and transactional `ConditionCheckItem` for the exact table with that project's `dynamodb:LeadingKeys`. Restrict updates to the progress attributes below. Grant `sts:AssumeRole` on the exact reviewed target roles. |
| Workload deployment role | Trust the installed project worker. Grant `ssm:SendCommand` on the two reviewed SSM documents and the exact EC2 instance, and `ssm:GetCommandInvocation` in the workload region. The worker applies those same limits in the assumed session. |
| Policy installer and gate recorders | A protected owner role writes active policy. Each gate recorder has owner-scoped access and writes authorized `gate_evidence` for its assigned project. The recorders obtain results from trusted tests, health monitoring or owners. |

The DynamoDB keys are `project` and `release_id`. Admission writes those plus `admission`, `progress`, `current_attempt`, `version` and `next_check_at`. The worker updates `progress`, `current_attempt`, `version` and `next_check_at`. Its update condition uses `version` and `current_attempt`. Condition checks read `policy_hash` and `gate_evidence` with the item keys. Use the corresponding `dynamodb:Attributes` and `dynamodb:LeadingKeys` restrictions. Grant invocation and logs permissions on the installed function identities. [DynamoDB transaction IAM](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html)

CI invokes admission with a fresh OIDC token. Use one stable request ID per build intent and deployment in that project. An uncertain acknowledgement is retrievable by submitting the same project, deployment, request ID and image again with a valid token.

```json
{
  "project": "forecast",
  "deployment": "release",
  "request_id": "build-4068-api",
  "image": "111111111111.dkr.ecr.us-east-1.amazonaws.com/forecast/images@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "oidc_token": "<short-lived CI token>"
}
```

Invoke the function synchronously, for example through `aws lambda invoke --function-name "$admission_arn" --payload "fileb://$request_file" "$response_file"`. Keep the token and payload out of logs. Check the invoke metadata for `FunctionError` and persist the returned `release_id` on success. An authorized operator can read the release row with a strongly consistent DynamoDB read for its status, current attempt, observed target revisions, next check and hold reason.

## Provide gate evidence

A trusted Tooling recorder puts an item in the release's project partition with sort key `gate#<release-id>#<zero-based-stage-index>#<before-or-after>#<zero-based-gate-index>`. The `gate_evidence` String contains a JSON receipt with `gate_key`, `admission_sha256` (SHA-256 of the exact stored UTF-8 `admission` String), the stage's `attempt`, `outcome` set to `passed`, `source` holding the recorder's audit reference, and `started_at` and `completed_at` in UTC Unix seconds. Include the recorded `observed_revision` for an after-deployment gate and start the check at or after its confirmation. For `healthy_for`, the recorder attests uninterrupted health over the full interval. There can be at most 98 prerequisite receipts at a dispatch. Verified evaluations hold pending a qualified evaluation verifier and issuer.

Beacon continues to wake a held release on its recorded schedule. Once the missing receipt is available, the worker can advance the original admission. Before dispatch, DynamoDB checks that all prerequisite receipts and the active policy are unchanged from the worker's verification.

## Bind a dedicated EC2 deployment target

The owner installs the service and verifies that EC2 and Systems Manager identify the same dedicated host. Pin two owner-reviewed SSM Command documents to that host. Observation takes one String parameter `Attempt` and returns one JSON object on stdout with `state`, `revision`, `attempt` and `image`. Return `state: "ready"` when the actual running revision is stable and the reported revision and image are authoritative. Use a fresh revision identifier on each change, including rollback. For a confirmed deployment, report its attempt and exact pinned image. An incomplete or unobservable deployment needs a busy or uncertain state.

Apply takes String parameters `Attempt`, `ExpectedRevision` and `Image`. The host must serialize mutations, compare the current revision to `ExpectedRevision`, and retain a durable receipt keyed by attempt. For the same attempt and image, return the existing result or reconcile the in-flight attempt. Reject conflicting inputs and stale predecessors before changing the service. Pull the exact digest and finish the workload's drain or fencing and readiness checks before recording the new revision. A delayed duplicate command can arrive after a later revision becomes active, so retain the attempt receipt and compare the predecessor even if the earlier SSM call returned an error.

The acceptance fixture exercises this target protocol with a controlled target. Provisioning the customer agent, its documents, repository access and workload-specific drain and recovery belongs to customer installation.

## Rehearse a custom route

Use a compatible Core binary and the Contract 0.16.0 examples. The following rehearsal expects `JAWS_DYNAMODB_LOCAL` to point to an isolated, loopback DynamoDB Local instance. The operator and target bindings use fictional weather service identities. The acceptance test substitutes a fixture authorizer and local STS and SSM transports. Do not install these items.

```sh
scratch=$(mktemp -d)
jaws-core service prepare-tooling --platform "$CONTRACT/examples/custom/platform.hcl" \
  --operator examples/custom/operator.json --out "$scratch/tooling"
go run ./cmd/jaws-worker prepare-policy --review "$scratch/tooling/enrollment-review.json" \
  --bindings examples/custom/custom-bindings.json > "$scratch/items.json"
JAWS_CUSTOM_POLICY_ITEMS="$scratch/items.json" go test -v -count=1 ./internal/release -run '^TestPreparedCustomRelease$'
```

Expect a hold after omega and another before zeta. The test supplies each gate receipt and checks for exactly one deployment per target with an unchanged digest.
