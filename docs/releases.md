# Run the steps of a release

In the mode `private-api-release`, the Worker performs the steps that [Beacon](https://github.com/Jaws-Platform/beacon/blob/main/docs/releases.md) hands out for a release. Beacon keeps the release and decides when a step is due. The Worker keeps nothing. It takes one step per wake, reports what the host answered, and checks for itself what must not depend on Beacon.

## Configure it

| Variable | Value |
| --- | --- |
| `JAWS_WORKER_MODE` | `private-api-release` |
| `PROJECT` | The project of this Worker |
| `BEACON_URL` | The private API, with its stage |
| `BEACON_DISPATCH_ENABLED` | `false`, as in the other private modes |
| `JAWS_RELEASE_ENROLLMENT` | The enrollment, as JSON |

The enrollment lists the stages in order. [This example](../examples/enrollment.json) has two:

| Member of a stage | Meaning |
| --- | --- |
| `name` | The stage's name in the pipeline |
| `account`, `instance` | Where its host is. Every stage has a host of its own |
| `role` | The role that the Worker assumes there, from `role/` on |
| `repository` | The repository that the host pulls from, in the same account and region |
| `observe`, `apply` | The SSM documents of [host adapter v0.5.0](https://github.com/Jaws-Platform/terraform-aws-jaws-lichess-bot/blob/v0.5.0/modules/container-instance/governed/README.md), each with its version and the SHA-256 that AWS reports for it |
| `check` | Optional, and only in the first stage: the document that runs the image's own check |
| `approver` | Optional: who must sign each deploy here, with their public key as `ed25519:` and base64 |

Write the JSON without spaces. Lambda allows 4 KB for all variables together, which fits three stages.

**Give Beacon the SHA-256 of these exact bytes.** The Worker sends it with each claim, and each approval signs it. A changed enrollment therefore needs a new entry in Beacon and new approvals. The Worker logs its digest when it starts.

## Permissions

| Principal | Permissions |
| --- | --- |
| The Worker's role | `sts:AssumeRole` on each stage's role, and `execute-api:Invoke` on the project's claim and report routes |
| A stage's role | `ssm:SendCommand` on the stage's documents and instance, `ssm:GetCommandInvocation`, and `ecr:DescribeImages` on its repository. It trusts the Worker's role |

The Worker limits each session to exactly that stage, also when the role allows more. Invoke it by a published version number: it refuses an alias and `$LATEST`, because those can change.

**Set the function's timeout to 150 seconds.** A step may take 130 seconds, and the claim and the report need the rest. With a shorter timeout the step gets less, and the report still has its 10 seconds. Beacon gives a step to another claim after 3 minutes.

## What the Worker checks for itself

- **The instruction** is for this project, deployment and enrollment, and names a stage in it.
- **The host** has not begun this attempt, and still names the revision that the release replaces. If it runs, its image must be the replaced one too. A host that began the attempt and lost it gets the same command again, which continues it.
- **The approval,** for a stage with an approver: the signature is the approver's, every signed member matches this release, and it has not expired when the Worker sends the deploy. Systems Manager may deliver the command up to a minute later. Beacon cannot leave an approval out, because the enrollment says which stages need one.
- **The earlier stage** runs this same image now, and passes its check again if it has one.
- **A restore** goes back to the image that the release replaced, and only on a host that holds what this release left there, or where what ran before has stopped. The approval of the deploy covers it and does not expire.

If one of these fails, the Worker sends nothing to the host and reports why in `refused`. These cases are not a refusal:

| Case | Report |
| --- | --- |
| The instruction is for something that this Worker is not configured for | No report. The invocation fails, and the log says why |
| The host began the attempt and stopped waiting, and the approval does not match | `sent` is false. The log says why. Beacon holds the release at the deploy limit |
| AWS, the registry or a host gives no answer | `host` is null. Beacon asks again soon, and holds the release after 10 minutes |
| A check ends without a report, for example because the host was busy | `check` is null. It never counts as a failed check |
| The reply to an Apply is lost | `sent` is true, and the next step looks at the host. Run Command is never repeated without looking |

The Worker never reads what a project's check printed. It reports the verdict, the reason and a digest of the host's report.
