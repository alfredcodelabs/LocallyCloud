# Lambda runtimes

[← README](../README.md) · [Setup](SETUP.md) · [Services](SERVICES.md) · [Threat modeling](THREAT_MODELING.md) · [Platforms](PLATFORMS.md) · [Throttling](THROTTLING.md) · [FAQ](FAQ.md)

## Install only what you use

Lambda execution needs an isolated compute backend; see
[host requirements](SETUP.md#optional-runtime-dependencies). Runtime management
runs as your regular user and needs no running server, state database or KMS key.
Install Python 3 to prepare or check packs; function invocation uses the
interpreter inside the pack, not a host Node.js or Python installation.

```sh
locallycloud runtime install nodejs22.x
locallycloud runtime list
locallycloud runtime check-updates
locallycloud runtime update nodejs22.x
locallycloud runtime rollback nodejs22.x
locallycloud runtime remove nodejs22.x
```

`install` downloads one official AWS image for the host architecture and verifies
its digests and file inventory. Installed runtimes are reused; startup and
invocation never download them. A missing or invalid pack fails invocation with
an actionable error.

`check-updates` reads upstream metadata without downloading layers or activating
a version. `update` verifies a candidate before switching versions; `rollback`
selects the previous installed version. Existing environments keep their version
until released. `remove` refuses to delete a pack in use. Install/update keep a
shared layer cache and retain versions needed for rollback or active environments.

Use `--json` for automation, `--directory PATH` to select another store, or
`--digest sha256:<64 lowercase hex digits>` to pin an install/update. See
`locallycloud runtime --help` for all options. The server must use the same store
through `LOCALLYCLOUD_RUNTIME_PACKS_DIR`; the default is
`<Lambda work directory>/runtime-packs`.

Guests share pack files through hard links. If the pack store and the Lambda work
directory are on different filesystems, the first cold start of each pack version
copies it once into `runtime-pack-mirrors/` next to the work directory and verifies
it; later environments link to that copy. Keep both on one filesystem to avoid the
extra copy, and delete old mirrors only while LocallyCloud is stopped.

## Function packages and SDKs

| Function | Runtime preparation | Application package |
| --- | --- | --- |
| Node.js | `locallycloud runtime install nodejs22.x` | Handler and application dependencies; the official pack includes its AWS SDK v3. |
| Python | `locallycloud runtime install python3.13` | Handler and application dependencies; the official pack includes boto3. |
| Go | `locallycloud runtime install provided.al2023` | Linux executable named `bootstrap`, built with `aws-lambda-go`; SDK dependencies are compiled into it. |

The table lists the workflows that have been tested. Packs can also be installed for
the other supported runtimes: `nodejs20.x`, `nodejs22.x`, `nodejs24.x`, `nodejs26.x`,
`python3.11` to `python3.15`, `ruby3.3`, `ruby3.4`, `ruby4.0`, `dotnet8`,
`dotnet10`, `provided.al2` and `provided.al2023`. Java and deprecated runtimes such as `go1.x` are not supported.

Choose the runtime declared by your function. Native extensions and custom
executables must match the host CPU; setting Lambda's architecture does not
emulate another CPU. Deploy code and layers through the usual Lambda APIs.
Function `Timeout` accepts 1–1,800 seconds; the default is 3 seconds.

Guests receive a private Runtime API and an executor-scoped HTTPS callback CA;
host certificate trust is unchanged. Custom CA paths must be absolute guest
paths. The isolated non-VPC path exposes the local AWS endpoint, not general
outbound Internet access.

As in AWS, `HOME` is not set unless the function or its image defines it. Libraries
that need a home directory (for example DuckDB) must be configured with a writable
path such as `/tmp`. The guest still runs as UID 0 inside its user namespace, whereas
AWS runs functions as an unprivileged user.

## Shared layers

Use the full layer-version ARN to attach a layer owned by another local account.
The caller needs IAM permission and a matching version policy; organization grants
use `OrganizationId` with `Principal="*"`. Membership and applicable SCPs are
checked for new reads and attachments. See the [service scope](SERVICES.md#shared-lambda-layer-versions)
for CloudFormation support and the distinction from function permissions.

Removing a grant blocks new attachments but does not remove bytes retained by an
existing function, including after restart. Layer download links last ten minutes
and act as bearer credentials. A link already issued can remain usable until it
expires after revocation or deletion; keep the same state master key across
restarts. Downloaded content and extraction use the layer owner's version, not a
same-name local layer. Published layer metadata preserves `LicenseInfo`.

## Container image functions

Functions with `PackageType=Image` run images pushed to the local ECR. Build them
`FROM public.ecr.aws/lambda/<runtime>` or with the Lambda Runtime Interface Client.
No runtime pack is needed, and nothing is downloaded at creation or invocation.

```sh
aws ecr create-repository --repository-name app
aws ecr get-login-password | docker login -u AWS --password-stdin 127.0.0.1:4566
docker build --provenance=false -t 127.0.0.1:4566/app:v1 .
docker push 127.0.0.1:4566/app:v1
aws lambda create-function --function-name app --package-type Image \
  --code ImageUri=000000000000.dkr.ecr.us-east-1.localhost:4566/app:v1 \
  --role arn:aws:iam::000000000000:role/lambda
```

- In permissive IAM mode any credentials work, including `test`/`test`. Docker reaches
  `127.0.0.1` over HTTPS without installing the local CA.
- Push a single-platform manifest (`--provenance=false`); an image index is rejected.
- Supports `ImageConfig` (`EntryPoint`, `Command`, `WorkingDirectory`) and
  `UpdateFunctionCode --image-uri`. The function is `Active` after creation; the first
  cold start unpacks the image once and later starts reuse it.
- The image architecture must match the function and the host CPU. The image needs
  `/bin/bash`.
- CloudFormation accepts `PackageType: Image`, `Code.ImageUri` and `ImageConfig`.
  For SAM, build and push the image before deployment. Use its prebuilt
  `ImageUri` and literal `PackageType: Image` in the template. Pass
  `--image-repository` to `sam deploy` for a single image function.
- Updating the URI updates the function code. Changing or removing `ImageConfig`
  updates or resets the overrides. Changing `PackageType` requires replacement;
  choose a new function name when replacing an explicitly named function.
- Creation, code/configuration updates, invocation, restart and cleanup were tested
  with SAM CLI 1.175.0 and Terraform AWS provider 6.12.0 on Linux x86_64. Image builds
  through SAM and ARM execution were not part of that validation.

See [ECR upload limits](SERVICES.md#ecr-authorization-and-upload-limits) for pending
upload capacity and session expiry.

## Logging

Lambda APIs and CloudFormation accept `LoggingConfig`: `LogGroup` defaults to
`/aws/lambda/<function-name>`; `LogFormat` defaults to `Text`. For `JSON`,
`ApplicationLogLevel` and `SystemLogLevel` default to `INFO`.
Execution-role permissions and the log group's KMS configuration apply.

## Memory budget

Each function keeps its own `MemorySize`. Independently,
`LOCALLYCLOUD_COMPUTE_MEMORY_BUDGET_MB` defaults to **4096 MiB shared across all
Lambda environments in the process**, including active and warm environments.
It allocates no RAM at startup and does not give each function 4096 MiB.

Admission counts each environment's configured memory plus 32 MiB of estimated
host overhead, rather than measured usage. Idle warm environments are evicted
when needed; if capacity still does not fit, invocation returns
`TooManyRequestsException`; see [retry behavior](THROTTLING.md#diagnosis). Invalid
or zero budgets disable invocation. The budget does not cap server RSS, ECS or EC2.

Keep room for the server and other desktop applications. Compute work files
should use disk-backed storage; tmpfs also consumes RAM. See
[throttling diagnostics](THROTTLING.md#diagnosis) for host-capacity metrics.
