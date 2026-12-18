# Frequently asked questions

[Quick start](../README.md#quick-start) · [Setup](SETUP.md) · [Service limits](SERVICES.md)

## Getting started

### What can I use LocallyCloud for?

Run [supported AWS workflows](../README.md#available-services) on your workstation
with the CLI, SDKs or deployment tools you already use.

### Which operating systems are supported?

Linux, including supported WSL 2 distributions. On macOS or Windows without WSL,
use a Linux VM. See the [platform and architecture matrix](PLATFORMS.md#support-levels).

### Do I need Docker?

No Docker daemon is required to run LocallyCloud. The server runs as a Rust binary. Workflows that execute isolated compute, such as Lambda invocations, require `crun` or `youki`; ordinary service requests do not require that runtime. See [Optional runtime dependencies](SETUP.md#optional-runtime-dependencies).

### Do I need Rust or SQLite when installing a package?

Packages do not need Rust. The `.deb` bundles SQLite; Arch uses the system library.
See [source-build requirements](SETUP.md#from-source) if you compile it yourself.

### Can an LLM agent use LocallyCloud without administrator privileges?

Yes. Run the emulator as a regular user and use the `locallycloud` AWS profile from the agent's CLI or SDK client. Installing a system package with `apt` or `pacman` requires administrator privileges; [user-only installation](SETUP.md#user-only-installation-without-sudo) puts the executable in your home directory instead. Dependencies and optional host features must already be available or prepared separately.

### How do I uninstall it, and are my resources deleted?

[Remove the program with its installation method](SETUP.md#uninstallation).
State, master keys and AWS profiles remain until you explicitly remove them.

### Where is the dashboard?

Open [the dashboard](http://127.0.0.1:4566/_locallycloud/ui) after starting the server.
Select an account and Region to see resources and logs. Strict IAM requires
`cloudtrail:LookupEvents` on `*` to show recent activity.

### Can I threat-model my stack?

Choose **Threat modeling** in the dashboard and select a CloudFormation stack.
Review its data flows and save decisions in a local JSON file. See the
[review workflow](THREAT_MODELING.md).

### How do I encrypt objects created by an older version?

Stop the server and run `locallycloud migrate-s3-encryption` with the same state
configuration and master key. Restart after it succeeds. Rerun the command to
resume remaining buckets. The `x-locallycloud-storage-format` response header
identifies old objects as `legacy-plaintext`. Migrate legacy SSE-KMS objects before
reading them with strict IAM or a delegated service role.

## AWS profiles and connections

### What URL do I use to invoke API Gateway?

Open the API in the dashboard and copy its stage link. See [local API endpoints
and custom domains](SERVICES.md#api-gateway-endpoints-and-custom-domains) for URL
formats, HTTPS and DNS setup.

### Do I need to include the endpoint and port in every command?

No. Save the endpoint, region and test credentials in the `locallycloud` AWS
profile, then use `aws --profile locallycloud <service> <command>`. See
[profile setup and precedence](SETUP.md#local-aws-profile).

### Can I make LocallyCloud the default for my terminal?

Run `export AWS_PROFILE=locallycloud`. Requests then use the saved endpoint and
credentials without `--profile`. See [profile setup](SETUP.md#local-aws-profile).

### Do I need real AWS credentials?

The quick start uses local `test` credentials with the default permissive IAM mode. Real AWS credentials are not needed for that setup. Strict IAM testing uses locally configured bootstrap credentials and roles; see [Tool compatibility](SERVICES.md#tool-compatibility).

### Can several accounts use the same emulator?

Yes. Provision distinct local credentials and select them through AWS profiles,
all pointing to the same endpoint and state database. A new stack does not create
a new account, and the server's default account does not override verified caller
credentials. Enable strict IAM to test the supported permissions and SCPs. See
[multiple accounts](SERVICES.md#multiple-accounts) for setup and sharing limits.

### Why does a command ignore the profile endpoint?

An explicit endpoint, environment variable or service-specific setting may override
it. Check [profile precedence](SETUP.md#local-aws-profile). Selecting a profile
configures the client; it does not start the server or change its listening port.

## Compatibility and services

### Is LocallyCloud compatible with my AWS SDK or LocalStack setup?

AWS CLI and SDK clients can use the local endpoint for implemented operations.
See [compatibility scope](SERVICES.md#tool-compatibility) for LocalStack aliases
and plugin limitations.

### Can I use Terraform, Serverless Framework, or AWS SAM?

Yes, for specific tested workflows. See the [tool compatibility table](SERVICES.md#tool-compatibility)
for scope and versions; support is not complete for every tool feature.

### Are all AWS operations supported for listed services?

Each service implements a subset. Use the [service catalog](SERVICES.md) and
`/_locallycloud/status` to check native coverage. Proxied services need the
configured fallback backend.

### How do I sign up and sign in Cognito users locally?

For a local mailbox, set `LOCALLYCLOUD_COGNITO_MAILBOX_DIR` to an absolute
directory owned by your user with mode `0700`. Each confirmation code is written
there as a JSON file. User pools configured with `EmailSendingAccount=DEVELOPER`
can send sign-up confirmation through [native SES](SES.md#cloudformation-and-cognito).
The supported sign-up and password flows include the following.

- `SignUp` → `ConfirmSignUp` with the code from the mailbox (or `AdminConfirmSignUp`) → `InitiateAuth` with `USER_PASSWORD_AUTH`.
- `AdminCreateUser` with a temporary password and `MessageAction=SUPPRESS` → `AdminInitiateAuth` with `ADMIN_USER_PASSWORD_AUTH` → `AdminRespondToAuthChallenge` for `NEW_PASSWORD_REQUIRED`. With `InitiateAuth`, answer with `RespondToAuthChallenge`.

Current limitations: `AdminCreateUser` without `MessageAction=SUPPRESS` is rejected, `ListUserPoolClients` requires `--max-results`, SRP authentication is not implemented, and user pools do not survive a restart.

### Can I test multi-region recovery or load?

DynamoDB Global Tables MREC supports eventual replication. EventBridge global
endpoints select a Region using an ARC-backed Route 53 health check. The [native
endpoint setup](SERVICES.md#eventbridge-global-endpoints) describes how to switch
the routing control and test failover. ARC and Region Switch also support manual
recovery workflows. [Load tests](THROTTLING.md) measure your workstation's behavior.

## Troubleshooting

### The server does not start. What should I check first?

Read the startup error and check these requirements:

- `LOCALLYCLOUD_KMS_MASTER_KEY` contains a base64-encoded 32-byte key.
- The state directory is owned by the current user, has private permissions, and is not a symlink.
- The linked SQLite version is 3.54.1 or later.
- The configured listen address and port are available.

If you set `LOCALLYCLOUD_STATE_DB`, use an absolute path to a SQLite file, not a directory. Startup errors should identify which requirement failed. Follow the [quick start](../README.md#quick-start) before adding optional integrations.

### Why does KMS fail after a restart?

Encrypted state requires the same master key used to create it. An environment variable does not survive closing a terminal unless you load it again. Restore your original `LOCALLYCLOUD_KMS_MASTER_KEY`; generating a replacement does not recover data encrypted with the previous key. Keep the key outside the repository and reuse it with the same state directory.

### The server runs, but Lambda, ECS, or EC2 execution fails. Why?

Compute dependencies are optional at startup but required when executing code.
Check the [host requirements](SETUP.md#optional-runtime-dependencies), including
OCI's systemd user session, D-Bus and cgroup delegation. ECS also needs the listed
networking tools. Lambda requires its [official runtime pack](LAMBDA.md);
installing a host interpreter does not replace it.

### Why does Lambda report D-Bus errors on Debian?

Minimal Debian installations may lack the user D-Bus session needed by the current OCI runtime. Install the optional dependencies:

```sh
sudo apt install crun dbus-user-session
```

Log out and back in, then check `systemctl --user status dbus`. Run LocallyCloud
without `sudo` in a session with delegated cgroup v2 memory control. APT may skip
recommended packages, so install them explicitly. For WSL, [enable systemd](PLATFORMS.md#wsl-2).

### Why does an API Gateway mapping return 500 before invoking its backend?

Check the server's mapping diagnostic: it identifies the request/response phase
and a parse, evaluation or unsupported-construct error. Bodies and interpolated
error details are not logged. Compare the template with the
[supported VTL subset](SERVICES.md#api-gateway-mapping-templates).

If mapping reaches Step Functions but execution fails, inspect the generated
workflow input. Templates that insert `$input.body` directly as JSON must handle
an empty request body; LocallyCloud does not replace it with `{}`.

### RDS cannot start a PostgreSQL database. What is missing?

Install its pack with `locallycloud runtime install postgres18` and check the
[OCI requirements and optional host-toolchain override](SETUP.md#optional-runtime-dependencies).
RDS Data API uses the same runtime and databases.

### Will my resources survive a restart?

Keep the state directory and its original `LOCALLYCLOUD_KMS_MASTER_KEY`. Stop the
emulator before backing up the directory. Include any RDS or ExtendDB data paths
configured outside it. S3 objects and ECR layers can live beside the database in
`<state-db>.s3-blobs-v2/` and `<state-db>.ecr-blobs-v1/`.

Check the restart behavior for your workload.

- Stack configuration and data for native storage, queues, EventBridge, Lambda,
  IAM, Logs and the data services persist as described in the [service catalog](SERVICES.md).
- Interrupted Step Functions executions become `ABORTED`. ECS services reconcile;
  standalone tasks do not replay. Nonterminated EC2 instances return as stopped
  and retain their configured primary ENI and private IP.
- Cognito user pools, Route 53 hosted zones and DNS records, CloudFront, X-Ray,
  and CloudTrail event history and pending events remain process-local.

Back up before upgrading. Storage-format migrations can prevent older binaries
from reopening updated state. The S3 metadata upgrade is separate from
[encrypting legacy object bodies](#how-do-i-encrypt-objects-created-by-an-older-version).

### How can I tell whether the server is reachable?

```sh
curl -fsS http://127.0.0.1:4566/_locallycloud/health
aws --profile locallycloud sts get-caller-identity
```

The health check confirms reachability. STS also checks the client profile.
Use the configured URL and [local CA](SETUP.md#https-for-aws-clients) for HTTPS-only mode.

### How is Lambda memory usage limited?

Each function has its own guest limit; environments share a separate host budget.
See [memory accounting](LAMBDA.md#memory-budget).

### Does deleting a stack remove its logs and runtime files?

Stack-owned log groups follow their `DeletionPolicy`. Independently created
Lambda log groups and shared runtime caches remain. CloudFormation preserves
failed cleanup as `DELETE_FAILED` for retry and keeps deleted-stack history.

## Feedback and releases

### Where do I report a bug or request an operation?

Open an issue with the LocallyCloud version, OS and architecture, client version,
and a minimal command or template. Include the expected result, what happened and
relevant error output. Use synthetic data and remove credentials and payloads
that should stay private.

### Where do packages come from, and how are versions named?

Tagged releases publish packages to [GitHub Releases](https://github.com/alfredcodelabs/LocallyCloud/releases)
after the build and installation checks pass. Alpha/beta/rc tags are prereleases;
AUR and APT publication are separate. See [versioning and release checks](../packaging/VERSIONING.md).

### Where can I find the license?

The project's license is [Apache License 2.0](../LICENSE.md).
