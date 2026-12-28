# Frequently asked questions

[Quick start](../README.md#quick-start) · [Setup](SETUP.md) · [Service limits](SERVICES.md)

## Getting started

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

### Why does a command ignore the profile endpoint?

An explicit endpoint, environment variable or service-specific setting may override
it. Check [profile precedence](SETUP.md#local-aws-profile). Selecting a profile
configures the client; it does not start the server or change its listening port.

## Compatibility and services

### How do I sign up and sign in Cognito users locally?

For a local mailbox, set `LOCALLYCLOUD_COGNITO_MAILBOX_DIR` to an absolute
directory owned by your user with mode `0700`. Each confirmation code is written
there as a JSON file. User pools configured with `EmailSendingAccount=DEVELOPER`
can send sign-up confirmation through [native SES](SES.md#cloudformation-and-cognito).
The supported sign-up and password flows include the following.

- `SignUp` → `ConfirmSignUp` with the code from the mailbox (or `AdminConfirmSignUp`) → `InitiateAuth` with `USER_PASSWORD_AUTH`.
- `AdminCreateUser` with a temporary password and `MessageAction=SUPPRESS` → `AdminInitiateAuth` with `ADMIN_USER_PASSWORD_AUTH` → `AdminRespondToAuthChallenge` for `NEW_PASSWORD_REQUIRED`. With `InitiateAuth`, answer with `RespondToAuthChallenge`.

Current limitations: `AdminCreateUser` without `MessageAction=SUPPRESS` is rejected, `ListUserPoolClients` requires `--max-results`, SRP authentication is not implemented, and user pools do not survive a restart.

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
Check the runtime, networking and pack requirements for your workload.
[Optional runtime dependencies](SETUP.md#optional-runtime-dependencies)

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

Check that you installed a PostgreSQL runtime pack or configured a host
toolchain. RDS Data API uses the same runtime. [RDS prerequisites](SETUP.md#optional-runtime-dependencies)

### Will my resources survive a restart?

Keep the state directory and its original `LOCALLYCLOUD_KMS_MASTER_KEY`. Stop the
emulator with [`locallycloud down`](SETUP.md#stop-locallycloud) before backing up
the directory. Include any RDS or ExtendDB data paths configured outside it.
S3 objects and ECR layers can live beside the database in
`<state-db>.s3-blobs-v2/` and `<state-db>.ecr-blobs-v1/`. Back up
`<state-db>.ec2-volumes/` for bundled ECS host root filesystems.
At-rest encryption for those guest files depends on the host filesystem.

Interrupted Step Functions executions become `ABORTED`. ECS reconciles services
after a restart. Standalone tasks require a new run.

Cognito user pools, X-Ray traces and CloudTrail event history and pending events
remain process-local.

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

## Feedback

### Where do I report a bug or request an operation?

Open an issue with the LocallyCloud version, OS and architecture, client version,
and a minimal command or template. Include the expected result, what happened and
relevant error output. Use synthetic data and remove credentials and payloads
that should stay private.
