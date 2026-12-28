# LocallyCloud

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="packaging/assets/locallycloud-wordmark-light.svg">
  <img src="packaging/assets/locallycloud-wordmark.svg" alt="LocallyCloud" width="358" height="62">
</picture>

**Test your AWS workflows on your Linux workstation.**

Run a serverless stack locally, send it an event, and inspect what happened from
the dashboard. LocallyCloud gives your AWS tools one endpoint and runs Lambda in
rootless OCI without a Docker daemon.

[Download](https://github.com/alfredcodelabs/LocallyCloud/releases) ·
[Quick start](#quick-start) · [Service catalog](docs/SERVICES.md)

## Installation

| Platform | Install |
| --- | --- |
| Debian 13, Ubuntu 24.04 and 26.04, including WSL 2 | [Install the .deb](docs/SETUP.md#debian-and-ubuntu-package-deb) |
| Arch Linux | [Install the Arch package](docs/SETUP.md#arch-linux-package) |
| Other supported Linux hosts | [Run the AppImage](docs/SETUP.md#appimage-without-installation) or [build from source](docs/SETUP.md#from-source) |

Run LocallyCloud as your regular user. See [installation in your home directory](docs/SETUP.md#user-only-installation-without-sudo) and [host requirements](docs/PLATFORMS.md).

## Quick start

Generate a master key before the first startup. Save it and reuse it with the
same state directory.

```sh
export LOCALLYCLOUD_KMS_MASTER_KEY="$(openssl rand -base64 32)"
locallycloud up
```

For a source build, run `./target/release/locallycloud up`. Stop with **Ctrl+C**
or run `locallycloud down` from another terminal with the same state database
configuration.

Open the [dashboard](http://127.0.0.1:4566/_locallycloud/ui). To make AWS CLI v2
calls, configure a local test profile in another terminal.

```sh
aws configure set aws_access_key_id test --profile locallycloud
aws configure set aws_secret_access_key test --profile locallycloud
aws configure set region us-east-1 --profile locallycloud
aws configure set endpoint_url http://127.0.0.1:4566 --profile locallycloud
aws --profile locallycloud sts get-caller-identity
```

Store an object and read it back.

```sh
bucket="locallycloud-demo-$(openssl rand -hex 6)"
aws --profile locallycloud s3 mb "s3://$bucket"
printf 'hello\n' | aws --profile locallycloud s3 cp - "s3://$bucket/greeting.txt"
aws --profile locallycloud s3 cp "s3://$bucket/greeting.txt" -
```

See [profile precedence](docs/SETUP.md#local-aws-profile) and [HTTPS setup](docs/SETUP.md#https-for-aws-clients)
when connecting from an existing project.

## Available services

Try S3 → Lambda → SQS, EventBridge → Step Functions → DynamoDB, or Firehose → S3 → Athena.
Use [strict IAM and separate local accounts](docs/SERVICES.md#multiple-accounts)
to test permissions and cross-account delivery in supported flows.

## Documentation

- [Setup](docs/SETUP.md) and [platform support](docs/PLATFORMS.md)
- [Lambda runtime packs](docs/LAMBDA.md) and [SES email capture](docs/SES.md)
- [Billing estimates](docs/FINOPS.md) and [threat modeling from deployed stacks](docs/THREAT_MODELING.md)
- [Troubleshooting](docs/FAQ.md) and [backpressure tests](docs/THROTTLING.md)
- [Release notes and packaging](packaging/VERSIONING.md#023-release)

## Development and releases

Run the checks from the repository root.

```sh
cargo fmt --all --check
cargo clippy -j 4 --workspace --all-targets --locked -- -D warnings
cargo test -j 4 --workspace --locked
```

See the [contributor guide](AGENTS.md), [release workflow](packaging/VERSIONING.md#publish-a-release)
and [bug report checklist](docs/FAQ.md#where-do-i-report-a-bug-or-request-an-operation).

## Project and license

LocallyCloud is a [Zento Studio Labs](https://zentostudio.com) project under the
[Apache License 2.0](LICENSE.md).

Copyright © 2026 Alfred Rodriguez G.
