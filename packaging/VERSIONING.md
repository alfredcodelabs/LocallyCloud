# Versioning and packages

The product version is chosen manually in `[workspace.package].version` in `Cargo.toml`. All workspace crates inherit that version. Debian and the Arch checkout package derive it automatically using `scripts/package-version.sh`.

We use three components, `MAJOR.MINOR.PATCH`, with no leading zeros. Prerelease channels use `-alpha.N`, `-beta.N`, or `-rc.N`, with N starting at 1. The `v` prefix is used only for Git tags.

Debian package versions retain `~` in their control metadata. GitHub Release
asset names replace `~` with `.`, so the release workflow renames affected files
before calculating `SHA256SUMS`. For example, the public first-beta download is
`locallycloud_0.1.0.beta.1-1_amd64.deb`, with internal version
`0.1.0~beta.1-1`. This filename change does not change package contents or version
ordering. Local build outputs and APT repository pool files retain `~`.

| Release | Cargo | Git tag | Debian, revision 1 | Arch, pkgrel 1 |
| --- | --- | --- | --- | --- |
| First beta | `0.1.0-beta.1` | `v0.1.0-beta.1` | `0.1.0~beta.1-1` | `0.1.0beta.1-1` |
| Release without a beta suffix | `0.1.0` | `v0.1.0` | `0.1.0-1` | `0.1.0-1` |
| Subsequent patch | `0.1.1` | `v0.1.1` | `0.1.1-1` | `0.1.1-1` |

`0.1.0.1` and `0.1.01.1` are rejected. A release without a beta suffix in `0.x` is still initial development; API stability is declared at `1.0.0`.

## Inspect and validate

```sh
bash scripts/package-version.sh product
bash scripts/package-version.sh tag
bash scripts/package-version.sh arch
bash scripts/package-version.sh debian
bash scripts/check-package-version.sh
```

For a new version, edit Cargo.toml and update Cargo.lock with
`cargo update --workspace --offline`. Commit both before following the
[release steps](#publish-a-release). The tag must match the committed version.

## Local release checks

Use cargo-audit 0.23.0, cargo-cyclonedx 0.5.10 and AWS CLI v2. These commands do not build the product:

```sh
bash scripts/check-dependencies.sh
bash scripts/generate-sbom.sh crates/server/Cargo.toml /path/to/locallycloud.cdx.json
python3 scripts/validate-upgrade.py --previous /path/to/previous/locallycloud --candidate target/release/locallycloud --work-dir /disk/new-upgrade-check
```

The upgrade probe uses private state: S3 versions, native DynamoDB, SQS and Logs
in two regions, plus global IAM. It restarts the candidate and records binary hashes,
startup time and memory in `report.json`; it does not certify OCI or other databases.
SBOMs describe Rust dependencies. Native-library coverage and VM/OCI checks remain separate.
Vulnerability findings block publication; review applicability before adding exceptions.

## 0.2.3 release

Tag `v0.2.3`. Package revision `1`.

- The desktop executable is smaller. `locallycloud down` waits for runtime shutdown
  before confirming. See [installation without sudo](../docs/SETUP.md#user-only-installation-without-sudo).
- Athena accepts REST-JSON and JSON 1.1 clients. It adds workgroup query history,
  Iceberg `INSERT ... VALUES` and structured commit conflicts.
- Firehose honors destination S3 prefix permissions in strict IAM.
- Step Functions authorizes DynamoDB queries against the selected index. EventBridge
  reports malformed event details per entry.
- CloudFront adds Amplify Hosting origins, managed cache policies and origin cache controls.

[Service limits](../docs/SERVICES.md) ·
[Back up state before upgrading](../docs/FAQ.md#will-my-resources-survive-a-restart).

## 0.2.2 release

Tag `v0.2.2`. Package revision `1`.

- Launch ECS hosts from the bundled AMI in SSM. EC2 preserves the root filesystem
  across stop and restart, and ECS supports draining and rolling deployments.
- Route through HTTPS ALB listeners backed by ACM certificate chains. CloudFront
  supports regional API Gateway and same-account ALB origins, including internal ALBs.
- Deploy versioned Lambda artifacts with SAM, inspect EventBridge DLQ errors,
  and install DuckDB on demand with `locallycloud runtime install duckdb`.
- Estimate ALB, NAT gateway, and public IPv4 costs in [Billing](../docs/FINOPS.md)
  and export usage to the AWS Pricing Calculator.

[Service limits](../docs/SERVICES.md) ·
[Back up state before upgrading](../docs/FAQ.md#will-my-resources-survive-a-restart).

## 0.2.1 release

Tag `v0.2.1`. Package revision `1`.

- ECS runs standalone tasks and replica services on registered EC2 capacity.
  Deploy supported `awsvpc` services with CloudFormation and an internal ALB,
  or run a standalone task with `bridge` networking.
- RDS can generate and store the PostgreSQL master password in Secrets Manager.
  Set `manage_master_user_password = true` in Terraform.
- [Billing](../docs/FINOPS.md) measures EventBridge, API Gateway, Secrets
  Manager, KMS, CloudWatch Logs, and Firehose using regional rates.
- Start with `locallycloud up` and stop from another terminal with
  `locallycloud down`.
- CloudFormation expands IAM, EventBridge, and EC2 resource support. CloudTrail
  records IAM writes, GuardDuty manages detectors, and WAF adds CloudFront
  control-plane support.

See [service coverage](../docs/SERVICES.md) and
[back up state before upgrading](../docs/FAQ.md#will-my-resources-survive-a-restart).

## 0.2.0 release

Tag `v0.2.0`. Package revision `1`.

- [DynamoDB Global Tables](../docs/SERVICES.md#dynamodb-global-tables) support a
  customer-managed KMS key and point-in-time recovery in each Region for native
  same-account MREC stacks.
- [CloudWatch Logs](../docs/SERVICES.md#cloudwatch-logs-destinations) can deliver to
  a logical destination in another account. [Firehose](../docs/SERVICES.md#firehose-destinations)
  adds destination KMS encryption and partition retries.
- API Gateway REST authorizers report distinct errors for configuration and
  execution failures. Secrets Manager maintains `ListSecrets` sort order across pages.

Follow the [state backup guidance](../docs/FAQ.md#will-my-resources-survive-a-restart)
before upgrading.

## 0.1.9 release

Proposed tag `v0.1.9`, packaging revision 1.

- [Amplify Hosting](../docs/SERVICES.md#amplify-hosting) and [Gen 3](../docs/SERVICES.md#amplify-gen-3) are available, including prebuilt Gen 3 SSR.
- [Athena](../docs/SERVICES.md#athena-and-duckdb) adds Iceberg v2 writes through DuckDB.
- The dashboard adds [Billing](../docs/FINOPS.md) and Amplify resource explorers.

[Back up state and keep the master key](../docs/FAQ.md#will-my-resources-survive-a-restart)
before upgrading. Check the [RDS data directory setting](../docs/SETUP.md#configuration)
if you use an explicit state database path. Complete the [release gates](#publish-a-release)
before tagging.

## 0.1.8 release

Proposed tag `v0.1.8`, packaging revision 1.

- EventBridge Global Endpoints and S3 Multi-Region Access Points add native
  control and data paths for supported operations. S3 also routes global
  bucket requests to their home region.
- CloudFormation adds SNS topic policies and extends updates for DynamoDB
  GlobalTable streams, CloudWatch Logs subscription filters and Firehose
  Extended S3 prefixes. Pipe creation and replacement preserve existing
  pipes when a name conflicts. See the [resource update matrix](../docs/SERVICES.md#resource-update-matrix).
- Athena reads supported Hive Parquet tables and can write Parquet to S3
  with `UNLOAD`. Configured DuckDB supports bounded CTE and window queries.
  See [Athena and DuckDB](../docs/SERVICES.md#athena-and-duckdb).
- Step Functions improves JSONata matching, execution history timestamps and
  CloudWatch SDK integrations. EventBridge, Route 53, DynamoDB Streams and
  load balancer listings improve filtering or pagination.
- Service settings are resolved during startup. Review the
  [configuration reference](../docs/SETUP.md#configuration) if you override
  service limits or timeouts.

Back up state and keep the original master key before upgrading. See
[state backup guidance](../docs/FAQ.md#will-my-resources-survive-a-restart)
and [service limits](../docs/SERVICES.md).

The local Arch x86_64 candidate passed Rust 1.95 formatting and Clippy, with
2,821 workspace tests passed and five ignored. The optimized binary passed the
upgrade from the published 0.1.7 package, rootless Lambda delivery to S3, and
restart. The extracted Arch package passed its startup check. Rust dependency
audits passed, with the existing `chrono` and `unsafe-libyaml` maintenance warnings.
Complete the release-diff security review, the final-commit CI matrix, and the
Ubuntu 24.04 or WSL 2 checks before tagging.

## 0.1.7 release

Proposed tag: `v0.1.7`; packaging revision: 1.

- [Multi-account workflows](../docs/SERVICES.md#multiple-accounts) add
  Organizations/SCPs, RAM subnet and Advanced SSM sharing, account-scoped secret
  filters, organization-shared Lambda layers and same-region EventBridge forwarding.
- [Athena](../docs/SERVICES.md#athena-and-duckdb) adds SQL execution parameters,
  scoped query history and client-token idempotency across restarts.
- CloudFormation supports native SSM parameters, Lambda layer permissions and
  DynamoDB deletion protection. Lambda validation/publishing/pagination, HTTP API
  authorizers, S3 Select/multipart boundaries and unsupported TLS-name errors improve.
- Debian CI caches dependencies and audit/license tools without removing release
  gates. A remote warm-cache speedup has not yet been measured.

Version 0.1.7 passed local Rust 1.95 formatting, workspace Clippy, build and 2,758
workspace tests (five ignored). Upgrade from the published v0.1.6 and a candidate
restart passed using private state. The version update changes only workspace
package versions; external dependencies and product Rust source are unchanged.
The release-diff whitebox review confirmed no high or critical issue. Dependency
and license checks passed, and the server SBOM was regenerated for 0.1.7.

Ubuntu 24.04 x86_64 (glibc 2.39, crun 1.14.1) passed real rootless Lambda → S3 and
restart as a regular user with the source-equivalent CI73 Debian artifact. That
artifact still reports 0.1.6; it does not certify installation of a 0.1.7 package.
CI73 passed both architectures before the version update. Require CI and the
packaging/install matrix on the final release commit before tagging.

Known limitations include Lambda UpdateFunctionCode DryRun error fidelity,
non-string EventBridge EventBusName fallback, remaining shared-VPC network
acceptance and unmeasured AWS error precedence. See the
[service scope](../docs/SERVICES.md). Back up state using the
[state backup guidance](../docs/FAQ.md#will-my-resources-survive-a-restart).

## 0.1.6 release

Proposed tag: `v0.1.6`; packaging revision: 1.

- API Gateway Lambda authorizers through CloudFormation, regional local invocation
  URLs and HTTP/HTTPS on one port; see [API Gateway](../docs/SERVICES.md#api-gateway-endpoints-and-custom-domains).
- Cross-account IAM/STS, KMS, secrets and API/Lambda integrations; native DynamoDB
  customer-managed keys and owned-key multi-account MREC global tables.
- [Lambda runtimes](../docs/LAMBDA.md) add Node.js 26 and Python 3.15; lifecycle
  events and provisioned SQS FIFO mappings extend event-source support.
- S3 bucket default storage classes and multipart part reads/events, Athena DuckDB
  workgroups and IAM workload identity management. Workload credential issuance
  remains unsupported.
- Debian MSRV Clippy fixes in IAM, EventBridge and Athena; CI reports lint and
  tests separately. Both dependency graphs pin `serde_json` 1.0.157 for
  RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

Local checks passed: 2,599 workspace tests (five pre-existing ignored), Rust 1.95
Clippy, dependency audits, the 0.1.5 upgrade probe and Ubuntu 24.04 OCI/restart checks.
Before tagging, require the full CI packaging/install matrix on the final commit
for both architectures. See [release gates](#publish-a-release).

## 0.1.5 release

Proposed tag: `v0.1.5`; packaging revision: 1. Publish after the candidate checks
and release gates below pass.

### SNS email subscriptions

- `email` and `email-json` subscriptions deliver through the SES provider: `capture`
  keeps messages locally, `resend` sends them. Confirmation emails link back to the
  local endpoint; set `sns.auto_confirm_email_subscriptions` to skip confirmation
  with `capture`. See [SNS email setup](../docs/SETUP.md#ses-configuration).
- New settings `sns.email_sender` and `sns.auto_confirm_email_subscriptions`, with
  their `LOCALLYCLOUD_SNS_*` environment variables. Both are optional.

### CloudFormation

- `AWS::SNS::Topic.Subscription` creates, adds and removes the topic's subscriptions.
- Lambda-backed custom resources complete when their helper posts to the `ResponseURL`
  host without a port, as `cfn-response` does.

### Strict IAM messages

Access-denied errors now use the AWS message format in every service that evaluates
strict IAM, including KMS key policies: the caller ARN, the action, the resource
and why it was denied. See [strict IAM](../docs/SERVICES.md#tool-compatibility).
Error codes and HTTP statuses are unchanged.

### Lambda

- `HOME` is unset in guests unless the function or its image defines it, as in AWS.
- Runtime packs on a different filesystem from the Lambda work directory are copied
  once per pack version instead of into every environment, which filled the disk
  under concurrent cold starts. See [runtime packs](../docs/LAMBDA.md#install-only-what-you-use).

### Known limitations

- SNS `Publish` accepts a `Subject` that AWS rejects (line breaks, control
  characters or 100 characters or more). Email subscribers do not receive such a
  message; the email is dropped without injecting headers.
- In strict IAM, unsigned `ConfirmSubscription` links return 403. Use
  `sns.auto_confirm_email_subscriptions` for email subscriptions in strict mode.

### Upgrading from v0.1.4

No migration is needed. Tests that match the old generic strict-mode denial text
must expect the AWS message. Back up state as described in the
[state backup guidance](../docs/FAQ.md#will-my-resources-survive-a-restart).

### Candidate verification

The Rust source at `95bbae3` plus the version update passed local formatting,
workspace Clippy and the full workspace suite: 2,488 tests passed, with four ignored.
The dependency check passed for both shipped Rust graphs, with the existing
maintenance warnings for `chrono` and `unsafe-libyaml`. The server SBOM was
regenerated; the ExtendDB worker graph is unchanged and its SBOM comes from CI.

The [private-state upgrade probe](#local-release-checks) passed from the published
0.1.4 package (SHA-256 `f92a1265…6fda`) to the candidate, including a restart.
Startup took 0.10 s and peak memory stayed near 50 MiB.

The locally tested binary's SHA-256 was
`92e996f2cb0de6ba1736ded616a71a560a2ab3d2be0f30fa610495c566afc8b5`.
Final package assets receive their own build hashes.

The security audit covered the diff from `v0.1.4`: the whitebox review of all 173
crate and slice steps, the dependency check above and strict-mode SDK checks of
unsigned SNS links, denial messages and log secrets. It found no vulnerability; its
two AWS-contract findings are the known limitations above. No threat model covers
this scope.

Pending before the tag: the VM/WSL install and Lambda/OCI checks on Ubuntu 24.04,
and the CI and packages workflow on the release commit.

## 0.1.4 release

Proposed tag: `v0.1.4`; packaging revision: 1. Publish after the candidate checks
and release gates below pass.

### Lambda container images

- `PackageType=Image` functions run images pushed to the local ECR, created and updated
  through the Lambda API. See [container image functions](../docs/LAMBDA.md#container-image-functions).
  CloudFormation, SAM and Terraform support for Image functions is not included yet.
- ECR stores layers as encrypted files beside the state database and streams layer
  uploads, so pushes are no longer limited to 64 MiB layers or the 128 MiB request limit.
  Pending uploads have [shared capacity and idle-session limits](../docs/SERVICES.md#ecr-authorization-and-upload-limits).
- `docker login`/`push`/`pull` work against `127.0.0.1:<port>` with default credentials
  in permissive mode: registry tokens no longer require an IAM access key there, and
  clients that send no TLS server name receive the endpoint certificate.

### CloudFormation

- `CancelUpdateStack`, `RollbackStack` and `ContinueUpdateRollback` with `ResourcesToSkip`.
- Change sets keep their execution outcome across later updates; executing one deletes the
  stack's other change sets, and stale change sets are `OBSOLETE`.
- Changing a create-only property replaces the resource for
  [supported types](../docs/SERVICES.md#resource-update-matrix),
  keeping the old one until the update succeeds. IAM roles update boundaries, tags,
  description and session duration in place.
- Unsupported request options now fail with `UnsupportedOperation` instead of being
  ignored. See [CloudFormation scope](../docs/SERVICES.md).

### Fixes

- WAFv2 control-plane operations are authorized in strict IAM, and Web ACLs, IP sets and
  associations survive restarts. `CreateWebACL` and `UpdateWebACL` accept omitted `Rules`.
- PartiQL authorization work is bounded per statement.
- A failed EventBridge commit rolls back instead of leaving the service unavailable.
- RDS returns a non-retryable `InvalidParameterCombination` when the PostgreSQL runtime is
  missing, so Terraform fails fast; `AutoMinorVersionUpgrade` is modeled.
- Firehose Iceberg buffering updates in place and supports wider schemas.

### Upgrading from v0.1.3

Follow the [state backup guidance](../docs/FAQ.md#will-my-resources-survive-a-restart)
before upgrading. Include ECR's new layer files with the database; existing registry
blobs remain readable.

### Candidate verification

The Rust source at `71e6768` passed local formatting, workspace Clippy on Rust
1.95.0 and 1.99.1, and the full workspace suite: 2,475 tests passed, with four ignored.
The SES retry and changed-credential checks also passed 20 repetitions each.
The canonical review found no remaining findings in the fixes. Dependency and license
checks passed for both shipped Rust graphs; their SBOMs remain valid because the
dependency graphs did not change. Maintenance warnings remain for `chrono` and
`unsafe-libyaml`.

The [private-state upgrade probe](#local-release-checks) passed from the published
0.1.3 package to the candidate, including a restart. In QEMU on Ubuntu 24.04
`x86_64` with glibc 2.39 and crun 1.14.1, SDK checks passed for Node.js 22 Lambda
ZIP functions writing S3, WAF requests without `Rules`, and PostgreSQL 18 in rootless
OCI with UUIDv7. Lambda execution, S3 data and SQL rows survived a server restart.

The locally tested binary's SHA-256 was
`97f51de0c36eae8827838a25eae3ab46dd58f00c0326d88dd0380dc23cf23052`.
Final package assets receive their own build hashes.

Base commit `b490cfb` passed the
[CI and packages workflow](https://github.com/alfredcodelabs/LocallyCloud/actions/runs/46057264718),
including both Debian architectures, the installation matrix, ExtendDB, Arch,
AppImages and release-bundle assembly. That run predates the final fixes. Run the
workflow on the final release commit before creating `v0.1.4`.

## 0.1.3 release

Proposed tag: `v0.1.3`; packaging revision: 1. Publish after the candidate checks
and release gates below pass.

### Service and reliability updates

- HTTP API `AWS_IAM` authorization and private REST API endpoints with VPC endpoint
  and resource-policy checks. See [API Gateway scope](../docs/SERVICES.md#api-gateway-endpoints-and-custom-domains).
- DynamoDB `LeadingKeys` conditions in strict IAM, malformed-input validation and
  bounded base-table Query ranges. Index queries and some reverse-query paths
  remain outside the optimized range-selection path.
- Durable SNS recipient acknowledgements and Lambda event-source lifecycle and
  checkpoint fixes. Crash-before-ack delivery can still replay.
- Reduced copying in API Gateway deployment selection and Firehose buffering,
  targeted Kinesis retention, and indexed SQS receipt operations.
- Expanded native Athena text queries, pending ACM requests, CloudTrail trails to
  S3 and Region Switch plan listing. See [service coverage and limits](../docs/SERVICES.md).

### SES email capture and delivery

- Native SES v2 identity management and Simple text/HTML sending, plus selected
  classic Query operations. Capture is the default; Resend delivery is opt-in.
- Encrypted, persistent messages with bounded delivery retries and stable provider
  idempotency keys. Send success acknowledges local acceptance, not inbox delivery.
- CloudFormation `AWS::SES::EmailIdentity` and Cognito `DEVELOPER` sign-up
  confirmation email through the same native dispatcher.

Identities start pending unless local verification simulation is explicitly enabled.
Raw MIME, attachments, templates, configuration sets and delivery-event parity
remain unsupported. See [SES coverage and examples](../docs/SES.md) and the
[configuration reference](../docs/SETUP.md#ses-configuration).

### Upgrading from v0.1.2

HTTPS is now the default. Update local AWS profiles and SDK endpoints and trust the
generated CA using the [HTTPS setup](../docs/SETUP.md#https-for-aws-clients).

Startup settings use one optional JSON file, then environment overrides. Unknown
fields, explicit nulls and invalid values stop startup. Configuration changes
require a restart. Supply bootstrap/root credentials and provider keys through
secret environment inputs, outside JSON. See the
[configuration reference](../docs/SETUP.md#configuration).

Strict IAM now checks more native operations and resource conditions, so workflows
that previously passed may need additional policy grants. Preserve a backup of
state and its original master key before upgrading, and review the
[persistence and migration limits](../docs/FAQ.md#will-my-resources-survive-a-restart).

### Candidate validation

Develop commit `0d865a6` passed the [CI and packages workflow](https://github.com/alfredcodelabs/LocallyCloud/actions/runs/44810374820),
including Debian builds/tests/lint and real ExtendDB checks on amd64 and arm64,
installation checks on Debian 13 and Ubuntu 24.04/26.04, Arch packaging and
component installation, both AppImages, dependency audit and release-bundle assembly.

That run precedes the 0.1.3 version update. Run CI again on the version commit
before creating its release tag.

Before publishing, complete the [local release checks](#local-release-checks),
security audit and VM/WSL checks,
then follow the publication gates below. A successful branch workflow does not
publish a release.

## 0.1.2 release

Tag: `v0.1.2`; packaging revision: 1. Adds AppImage packaging for x86_64 and
aarch64, release bundle checks on branches, and shared tag validation. Full CI,
security and VM/WSL release checks must pass before publication.

## 0.1.1 release

Tag: `v0.1.1`; packaging revision: 1. Includes CloudFormation lifecycle and Lambda
configuration fixes, Athena joins, KMS alias conditions and Catch-based DLQ detection.
See [service scope and limits](../docs/SERVICES.md). Publish after the workflow
gates below; preserve published tags. Update the [AUR recipe](#aur) after publication.

## 0.1.0 release

The release tag is `v0.1.0`, with packaging revision 1. It has no prerelease suffix and becomes the GitHub `latest` release only after the publishing workflow succeeds. Version `0.x` still permits API changes; this is not a declaration of `1.0` API stability.

Changes since beta.4 include:

- Official AWS Lambda runtime packs installed and updated explicitly through `locallycloud runtime`, without startup or invocation downloads.
- ExtendDB integration with durable global replication, Streams to Lambda, TTL, per-table KMS encryption, backups and native PITR history migration.
- Rootless OCI PostgreSQL packs for RDS and RDS Data API, supporting majors 16, 17 and 18 (default 18), with no required host PostgreSQL installation.
- Lambda-backed CloudFormation custom resource lifecycles, provisioning/cleanup fixes, API Gateway to Step Functions mappings, and Firehose/Iceberg routing.
- Dashboard architecture review and OWASP Threat Dragon import/export.

The functional candidate at `b780845` passed package installation and SDK/CLI smoke checks in QEMU on Debian 13 and Ubuntu 24.04/26.04, on both architectures: Lambda Node/Python/Go, S3/SQS, PostgreSQL 18 with UUIDv7, and SQL/S3 persistence after restart. Those checks do not replace CI or certify every service integration. Publishing still waits for the workflow gates below.

For current source-archive checksums and publication steps, see [AUR](#aur); do not invent checksums or use `SKIP`.

## Packaging revisions

If you fix only the package for an already published version, increment its revision: `pkgrel` for Arch and `LOCALLYCLOUD_DEBIAN_REVISION` for Debian. These revisions can evolve independently. Reset both to 1 for each new product version.

```sh
# Debian, revision 2 of the same product version:
LOCALLYCLOUD_DEBIAN_REVISION=2 bash packaging/debian/build-deb.sh /path/to/sqlite-autoconf-3540100.tar.gz
```

Keep revision 1 before the first publication.

## AUR

There are two Arch recipes. `packaging/arch/PKGBUILD` builds the local checkout and is what CI uses. `packaging/aur/PKGBUILD` is the AUR recipe: it downloads the release tag's source archive from GitHub, verifies its SHA-256, fetches crates and generates license notices in `prepare()`, builds offline with `--frozen`, runs the core library tests in `check()`, and installs the binary, license notices, man page, launcher, and icons.

After the release tag is published, on an Arch machine:

```sh
bash packaging/aur/update.sh            # tag derived from Cargo.toml, or pass one: v0.1.1
cd packaging/aur && makepkg --cleanbuild && namcap PKGBUILD ./*.pkg.tar.zst
```

`update.sh` sets `pkgver`, `_tag`, `pkgrel=1`, and `sha256sums` from the published archive and regenerates `.SRCINFO`. Copy `PKGBUILD` and `.SRCINFO` into the AUR Git repository (`ssh://aur@aur.archlinux.org/locallycloud.git`) and push them; the AUR account and its SSH key are configured separately from GitHub. For a packaging-only fix of the same release, increment `pkgrel` in both recipes and regenerate `.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO`.

Run the build and package inspection in a disposable Arch VM before submitting
the recipe. The recipe builds from the published source archive, independently
of the binary package produced by CI. Only the recipe and `.SRCINFO` belong in
the AUR repository; build artifacts do not.

The first-beta archive predates the Zstandard C-library notice correction. Its
AUR `prepare()` applies the same verified two-file BSD clarification used in
`packaging/licenses/about.toml` only for `v0.1.0-beta.1`. Later tags already
contain the correction. When updating `zstd-sys`, refresh both license
hashes and check that generated notices retain the bindings and bundled-library
copyrights. The license helper rejects missing bundled Zstandard notices.

## APT repository

GitHub Release `.deb` files can be installed directly with `apt install ./file.deb`.
For `apt install locallycloud` and updates from a configured source, use
[the signed repository builder](apt/README.md). It validates the two release
packages and creates a `beta` suite for amd64 and arm64, with signed metadata and
a public keyring. Publication still needs an HTTPS host and a maintainer-owned
signing key. Preparing the files does not register the package with Debian or
Ubuntu's official repositories.

References: [SemVer](https://semver.org/), [Debian](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version), [Arch](https://man.archlinux.org/man/PKGBUILD.5.en).

## GitHub Actions

[CI and packages](../.github/workflows/packages.yml) runs on pull requests, pushes
to `main`, `master`, `develop`, and `stage`, and `v*` tags. Manual runs check a
branch without publishing.

All runs validate versions, run formatting, workspace tests and Clippy, and check
the real ExtendDB worker and architecture review UI/MCP. Debian packages are built
natively in Debian 13 with static SQLite and a computed glibc dependency. Arch
uses its repository toolchain and SQLite. See [platform coverage](../docs/PLATFORMS.md#support-levels)
for the installation matrix; containers do not cover the required VM/WSL compute checks.

Branches also assemble `release-bundle`: packages, component metadata, Rust SBOMs
and verified `SHA256SUMS`. Only attestation and publication require a tag.

### Check a proposed tag

```sh
bash scripts/check-release-version.sh vX.Y.Z
```

Replace `vX.Y.Z` with the intended tag. The check rejects a mismatch with Cargo.toml.
Without an argument, it checks release tags already pointing at the current commit;
CI runs this check on branches and tags.

A green branch cannot validate a tag chosen later. To check one before pushing it,
run the workflow manually with `release_tag=vX.Y.Z`. The version job summary also
shows the tag derived from Cargo.toml.

### Build an AppImage

On the matching architecture, pass a `.deb` produced by
[build-deb.sh](debian/build-deb.sh):

```sh
bash packaging/appimage/build-appimage.sh target/debian-package/dist/locallycloud_VERSION_ARCH.deb
```

Replace `VERSION` with the Debian package version and `ARCH` with `amd64` or
`arm64`. Output goes to `target/appimage/<architecture>/dist/`.

The [builder](appimage/build-appimage.sh) reuses the Debian binary, SQLite and
license notices. It verifies pinned appimagetool and runtime downloads with
SHA-256. CI is configured to build native x86_64 and aarch64 images and check
`--version` without FUSE. This checks packaging and CLI execution; server health,
compute and AWS behavior need separate tests.
See [AppImage requirements and usage](../docs/SETUP.md#appimage-without-installation).

The [0.1.4 candidate verification](#candidate-verification) records the baseline
package CI and local upgrade and VM/OCI checks.

### Publish a release

1. Commit and push the version and Cargo.lock changes.
2. Complete the [local release checks](#local-release-checks), the security audit
   required by `AGENTS.md`, and the VM/WSL checks. Wait for CI to pass.
3. Derive the tag from Cargo.toml and push it:

   ```sh
   bash scripts/check-package-version.sh
   release_tag="$(bash scripts/package-version.sh tag)"
   bash scripts/check-release-version.sh "$release_tag"
   git tag -a "$release_tag" -m "LocallyCloud $release_tag"
   git push origin "$release_tag"
   ```

The tag run publishes after all checks pass. Alpha/beta/rc tags become prereleases
and keep the existing `latest`; tags without a suffix become normal releases.
Prerelease downloads use `/releases` or the specific tag, not `/releases/latest`.

Release assets include `.deb`, `.pkg.tar.zst`, both `.AppImage` architectures,
ExtendDB workers and notices, `components.json`, Rust SBOMs, `SHA256SUMS` and
`provenance.sigstore.json`. The workflow uses `GITHUB_TOKEN`; only the publishing
job has write access. No personal token or additional secrets are needed.
Actions must be enabled. APT and AUR publication remain separate steps.

If a tag fails version validation, fix Cargo.toml and Cargo.lock in a new release
commit and use a matching, unused tag. Rerunning the old tag uses the old commit.
Preserve published tags and packages. Publication refuses to replace an existing release.

### Repair the first beta checksum manifest

The first beta's checksum manifest used `~` where GitHub published `.`. Run
**Repair release checksums** with tag `v0.1.0-beta.1` to verify the assets and
replace only `SHA256SUMS`. Keep the tag and packages unchanged.

The [repair workflow](../.github/workflows/release-checksums.yml) must be on the
repository's default branch to appear in Actions; see [manual workflow instructions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

Documentation: [official checkout action](https://github.com/actions/checkout), [artifacts](https://github.com/actions/upload-artifact), [creating releases with GitHub CLI](https://cli.github.com/manual/gh_release_create).
