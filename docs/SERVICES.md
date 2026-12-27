# Available services

[Setup](SETUP.md) · [AWS tools](#tool-compatibility) · [Multi-account](#multiple-accounts) · [Persistence](#persistence-and-limits)

LocallyCloud serves these AWS APIs on one endpoint. Check
`/_locallycloud/status` for native handlers and services that use the optional
fallback backend. Without a healthy fallback, proxied services return a
protocol-shaped `UnsupportedOperation` error.

| Area | Services and APIs |
| --- | --- |
| 📦 Storage and messaging | S3, DynamoDB, DynamoDB Streams, SQS, SNS, SES |
| ⚡ Compute and containers | Lambda, EC2/VPC, ECS (Fargate and EC2), ECR |
| 🌐 Networking and delivery | API Gateway REST and v2, Elastic Load Balancing v2, Route 53, CloudFront |
| Web applications | [Amplify Hosting](#amplify-hosting), [Amplify Gen 3](#amplify-gen-3) |
| 🔀 Events and workflows | EventBridge Events, Scheduler, Pipes, and Schemas; Step Functions |
| 🌊 Streaming and data | Kinesis Data Streams, Data Firehose, Glue, Athena, RDS, RDS Data API |
| 🔐 Identity and security | IAM, STS, KMS, Systems Manager, Secrets Manager, Cognito User Pools, Certificate Manager, WAF v2, GuardDuty |
| 🔎 Infrastructure and observability | CloudFormation, Organizations, Resource Access Manager (RAM), CloudWatch Logs and Metrics, CloudTrail, X-Ray, AppConfig applications, OAM sink and link management |
| Cost estimates | [Billing](FINOPS.md), selected Cost Explorer and Pricing Calculator reads |
| 🔄 Recovery | ARC configuration and routing controls, manual Region Switch |

## Tool compatibility

| Tool | Tested scope |
| --- | --- |
| AWS CLI and SDKs | Native operations through standard AWS protocols. |
| Terraform AWS provider 6.x | Apply, plan, restart and destroy for supported serverless, data and ECS workflows. |
| Serverless Framework | Selected workflows through `serverless-localstack`. |
| AWS SAM CLI 1.175.0 | ZIP and prebuilt ECR deployments, updates and cleanup. For image functions, see the [SAM setup](LAMBDA.md#container-image-functions). |

SAM supports inline ZIP source, S3-packaged `CodeUri`, literal `PackageType: Image`, and supported
`Globals.Function` defaults. Keep `Globals.HttpApi` empty or omit it. Compatibility
includes selected `LOCALSTACK_*` aliases and `/_localstack/health`.

AppConfig supports application management and tags. Configuration deployment and
retrieval are outside its native coverage. OAM manages sinks, sink policies and
links. Cross-account links require verified IAM credentials. Telemetry sharing
requires a separate integration.

IAM defaults to permissive mode. Use [strict IAM credentials](SETUP.md#strict-iam-credentials)
to test supported identity policies, resource policies, permissions boundaries, SCPs
and service roles. Keep these boundaries in mind.

- Native KMS supports scoped `Decrypt` grants for same-account IAM users and roles,
  with exact or subset encryption-context constraints. Key policies still apply.
- STS enforces role trust, supported conditions, session duration and role chaining.
  Managed session-policy ARNs and MFA verification are unsupported. Strict mode
  refuses credential-issuing operations that require verifying OIDC or SAML assertions.
- SCPs restrict member-account access in strict mode. The management account and
  verified service-linked roles are exempt.
- DynamoDB supplies `dynamodb:LeadingKeys` where the operation has partition keys.
  Supported SSM, Step Functions, IAM and KMS tag or alias conditions use the
  resource's current metadata. Unsupported IAM operators are rejected.
- Lambda resource-policy grants are scoped to the requested function, version or
  alias. Apply tags to the unqualified function. Version deletion and qualified
  tag operations have explicit limits.
- Strict-mode denials explain the applicable policy when supported. EC2 returns
  `UnauthorizedOperation` without the encoded AWS authorization message.

### Multiple accounts

Use one instance and state database for shared, product and payments accounts.
Each account can use any valid twelve-digit ID; examples are not a fixed account list.
Credentials identify the caller's account; the server's default account does not
override it. Enable `LOCALLYCLOUD_IAM_ENFORCEMENT=strict` to enforce policies.

Stop the server, then provision each account with its own credential pair, keeping
the same `LOCALLYCLOUD_STATE_DB` and `LOCALLYCLOUD_KMS_MASTER_KEY`:

```sh
LOCALLYCLOUD_ACCOUNT_ID=111111111111 \
LOCALLYCLOUD_BOOTSTRAP_ACCESS_KEY_ID="$SHARED_ACCESS_KEY_ID" \
LOCALLYCLOUD_BOOTSTRAP_SECRET_ACCESS_KEY="$SHARED_SECRET_ACCESS_KEY" \
locallycloud account bootstrap
```

Repeat for product and payments with different account IDs and keys, following the
[credential format](SETUP.md#strict-iam-credentials). Start the server with shared's
account ID and bootstrap credentials. Configure one AWS profile or IaC provider
alias per account, all using the same endpoint. Each stack manages its own account.

| Access pattern | Required grants |
| --- | --- |
| Assume a role in another account | Caller identity permits `sts:AssumeRole`; target role trusts the caller. |
| Read another account's S3 object or secret | Caller identity and resource policy allow access; SSE-KMS also requires key permissions. |
| Use a shared KMS key | Caller identity and key policy allow the supported operation. |
| Publish to another account's EventBridge bus | Caller identity and the destination bus policy allow `events:PutEvents`. |
| Attach another account's Lambda layer version | Caller identity and the version policy allow `lambda:GetLayerVersion`, including a supported organization grant. |
| Read an Advanced SSM parameter | Caller identity and the owner's parameter policy or active RAM grant allow the read. |
| Use a shared subnet | A supported RAM subnet association grants discovery and new allocation; resources remain participant-owned. |
| Shared API Gateway invokes a product/payments Lambda | Target function permits `apigateway.amazonaws.com`, with the shared API's `SourceArn` and `SourceAccount`. |

Use full ARNs for shared keys, secrets and Lambda functions; short names stay in
the caller's account. Explicit denies override allows. Account-scoped credentials
select the resource owner independently of `LOCALLYCLOUD_ACCOUNT_ID`.
See the service boundaries below.

Native DynamoDB multi-account MREC global tables use a local replica in each
account and Region, with table resource-policy grants for replication. Each member
needs a distinct account and Region. This path supports AWS-owned keys only;
customer-managed encryption and direct reads by a foreign table ARN are unsupported.

### Shared SSM parameters

Advanced `String` and `StringList` parameters support direct resource-policy reads
and RAM sharing. Use the full parameter ARN with `GetParameter` or `GetParameters`.
`PutResourcePolicy`, `GetResourcePolicies` and `DeleteResourcePolicy` manage owner
grants; hash checks protect policy updates. Caller IAM, explicit owner denies and
applicable SCPs still apply. A RAM grant is bound to the current parameter
incarnation, so deleting and recreating a name does not restore the old grant.

`DescribeParameters` with `Shared=true` discovers parameters with an active RAM
association. A policy-only share must be promoted through RAM before it appears
there. Account and organization sharing, invitation acceptance and revocation use
the native RAM/Organizations services.

Advanced `SecureString`, `Intelligent-Tiering` and historical parameter-version
reads remain unsupported. Standard parameters cannot be shared through this path;
use a role in the owner's account for ordinary Standard-parameter access.

### Secrets Manager shared reads and filters

Cross-account reads use a full secret ARN and compose caller IAM, the secret's
resource policy and KMS permissions. `BatchGetSecretValue` checks its own
account-level permission and applies the read gates to each explicit selector,
returning per-secret failures. Explicit batches accept up to twenty secrets.

`ListSecrets` and filtered `BatchGetSecretValue` search the caller's account and
region; filters do not discover foreign secrets. Supported metadata filters include
name, description, tag keys/values and `all`, with negation and pagination. Filtered
batches also require `ListSecrets`. Native records have no owning-service or
replication-region metadata, so positive `owning-service` and `primary-region`
filters match nothing. `ListSecrets` does not support `SortBy=last-accessed-date`.
Rotation and replication retain their separate limits;
filter support does not implement those workflows.

### Shared Lambda layer versions

Layer policies grant `lambda:GetLayerVersion` for one version to an account or,
with `Principal="*"` and `OrganizationId`, to verified organization members.
Caller IAM and applicable SCPs still apply. Full version ARNs select the owner;
same-name local layers do not replace foreign bytes. `Content.Location` is a
short-lived bearer download link; handle it like a credential. See
[layer usage and revocation](LAMBDA.md#shared-layers).

CloudFormation supports `AWS::Lambda::LayerVersion` and
`AWS::Lambda::LayerVersionPermission`, including organization permissions,
replacement, rollback and retained versions. Function
`AddPermission.PrincipalOrgID` remains unsupported; it is not interchangeable
with layer permissions' supported `OrganizationId`.

### EventBridge authorization

In strict mode, EventBridge applies supported event-bus policies to `PutEvents`.
Caller-published sources beginning with `aws.` fail per entry; the verified native
S3 producer can publish its own bucket events. `PutPartnerEvents` is explicitly
unsupported in strict mode because partner event-source ownership is not modeled.
Use a full supported policy document for `PutPermission`; its abbreviated
`Condition` form is unsupported rather than ignored.

A full bus ARN supports direct cross-account `PutEvents`. Rules can forward to a
bus in another account in the same region, using a sending role and the receiver's
policy. Receiver storage and rule selection use the destination scope; the event's
original account and envelope are retained. A forwarded event cannot reach a third
bus. Permission changes do not revive a delivery after terminal retry/DLQ handling.
Cross-region rule forwarding and bus-target input transformations remain unsupported;
cross-account bus targets require a role and reject transformations. A non-string
`EventBusName` still falls back to the default bus; use a string selector.

API destinations do not follow redirects, including OAuth token endpoint redirects.
Destination requests time out after five seconds. Delivery retries `401`, `407`,
`409`, `429` and `5xx`; other `3xx` and `4xx` responses are terminal.

### EventBridge global endpoints

The [AWS global endpoint contract](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-global-endpoints.html)
uses paired buses, health checks and managed replication rules.

`CreateEndpoint`, `DescribeEndpoint`, `UpdateEndpoint`, `ListEndpoints` and
`DeleteEndpoint` manage persisted Classic endpoints. Both buses must exist in the
same account, have the same name, and belong to the primary and secondary Regions.
`PutEvents.EndpointId` selects the endpoint; an unknown ID fails without publishing
to the default bus. Strict IAM authorizes the selected destination and requires
`iam:PassRole` when assigning the replication role.

Native failover reads a Route 53 `RECOVERY_CONTROL` health check backed by an ARC
routing control. Changes take effect on the next request, without AWS propagation
latency. Replication uses the durable event outbox and the configured role; both
Regions receive the original event ID, Region and endpoint ARN. This does not add
arbitrary cross-region rule targets or `event-busv2` support. Managed rules in each
configured bus replicate custom events, including those published directly to a
regional bus. `ListRules`, `DescribeRule` and `ListTargetsByRule` expose the same
rules used by delivery. The replication role receives the generated source rule
ARN in its trust context. Manage these rules through the endpoint that owns them.

Endpoint metadata, ARC topology and routing-control states, and Route 53 health
checks survive restart with the same state database. If the health check is
unavailable, publication through the endpoint fails. Native endpoint inventory
is capped at 1,000 per account as a local safeguard.

### S3 global endpoints and MRAP

`CreateBucket` honors `LocationConstraint`. Bucket responses include
`x-amz-bucket-region`; wrong-region requests to `s3.amazonaws.com` in path style or
a regional AWS hostname return `301 PermanentRedirect` before mutation. The legacy
virtual hostname models stable routing. DNS propagation delays, temporary `307`
redirects and region-launch-specific legacy DNS restrictions are not simulated.
A custom emulator endpoint continues to reach buckets through one address.

S3 lifecycle rules support size filters. Storage transitions update metadata
only. Replication requires same-account, versioned buckets using SSE-S3.
Existing objects are excluded from replication.

[S3 Control](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_CreateMultiRegionAccessPoint.html)
supports Multi-Region Access Point create/get/list/delete, operation
status, policy get/put/status, and active/passive routes. MRAP records, operation
tokens and routes survive restart. Async status reflects the committed result,
including failed operations. A repeated client token returns its original operation;
reusing it with different parameters fails. Native safeguards retain at most 100
points and 10,000 operation records per account; capacity rejection uses `SlowDown`.

The standard `{alias}.accesspoint.s3-global.amazonaws.com` hostname routes object
operations to the first active Region in lexical order. Routing does not replicate
objects. Native MRAP creation currently requires buckets owned by the same account.
MRAP CopyObject and bucket configuration through the access point are unsupported.
In strict mode, MRAP and selected-bucket policies both apply; caller identity is
retained for KMS. Conditional wildcard public policies, `NotPrincipal` allow
grants and `NotResource` are explicitly unsupported by the native policy classifier.

EventBridge global endpoints and MRAP accept header-based SigV4a, including signed
region sets and session credentials. SigV4a presigned URLs remain unsupported.
Automatic TLS covers existing native global endpoint names, `s3.amazonaws.com`,
existing legacy virtual bucket names, and S3 Control's account-prefixed `localhost`.
Configure the client's DNS or a local CONNECT proxy to route the standard global
hostnames to the emulator, and trust its [local CA](SETUP.md). AWS SDK endpoint
overrides do not replace MRAP's global hostname. No system DNS or trust-store
changes are automatic.

CloudFormation supports `AWS::Events::Endpoint`, `AWS::S3::MultiRegionAccessPoint`
and `AWS::S3::MultiRegionAccessPointPolicy`. MRAP `Ref` returns its name and
`GetAtt Alias` returns the data-plane alias; EventBridge `GetAtt EndpointId`
returns the ID for `PutEvents`. Deleting an MRAP policy restores an owner-account
policy, following the resource's AWS deletion contract. The policy resource exposes
`GetAtt PolicyStatus.IsPublic` from the committed native policy status.

### Step Functions execution and SDK integrations

`GetExecutionHistory` returns event timestamps in epoch seconds, including
fractional seconds. When JSONata `$match` finds no match, it yields an empty
sequence. `$exists` returns `false` and `$count` returns `0` for that result.

`aws-sdk:cloudwatch:putMetricData` and `aws-sdk:cloudwatchlogs:putLogEvents`
use native Monitoring and Logs with the execution role's permissions. Logs groups
and streams must already exist. Other actions in these two SDK integrations
remain unsupported.

### ECR authorization and upload limits

`BatchDeleteImage` removes requested tags or digests and persists the change.
Deleting the last tag removes the manifest; shared tags and layers remain usable.
Uploaded blob storage is retained until repository cleanup.

ECR registry tokens retain their issuing identity. Registry operations recheck
repository permissions, identity denies, boundaries and session limits. Repository
policy APIs support the shared policy evaluator. As a conservative limitation, a
token is denied once its issuing STS session expires or its credential can no
longer be resolved, even before the token's advertised twelve-hour expiration.
Aborting a registry upload has no mapped IAM operation and is unsupported in strict
mode. These limits prevent a token from bypassing permissions.

Each layer is limited to 52,000 MiB. Pending uploads also share local safeguards of
64 GiB of layer content and 256 sessions across all accounts, regions and repositories,
with at most 32 sessions per repository. Completed blobs do not count toward this
pending-upload budget.

Starting or continuing an upload reclaims idle sessions; stalled request bodies use
the same inactivity deadline. The default is one hour; set `ecr.upload_idle_timeout_secs`
or its environment override in [setup](SETUP.md#configuration). Capacity rejections return registry
`429 TOOMANYREQUESTS` and roll back that request's bytes. Retry after other uploads
finish or expired sessions are reclaimed.

### WAF v2

Supported control-plane operations enforce strict IAM. IP sets, web ACLs and their
API Gateway stage associations survive restarts.

`Rules` is optional on `CreateWebACL` and `UpdateWebACL`. An update replaces the rule
list; omitting `Rules` clears it.

### CloudFormation

Use CloudFormation to deploy supported native resources. Install the matching
Lambda runtime before deploying a Lambda-backed custom resource. Inline Node.js
or Python must use an `index.<export>` handler. The 4 MiB source and ZIP limit
applies, and `cfn-response` must be included if used.

A stack's `RoleARN` applies across its lifecycle. To assign it, grant
`iam:PassRole` and trust `cloudformation.amazonaws.com`. Scope permissions on
existing stacks because an operator can reuse the assigned role.

Rollback keeps previous resources until replacements succeed, and a Pipe name
conflict preserves the existing Pipe. Use `ContinueUpdateRollback` after
`UPDATE_ROLLBACK_FAILED`. Only failed rollback resources can be skipped.

#### DynamoDB Global Tables

Native same-account MREC stacks support a customer-managed KMS key and PITR in
each Region. Replication retains pending writes while a replica key is
inaccessible. Replica key replacement and timed disassociation are unsupported.

Change stream settings while the table has one replica. Enable the stream before
adding replicas; remove the other replicas before disabling it. Disable TTL
before changing an active TTL attribute.

#### CloudWatch Logs destinations

Direct subscription filters support Lambda, Kinesis and Firehose in the same
account and Region. For cross-account delivery, create a logical destination in
the same Region with a delivery role for its Kinesis or Firehose stream, then
grant the sender access through the destination policy. Transformed logs,
destination tags and organization policy migration are unsupported.

#### Resource update matrix

Changing a create-only property replaces supported resources. Examples include
queue names, IAM role paths and Pipe sources. Keep the old resource with
`UpdateReplacePolicy: Retain`. A replacement with an unchanged explicit name
can fail.

| Resource | Update boundary |
| --- | --- |
| DynamoDB table | Disable deletion protection before deleting its stack. |
| S3 bucket | Set Object Lock at creation. `DefaultEventHold` is unsupported. |
| SSM parameter | Renaming replaces it. `SecureString`, nonempty `AllowedPattern`, parameter policies and non-`text` data types are unsupported. |
| Firehose stream | See [in-place destination changes](#firehose-destinations). |
| Glue table and Kinesis stream | Iceberg metadata changes and Kinesis resharding are unsupported. |
| Route 53 health check, ECS and ELBv2 | Health check configuration changes and ECS or ELBv2 replacements are unsupported. |

#### CloudFormation limits

- Nested stacks, drift detection, imports, StackSets, registry and Hooks, and
  generated templates return `UnsupportedOperation`.
- Stack timeouts, notification ARNs and rollback triggers are unsupported.
  Lifecycle tokens prevent repetition of supported stack requests. Change-set
  `ClientToken` is unsupported.
- Inline create and update templates are limited to 51,200 bytes.
  `GetTemplateSummary` accepts up to 251,904 bytes. Local nesting and condition
  evaluation stop at depth 128.
- Template parameter resolution supports basic types and same-Region SSM
  `String` values. Use the full ARN for a shared parameter.
- CloudWatch anomaly alarms use a local historical band. Managed seasonal models
  and anomaly detector APIs are unsupported.

### Firehose destinations

Extended S3 supports dynamic partitioning for Direct PUT JSON records. Install
[jq](SETUP.md#optional-runtime-dependencies) for metadata extraction. Set the
partition retry duration at creation. Partitions that exhaust it use the error prefix.

Extended S3 accepts a destination KMS key and CloudWatch delivery logging at
creation. Timestamp expressions in `Prefix` work with or without partitioning.

CloudFormation and `UpdateDestination` support in-place changes to Iceberg
`BufferingHints` and Extended S3 `Prefix`. Use an explicit, nonempty Extended
S3 prefix of up to 512 bytes. Other Extended S3 update fields return
`UnsupportedOperation` in the native API. Updates preserve the stream ARN,
omitted settings and buffered records. An Extended S3 batch already claimed
for delivery keeps its original S3 key on retry, including after a restart.

### Firehose Iceberg schemas

The local Iceberg writer accepts 1–1,000 flat columns. Empty or wider schemas fail
`CreateDeliveryStream` with `InvalidArgumentException`; the message includes the
supported range and actual column count. This is a local safety bound, not an AWS quota.

### Athena and DuckDB

The built-in reader supports constant SELECTs and single-table projection, `SELECT *`,
filters, `COUNT` and exact integer `SUM`. Glue text tables support flat JSONL,
LazySimpleSerDe with a single-byte delimiter, and OpenCSVSerde with default
separators and quoting. Text columns support string, integer, bigint and Boolean;
nested values and other types fail explicitly. Scans are limited to 64 MiB,
100,000 result rows and four million cells.

Nonpartitioned Glue Hive tables with `ParquetHiveSerDe` and
`MapredParquetInputFormat` use the native Parquet reader. Supported scalar types
are the text column types above, plus date, timestamp, float, double and
`decimal(18,2)`. Hidden files and directories are skipped. Hive partitions and
nested columns remain unsupported.

An explicitly configured DuckDB adds bounded joins, subqueries, nonrecursive CTEs,
`row_number() OVER (PARTITION BY ... ORDER BY ...)`, `IN`, `GROUP BY`, `HAVING`
and `ORDER BY` over authorized Glue text/Parquet tables and Iceberg snapshots.
Recursive CTEs, UNION, other window functions and table functions remain
unsupported; scalar functions and result types are restricted. Queries are
limited to one statement and 256 KiB, with bounded scans, results and execution time.

DuckDB supports Iceberg v2 reads and writes. Writes require an unsorted table
with no partition or one identity partition on a date or string column. Row
updates and deletes require the current partition layout.

Use `UNLOAD` to export a query to an empty prefix in an existing S3 bucket:

```sql
UNLOAD (SELECT * FROM sample_table)
TO 's3://example-bucket/export/'
WITH (format = 'PARQUET', compression = 'SNAPPY')
```

Native UNLOAD writes one nonpartitioned Parquet file through the authorized S3
path. The supported output format is `PARQUET` with SNAPPY or the default GZIP.
Input values and encoded output each have a 64 MiB local limit. CTEs inside UNLOAD
require DuckDB.

`GetQueryExecution.Statistics.DataManifestLocation` identifies the S3 manifest for
customer-managed query results. Use `GetQueryResults` with `QueryResultType=DATA_MANIFEST`;
`DATA_ROWS` for UNLOAD is not implemented. Managed workgroups retain their manifests
in query history. Query and manifest idempotency survive restart. A failure after
a data file was written can leave an orphaned object, as on AWS.

`ExecutionParameters` bind SQL constants to supported placeholders; expressions,
named parameters and mixed positional/numbered placeholders fail explicitly.
Numbered placeholders require DuckDB. `QueryString` is limited to 256 KiB of UTF-8,
and expanded parameter SQL to a separate native 1 MiB budget.

Query history, result metadata and client-token idempotency are encrypted and
scoped by account and region. Completed query reads survive restart; an interrupted
active query is restored as failed rather than silently rerun. Reusing a client
token with a different request fails. Result pagination validates its limits and
cursor scope. These controls do not imply the full Athena SQL or history API.

See [DuckDB preparation](SETUP.md#duckdb).

### RDS managed passwords

Create a PostgreSQL instance with `ManageMasterUserPassword=true` (Terraform
`manage_master_user_password`). Read `MasterUserSecret.SecretArn` from RDS and
retrieve the credentials from Secrets Manager. Deleting the instance also deletes
its secret. This uses the default Secrets Manager KMS key. Password rotation,
customer-managed keys, and switching password management on existing instances
are unsupported. See [RDS password management](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html).

### ACM certificate requests

`RequestCertificate` stores a scoped, encrypted public certificate request. DNS
requests return CNAME validation records; email requests return validation metadata.
Requests stay `PENDING_VALIDATION`: no validation email, DNS verification or
certificate issuance runs. A pending certificate cannot supply TLS material to
API Gateway or a load balancer. Idempotency tokens survive restarts and apply for
one hour within the account and region. Imported certificates keep their existing
TLS behavior.

### CloudTrail trails

Trail creation, configuration, tags, management selectors and logging state persist.
A logging trail delivers gzip JSON records to native S3 under
`AWSLogs/<account>/CloudTrail/<region>/<date>/`. With strict IAM, grant the CloudTrail
service `s3:GetBucketAcl` and `s3:PutObject`, including `aws:SourceArn`,
`aws:SourceAccount` and `s3:x-amz-acl = bucket-owner-full-control`. Creation checks
permissions without writing an object.

Capture currently covers SQS `CreateQueue`, `DeleteQueue`, `SetQueueAttributes`,
`AddPermission` and `RemovePermission`. Event parameters and full caller identity
are not captured. Delivery uses a bounded in-memory queue without a durable event
journal or retries. Undelivered events can be lost on overflow, delivery failure or
shutdown; inspect `LatestDeliveryError`. `LatestDeliveryTime` advances only after a
successful S3 write. Event history remains in memory. Data events, organization
trails, digest validation, SNS and CloudWatch Logs delivery are unsupported.

### ARC Region Switch plans

The two-region routing-control subset supports `ListPlans` with account-scoped
pagination. Plans, execution results and client-token replay persist across restarts.
Plan ARNs are global; listing does not filter them by the request region. Execution
still requires an existing IAM role and the supported ARC permissions, and turns
the destination On before turning the origin Off. ARC clusters, control panels,
routing controls and safety rules persist together with routing-control states,
so restored plans can use their original controls. Route 53 health checks also
persist; hosted zones and DNS records currently remain process-local.

### API Gateway endpoints and custom domains

Use the dashboard's stage link, or these local URL formats:

| API | URL |
| --- | --- |
| REST | `https://aws.localhost:4566/restapis/<api-id>/<stage>/_user_request_/<path>` |
| HTTP | `https://aws.localhost:4566/execute-api/<api-id>/<stage>/<path>`; use literal `$default` for the default stage |

`ApiEndpoint` returns local URLs such as
`http://<api-id>.execute-api.us-east-1.amazonaws.localhost:4566`.
API IDs resolve in their owning account and region.
For host-side clients that connect to the emulator by IP and override `Host`, use
`<api-id>.execute-api.<region>.amazonaws.localhost` or `<api-id>.execute-api.localhost`.
Node.js can also use that header as the TLS server name. Public AWS names such as
`<api-id>.execute-api.us-east-1.amazonaws.com` are not local TLS endpoints; trusting
the emulator's CA does not make those names supported.
HTTP proxy integrations preserve the backend's status, headers and body, including
redirect responses; API Gateway does not fetch the redirect target. HTTP integrations
generate `Content-Length` from the final outbound body, including mapped REST payloads.
API Gateway HTTP/HTTP_PROXY integrations apply the destination policy described in
[Setup](SETUP.md#configuration), in both IAM modes. Buffered HTTP integration responses
are limited to 10 MiB, including responses without Content-Length. Oversized or
unreadable responses currently use the generic integration failure (500); the exact
AWS status for an oversized backend response remains unverified. Body-read timeouts
return 504. Response streaming is not implemented.

REST HTTP integrations omit the caller's `Authorization` header when it carries a
SigV4 signature or the REST method uses `AWS_IAM`; other authorization schemes
remain available to the configured backend. This rule does not change HTTP API
or Lambda integration headers.
REST methods, HTTP API routes and WebSocket `$connect` support `AWS_IAM`.
SigV4 HMAC signatures and IAM permissions are enforced in both emulator modes.
Presigned requests validate the original URI, headers, body and expiration.
Authorization composes the deployed
REST resource policy with supported identity policies, boundaries and session
policies. Lambda events and mapping templates receive the authenticated IAM/STS
identity, including the exact assumed-role session ARN. Cross-account REST IAM
invocation requires both identity and API resource-policy grants. HTTP APIs use
identity policies without REST resource policies.

REST authorizer failures distinguish an invocation permission or configuration
error (`AUTHORIZER_CONFIGURATION_ERROR`) from an execution failure
(`AUTHORIZER_FAILURE`). Deploy the stage after changing its authorizer settings.
HTTP `$default` routes use `api-id/stage/$default` for IAM; named routes use the
actual HTTP method and request path. Lambda payload 2.0 receives the verified caller
in `requestContext.authorizer.iam`; payload 1.0 uses `requestContext.identity`.
A protected `$default` route also authorizes OPTIONS requests. Add an unauthenticated
`OPTIONS /{proxy+}` route to permit CORS preflight requests.
In strict IAM mode, REST API resource policies restrict invocation using the
policy captured by the stage's deployment. Deploy again after editing a policy.
Methods with `NONE` authorization require an explicit resource-policy allow when
a policy is present; IAM credentials do not authenticate these methods. Explicit
resource-policy denies run before Lambda authorizers. Supported policy conditions
use verified peer IP and TLS metadata, not forwarding headers. Unsupported policy
features are rejected. REST deployments saved before policy snapshots were added
must be recreated; their original policy cannot be reconstructed.
REST `PRIVATE` APIs cannot be invoked through the public front door, including
guest callbacks, in either IAM mode. Isolated Lambda and ECS guests can invoke a
private REST API through an `execute-api` Interface endpoint in the same account
and region. The endpoint policy runs before method authorization and the deployed
resource policy. `aws:SourceVpc`, `aws:SourceVpce` and `aws:VpcSourceIp` come from
the exact destination ENI and source lease; client headers cannot supply them.
Private API deployments require a resource policy. Deploy again after changing
that policy or the endpoint type. Private custom domains remain unsupported.

Guest DNS resolves the endpoint ENIs dynamically. TLS uses the guest's local CA,
with regional certificates held only in memory; the host trust store is unchanged.
Lambda VPC traffic requires the optional host `ip` and `nft` tools, as ECS does.
Endpoints created or modified while a guest is warm are checked on its next request.
CloudFormation accepts the endpoint's `PolicyDocument`; list-valued `DnsEntries`
and `NetworkInterfaceIds` attributes remain unsupported.
WebSocket `@connections` management requires `execute-api:ManageConnections` in
strict IAM mode, scoped to the API, stage, HTTP method and connection ID. This is
independent of the authorization type configured for the WebSocket routes.

For REGIONAL REST or HTTP custom domains:

1. Import a valid RSA certificate and its unencrypted PKCS#8 private key into ACM
   in the API's region.
2. Create the domain and base-path/API mapping through the CLI, CloudFormation or
   supported SAM `HttpApi.Domain` configuration. HTTP and HTTPS use the configured
   port; see [transport settings](SETUP.md#https-for-aws-clients).
3. Create a Route 53 Alias A/AAAA record using the domain's regional target and hosted-zone ID.
   Set `LOCALLYCLOUD_ROUTE53_DNS_BIND=127.0.0.1:1053` and configure your OS resolver
   to send only the development domain to that endpoint.

For a self-signed certificate, use `--cacert`; keep certificate verification enabled.
To test HTTPS while bypassing DNS:

```sh
curl --resolve api.example.test:4566:127.0.0.1 --cacert certificate.pem https://api.example.test:4566/shop/orders
```

LocallyCloud does not change OS DNS or certificate trust. ACM imports persist
encrypted with the state key; detach domains before deleting their certificates.
Use distinct domain names across accounts and regions. EDGE endpoints, automatic
ACM issuance, certificate chains, mutual TLS and wildcard domains are unsupported.
Authorizers and private-domain restrictions still apply; private custom domains
have no TLS data plane.

### API Gateway mapping templates

REST API integrations support a bounded VTL subset: `#set`, `#if`/`#elseif`/`#else`,
`#foreach`, line comments, references, double-quoted interpolation, comparisons,
boolean operators, `+`, `-` and `%`.

String methods: `isEmpty`, `toLowerCase`, `startsWith`, `split`, `length`,
`substring` and `replaceAll`. Map/list methods: `isEmpty`, `size`, `get`, `keySet`,
`containsKey` and `remove`, as appropriate to the value type. Utilities include
escaping, URL/base64 encoding, JSON parsing and `$util.qr`.

Templates are limited to 300 KiB; rendered output, concatenation and string
method results to 1 MiB, with bounded nesting and work. Unknown constructs fail
with HTTP 500 and log the mapping phase and error category. This is not a full Velocity/Java implementation: regex features
such as lookaround/backreferences are rejected, and assigned collections are
copied rather than shared aliases. Direct/nested variable `remove` mutations
are supported. A regression test covers request and response mapping to a Step
Functions EXPRESS workflow with application templates; validate the rest of your
application separately.

## Amplify Hosting

Deploy static sites from a ZIP or individual files. Include `index.html` at
the root and trust the [local CA](SETUP.md#https-for-aws-clients). Repository
builds and SSR are unsupported in Hosting.

## Amplify Gen 3

Deploy [prebuilt artifacts](https://docs.aws.amazon.com/cli/latest/reference/amplifygen3/deploy.html)
with `aws amplifygen3 deploy --prebuilt`. Point Amplify and
`AWS_ENDPOINT_URL_STS` at the same local HTTPS endpoint and trust the local CA.
Source builds and deployment aliases are unsupported.

### Amplify Gen 3 SSR

Install `nodejs24.x` with `locallycloud runtime install` and deploy the
Node.js 24 adapter output. SSR requires [rootless OCI](SETUP.md#optional-runtime-dependencies).
The guest filesystem is read-only.

### Gen 3 backend runtime pack

Run `locallycloud runtime install amplifygen3-backend` to use per-environment
PostgreSQL, email/password sign-in, and Data API access. Enable the backend before
deploying with migrations. Keep previously applied migration files in every
upload. Cookie-mode auth and explicit trusted origins are unsupported.

## Compute and networking limits

RAM subnet sharing uses the VPC owner's topology and a common IP allocation map,
while security groups, ENIs and instances remain owned by the participant. Native
organization/account grants support discovery and new allocation. Unsharing blocks
new allocations; existing dependencies can survive restart and be deleted. Restored
ALB target registrations resume health checks and still enforce current endpoints
and network permissions. OU/external subnet sharing, security-group sharing,
peering and Transit Gateway remain outside this slice. Existing persisted IP
collisions are not reassigned automatically.

Native IPv4 VPC topology, subnet and security group tags, route tables, NAT gateways
and endpoint configuration survive restarts. The default security group's self rule
can be revoked. Security group permission batches are validated before one atomic
write. Gateway endpoints support S3 and DynamoDB; Interface endpoints support SSM,
Secrets Manager, Logs, STS, SQS, KMS and execute-api. Interface endpoints have one
persisted ENI per subnet, with one subnet per Availability Zone. The execute-api
data plane checks the exact ENI, route and both security groups. Other AWS service
callbacks retain their existing endpoint access model. NACLs, VPC peering and IPv6
are not implemented. Validate the actual guest traffic required by your application.

`MapPublicIpOnLaunch` is persisted subnet configuration. Native EC2 guests use
private networking.

The ECS-optimized AMI reports `/dev/xvda` and a 30-GiB gp3 root mapping.
`RunInstances` can override its size and set gp2 or gp3. `DescribeVolumes`
reports the stored configuration. EC2 guests use OCI root filesystems.
EBS-backed storage, disk quotas, and performance settings are outside native coverage.

The native EC2 demo image can use an IAM instance profile at launch.
The guest retrieves temporary role credentials through IMDSv2. Launch a
new instance to select a different profile or role.

ECS runs Fargate tasks with one container, one TCP application port and one private
IPv4 `awsvpc` subnet. `RunTask` accepts one task per request. Services scale from
0 to 2 tasks and integrate with an internal HTTP ALB and IP target group.
Associate `FARGATE` with a cluster to use a capacity provider strategy for tasks
and services. ECS can switch Fargate service modes. CloudFormation manages
associations and updates strategies in place.

The EC2 demo image can register with an ECS cluster using its current boot's
IMDSv2 identity document, local signature and instance-profile credentials.
Registration survives restarts. ECS reports the agent as disconnected until the
instance registers again. Deregister the instance before deleting its cluster.

`RunTask` with the `EC2` launch type runs one standalone Linux container on
registered capacity. Use `awsvpc` with one private subnet and explicit security
groups in the instance's VPC. The subnet must be in the instance's Availability
Zone. ECS tracks remaining CPU and memory and reports the container exit code.

Standalone EC2 tasks can use `bridge` with one optional fixed or dynamic
TCP host port. Use the EC2 instance's private IP and the `hostPort` from
`networkBindings`. The instance's security groups control access.

ECS replica services on EC2 use `awsvpc` and maintain up to two tasks on
registered capacity. CloudFormation can deploy and scale them with an internal
HTTP ALB and IP target group. After a restart, register the new EC2 boot to
resume placement. EC2 service networking in `bridge`, official ECS agent
connectivity and Fargate Spot are pending.
ALB HTTPS listeners and host/path rules are outside native coverage.

## Persistence and limits

Keep the state directory and KMS master key across restarts. The [restart reference](FAQ.md#will-my-resources-survive-a-restart)
lists persisted resources, process-local services and workload recovery behavior.
EventBridge endpoint routing follows native ARC health controls; other regional
failover remains manual. Local load results reflect your workstation rather than
AWS scale, quotas or performance. See [throttling and backpressure](THROTTLING.md)
for supported simulations and gaps. Use test data; LocallyCloud provides no AWS security,
availability or durability guarantees.

## SES email

Capture test email locally or opt into Resend delivery. See the [SES guide](SES.md)
for configuration, identity verification and sending limits.
