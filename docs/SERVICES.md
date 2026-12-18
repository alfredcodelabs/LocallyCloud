# Available services

[← README](../README.md) · [Setup](SETUP.md) · [Lambda](LAMBDA.md) · [SES](SES.md) · [Threat modeling](THREAT_MODELING.md) · [Platforms](PLATFORMS.md) · [Throttling](THROTTLING.md) · [FAQ](FAQ.md)

[📦 Service catalog](#available-services) · [🔌 Compatibility](#tool-compatibility) · [Multiple accounts](#multiple-accounts) · [⚡ Compute limits](#compute-and-networking-limits) · [💾 Persistence](#persistence-and-limits)

> [!NOTE]
> Services implement subsets of AWS operations. Check `/_locallycloud/status` for
> native handlers and proxied services; proxied requests need an external backend.

| Area | Services and APIs |
| --- | --- |
| 📦 Storage and messaging | S3, DynamoDB, DynamoDB Streams, SQS, SNS, SES |
| ⚡ Compute and containers | Lambda, EC2/VPC, ECS/Fargate, ECR |
| 🌐 Networking and delivery | API Gateway REST and v2, Elastic Load Balancing v2, Route 53, CloudFront |
| Web applications | [Amplify Hosting](#amplify-hosting), [Amplify Gen 3](#amplify-gen-3) |
| 🔀 Events and workflows | EventBridge Events, Scheduler, Pipes, and Schemas; Step Functions |
| 🌊 Streaming and data | Kinesis Data Streams, Data Firehose, Glue, Athena, RDS, RDS Data API |
| 🔐 Identity and security | IAM, STS, KMS, Systems Manager, Secrets Manager, Cognito User Pools, Certificate Manager, WAF v2 |
| 🔎 Infrastructure and observability | CloudFormation, Organizations, Resource Access Manager (RAM), CloudWatch Logs and Metrics, CloudTrail, X-Ray |
| Cost estimates | [Billing](FINOPS.md), selected Cost Explorer and Pricing Calculator reads |
| 🔄 Recovery | ARC configuration and routing controls, manual Region Switch |

Services without a native handler use the optional fallback backend. If it cannot
be reached or is marked unhealthy, requests return protocol-shaped
`UnsupportedOperation` errors. A responding fallback still handles proxied requests;
its presence does not imply native support, including for OAM.

Example workflows include S3 → Lambda → SQS, EventBridge → Step Functions → DynamoDB, and Kinesis → Firehose → S3. DynamoDB Global Tables MREC supports eventual replication; ARC can manually change a local Route 53 DNS target.

## Tool compatibility

Use LocallyCloud's endpoint with existing AWS tools. Compatibility is limited to tested workflows, not every feature of each tool.

| Tool | Tested scope |
| --- | --- |
| AWS CLI and SDKs | AWS wire protocols for implemented operations. |
| Terraform with the AWS provider | AWS provider 6.x: `apply`, `plan` with no changes, restart, and `destroy` for S3 buckets, SQS queues, SNS topics, DynamoDB tables, IAM roles, Lambda functions, KMS keys, SSM parameters, Secrets Manager secrets, CloudWatch log groups, EventBridge rules, HTTP APIs, Kinesis streams, and ECS clusters, plus specific integration workflows. |
| Serverless Framework with `serverless-localstack` | Specific integration workflows pointing at the local endpoint. |
| AWS SAM CLI 1.175.0 | ZIP deployments with HTTP API and SimpleTable; prebuilt ECR image deployments, code/configuration updates, no-change deploys, invocation, restart and cleanup. |

CloudFormation also supports the bounded ECS service → internal HTTP ALB
lifecycle, including desired-count updates and recovery after restart.

The SAM workflow supports explicit/implicit roles, S3-packaged `CodeUri`, prebuilt
ECR `ImageUri` with literal `PackageType: Image`, HttpApi events and supported
`Globals.Function` defaults. Use an empty `Globals.HttpApi` section or omit it.
See [image function setup](LAMBDA.md#container-image-functions).

Some `LOCALSTACK_*` configuration aliases and `/_localstack/health` are accepted. Other LocalStack plugins may require APIs that LocallyCloud does not implement.

IAM defaults to permissive mode. To test permissions, enable `LOCALLYCLOUD_IAM_ENFORCEMENT=strict` with bootstrap credentials. Lambda receives a temporary session for its role. DynamoDB evaluates direct actions and each affected table in supported batch, transaction, and PartiQL operations. It supplies `dynamodb:LeadingKeys` (the partition key values) for item, Query, batch, transaction, and PartiQL requests, and none for Scan, as AWS does. The workflow with and without `dynamodb:PutItem` permission has been tested; this does not establish compatibility with all AWS policies.

Strict IAM supports `ForAnyValue`/`ForAllValues` for supported operators and
`kms:ResourceAliases` in native integrations. Unsupported operators are rejected.

Strict-mode denials follow the AWS access-denied message format:
`User: <caller ARN> is not authorized to perform: <action> on resource: <ARN> because no identity-based policy allows the <action> action`.
The resource is left out when it is `*`. An explicit deny ends in
`with an explicit deny in an identity-based policy`, and a
KMS key policy that excludes the caller in `because no resource-based policy allows
the <action> action`. Assumed roles show the session ARN. Calls that a service makes
on its own behalf with a role keep the short generic message. S3 follows its own
format. EC2 returns `UnauthorizedOperation` without AWS's encoded authorization
message.

KMS supports `CreateGrant` and `RevokeGrant` for `Decrypt` on customer-managed
keys. Grants apply to IAM users and roles in the key's account and can require
an exact encryption context or a subset.

STS `AssumeRole` checks the role's trust policy, caller permissions and conditions,
including `ExternalId`, before issuing credentials. Session duration respects the
role limit and the one-hour role-chaining limit. Inline session policies, session
tags, transitive tag inheritance and source identity persist across restarts.
Tagging and source identity require their separate `sts:TagSession` and
`sts:SetSourceIdentity` permissions. Managed session policy ARNs and MFA verification
remain unsupported. OIDC/SAML assertions are not verified; strict mode denies
their credential-issuing operations.

Native Organizations supports management/member accounts, invitations, roots,
organizational units and service control policies. In strict mode, SCPs restrict
permissions at the root, parent OUs and member account; they do not grant access.
The management account and verified service-linked roles are exempt. Unsupported
policy types or syntax fail explicitly; membership alone does not grant resource
access. This is a supported policy subset, not complete Organizations parity.

MFA presence is absent for long-term keys and false for verified temporary sessions;
unverified MFA assertions are rejected. Time conditions use the evaluation clock,
including `aws:CurrentTime` and `aws:EpochTime`, rather than client-provided values.

Native IAM operations authorize the target ARN, including its path. Supported
conditions use the target's tags, requested tags, policy ARN and permissions
boundary. Creating tagged users, roles, policies or instance profiles also requires
the corresponding `Tag*` permission. Adding a role to an instance profile requires
`iam:PassRole` to EC2. Boundaries supplied when creating users or roles persist and
limit their permissions. Instance profile tags also persist across restarts.
IAM tag listings support `MaxItems` and `Marker` and return existing tags as stored.
Tag quota and character validation remain incomplete; Unicode tag-key case handling
is not fully validated.

Omitting `UserName` in `GetUser` or access-key operations requires verified,
long-term IAM user credentials. Supply `UserName` when using an assumed role or
delegated credentials. Root access-key administration is unsupported.

SSM and Step Functions evaluate supported resource and request tag conditions,
including `aws:TagKeys`. SSM also supports `ssm:resourceTag`; Step Functions execution
authorization uses the current state-machine tags. Creating a tagged state machine
or activity additionally requires `states:TagResource`.

In strict mode, Lambda and SQS compose supported identity and resource policies;
service-principal delivery requires a matching resource grant. KMS key policies must
grant the caller or delegate to IAM. An identity policy alone does not override an
explicit key policy that excludes the caller.
Lambda resource policies are scoped to the function, version or alias ARN; existing
unqualified policies are preserved. Deleting an individual version and unsupported
permission restrictions return explicit errors.
They do not fall back to the unqualified function or silently widen a grant.
Tags apply to an unqualified function ARN. Qualified tag mutations return an
invalid-parameter error; listing tags through a version or alias ARN is unsupported.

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

Termination protection, stack policies, retention retries, scoped exports/imports,
parameter constraints and lifecycle request tokens are persisted. Supported read
operations paginate and validate their cursors. See the [limits](#cloudformation-limits)
for what fails before any resource changes.

CloudFormation supports [Amplify Hosting](#amplify-hosting) apps and branches
and [Amplify Gen 3](#amplify-gen-3) frontend apps and environments. Repository
builds and Gen 3 backend provisioning through CloudFormation are unsupported.

Supports Lambda `Architectures`, [logging](LAMBDA.md#logging), Lambda-backed custom
resources, rollback, live resource progress and paginated `ListChangeSets`.
Install custom-resource runtimes before deployment; missing callbacks wait until
`ServiceTimeout`.

`AWS::SSM::Parameter` provisions Standard or Advanced `String` and `StringList`
parameters through native SSM. `Ref` returns the name; `GetAtt` exposes `Arn`,
`Type` and `Value`. Value/description/tag updates and promotion to Advanced are in
place; changing `Name` replaces the parameter. Tags use a map. Failed tag/value
updates compensate without attempting an unsupported Advanced-to-Standard
downgrade. `SecureString`, nonempty `AllowedPattern`, parameter lifecycle policies,
`Intelligent-Tiering` and non-`text` data types remain unsupported. Automatic
`aws:cloudformation:*` tags are not added.

`AWS::DynamoDB::Table` forwards `DeletionProtectionEnabled` on creation and update.
Stack deletion respects the native table's protection instead of bypassing it;
disable protection before deleting that table through its stack.

`AWS::DynamoDB::GlobalTable` applies `TimeToLiveSpecification` to all replicas of
a same-account MREC table. Disable TTL before changing an active TTL attribute.

The native engine supports same-account MREC `AWS::DynamoDB::GlobalTable` stacks
with a customer-managed KMS key and PITR for each replica. Replication retains
pending writes while a replica key is inaccessible. Changing a replica's KMS key
and automatic disassociation after extended key loss are unsupported.

`AWS::S3::Bucket` can enable Object Lock on creation and manage fixed default
retention on locked buckets. Enabling Object Lock on a bucket that was created
unlocked and setting `DefaultEventHold` are unsupported.

IAM role creation forwards `PermissionsBoundary` and `Tags` in the same authorized
`CreateRole` call. Updates change the boundary, tags, description and maximum
session duration in place; a failed step reverts the steps already applied.

Changing a create-only property (for example a queue name or a role path) replaces
the resource. The previous resource is deleted only after the update succeeds, so a
rollback keeps it and its data. A custom name that stays the same cannot be replaced.
See the [resource update matrix](#resource-update-matrix).

For in-place delivery stream changes, see [Firehose destinations](#firehose-destinations).

`ContinueUpdateRollback` retries persisted resource compensation after
`UPDATE_ROLLBACK_FAILED`, including after a restart. Legacy Iceberg buffer
rollbacks can recover their prior configuration from the stack template and
Firehose readback. `ResourcesToSkip` accepts only resources whose rollback failed.
`RollbackStack` returns a stack that failed without rollback to its last stable
template, or deletes the resources of a failed creation. `CancelUpdateStack` stops a
running update at the next resource and rolls it back.

Stack timeouts, notification ARNs and rollback triggers are rejected with
`UnsupportedOperation` instead of being ignored.

A stack's `RoleARN` is persisted and used for creation, updates and deletion.
Assigning a role requires `iam:PassRole` and trust for `cloudformation.amazonaws.com`.
An operator allowed to manage an existing stack can reuse its assigned role without
PassRole; scope stack-management permissions accordingly. Change sets retain the
validated role assignment. Legacy change sets require assignment validation before
activating a role that earlier versions ignored.

Image-based Lambda resources forward `Code.ImageUri` and `ImageConfig` to the native
Lambda API. Changing `PackageType` replaces the resource; code and configuration
updates retain its identity. SAM and Terraform image lifecycles were verified with
real OCI execution; see [image functions](LAMBDA.md#container-image-functions).

`Code.ZipFile` accepts Node.js/Python source in `index.js`/`index.py`, with an
`index.<export>` handler. Source and ZIP are each limited to 4 MiB;
`cfn-response` is not bundled. Lambda guests reach the local endpoint on port 443
too, so helpers that post to the `ResponseURL` host without a port, as
`cfn-response` does, complete the custom resource.

`AWS::SNS::Topic.Subscription` creates, adds and removes the topic's subscriptions.
`email` and `email-json` go through the [SES provider](SES.md). Protocols without a
local delivery backend (`sms`, `firehose`, `application`) fail the resource and
delete the topic it created.

[`AWS::SNS::TopicPolicy`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topicpolicy.html)
sets a policy on each ARN in `Topics` through native SNS. Updates preserve the
resource ID and clear the policy from removed topics; deletion clears the policy
without deleting the topics. `Fn::GetAtt Id` returns the resource ID. Failed
multi-topic writes attempt to restore the policies already changed. Policy snapshots
are limited to 8 MiB per resource operation as a local memory safeguard.

`AWS::Logs::SubscriptionFilter` supports direct Lambda, Kinesis, and Firehose
destinations in the same account and Region. For cross-account delivery, create a
logical destination in the same Region, give its delivery role access to a local
Kinesis or Firehose stream, and grant the sender access in the destination policy.
Transformed logs, destination tags, and organization policy migration are unsupported.

For `AWS::Pipes::Pipe`, a name conflict fails creation or replacement while
preserving the existing Pipe. A failed replacement also keeps the stack's
original Pipe.

CloudFormation can enable, change, or disable `StreamSpecification` on a
same-account MREC `AWS::DynamoDB::GlobalTable` while it has one replica. Use
separate stack updates for stream settings and replica membership. Enable the
stream before adding a second replica and remove other replicas before
disabling it.

A change set keeps its execution outcome after later updates. Executing one deletes
the stack's other change sets, and a change set created before a later update is
`OBSOLETE` and cannot run.

#### Resource update matrix

Create-only properties come from the AWS resource schemas. Changing one replaces the
resource; the previous one is deleted after the update succeeds, unless
`UpdateReplacePolicy` is `Retain`. Types not listed update in place, or reject
changes their handler does not support before any effect.

| Type | Replaced when these change | Rejected changes |
| --- | --- | --- |
| `AWS::SQS::Queue` | `QueueName`, `FifoQueue` | — |
| `AWS::SNS::Topic` | `TopicName`, `FifoTopic` | — |
| `AWS::SNS::Subscription` | `TopicArn`, `Protocol`, `Endpoint`, `Region` | — |
| `AWS::Events::Rule` | `Name`, `EventBusName` | — |
| `AWS::Events::EventBus` | `Name`, `EventSourceName` | — |
| `AWS::Pipes::Pipe` | `Name`, `Source` | — |
| `AWS::Scheduler::Schedule` | `Name` | — |
| `AWS::KMS::Alias` | `AliasName` | — |
| `AWS::Glue::Database` | `CatalogId`, `DatabaseInput.Name` | — |
| `AWS::Glue::Table` | `CatalogId`, `DatabaseName`, `TableInput.Name` | Iceberg metadata changes |
| `AWS::IAM::Role` | `RoleName`, `Path` | — |
| `AWS::Lambda::EventSourceMapping` | `EventSourceArn`, `StartingPosition`, `StartingPositionTimestamp` | `FunctionName` |
| `AWS::CloudWatch::Alarm` | `AlarmName` | — |
| `AWS::Logs::SubscriptionFilter` | `FilterName`, `LogGroupName` | — |
| `AWS::ApiGateway::Authorizer` | `RestApiId` | — |
| `AWS::EC2::SecurityGroupIngress` / `Egress` | every rule property except `Description` | `Description` |
| `AWS::Kinesis::Stream` | `Name` | `ShardCount` (native Kinesis has no resharding) |
| `AWS::S3::Bucket` | `BucketName` | — |
| `AWS::SES::EmailIdentity` | `EmailIdentity` | — |
| `AWS::Route53::HealthCheck` | — | any configuration change |
| ECS and ELBv2 resources | — | replacement |

CloudWatch and CloudFormation support anomaly alarms with a local historical
band. Managed seasonal models and anomaly detector APIs are unsupported.

`DeletionPolicy` and `UpdateReplacePolicy` `Snapshot` fall back to `Delete` for types
without snapshots, as AWS documents. No snapshot-capable type is supported yet.

#### CloudFormation limits

These fail with an actionable error before any resource changes:

- Nested stacks, drift detection, resource imports, StackSets, registry and hooks,
  and generated templates return `UnsupportedOperation`.
- Template parameters support basic CloudFormation types and same-Region SSM
  `String` values. Use the full ARN for a shared parameter.

- Change-set `ClientToken` is rejected. Lifecycle request tokens prevent repeated
  stack operations, but do not make downstream service changes crash-atomic.
- Template nesting and cumulative condition evaluation stop at a depth of 128. This
  is a local safeguard, not an AWS quota.
- Inline templates for `CreateStack`/`UpdateStack` are limited to 51,200 bytes;
  `GetTemplateSummary` accepts up to 251,904 bytes, as measured against AWS.

Pagination reads the live inventory, so resources added before a cursor during
paging may be missing from later pages. An import that arrives while its producer
stack is changing fails validation; retry it.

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

The ECS/Fargate reference supports one container and one TCP application port per
task, IPv4 `awsvpc`, service desired count 0–2, and an internal HTTP ALB with IP
targets. Target registration, health checks, replacement and draining are integrated.
`RunTask` accepts one private subnet and one task per request.
HTTPS listeners, host/path rules, multi-container tasks, IPv6 and UDP application
traffic are outside that reference. Validate additional consumer requirements separately.

## Persistence and limits

Keep the state directory and KMS master key across restarts. The [restart reference](FAQ.md#will-my-resources-survive-a-restart)
lists persisted resources, process-local services and workload recovery behavior.
EventBridge endpoint routing follows native ARC health controls; other regional
failover remains manual. Local load results reflect your workstation rather than
AWS scale, quotas or performance. See [throttling and backpressure](THROTTLING.md)
for supported simulations and gaps. Use test data; LocallyCloud provides no AWS security,
availability or durability guarantees.

## SES email

SES has a partial native sending implementation with encrypted local capture and
optional delivery through Resend's HTTPS API. It supports basic identity management
and Simple text/HTML sends through SES v2 plus a small Query-compatible SES classic
surface. Identities start pending; an explicit local test setting simulates verification
completion without real AWS DNS/email checks.
It does not implement raw MIME, attachments, templates, configuration sets, quotas
or delivery-event parity. See [SES coverage and delivery semantics](SES.md) and
[configuration](SETUP.md#ses-configuration).
