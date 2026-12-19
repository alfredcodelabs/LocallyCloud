# AWS 2026 compatibility backlog

Track the selected AWS announcements relevant to locallycloud's serverless stack.
Recorded December 6, 2026; updated December 7 with DynamoDB implementation work
and a dedicated EventBridge review. Announcement coverage runs through December 6. Dates
below are launch announcements, not dates when documentation was refreshed.

## Lambda first

| Announcement | Date | LocallyCloud status |
| --- | --- | --- |
| [On-demand timeout up to 30 minutes](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-lambda-30-minute-ondemand-event-functions/) | Nov 19 | Implemented: validation, execution deadlines, cleanup and CloudFormation. |
| [SQS FIFO batches up to 10,000 in provisioned mode](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-lambda-10K-batch-size-SQSFIFO/) | Nov 20 | Implemented: persisted poller configuration, bounded collection, group ordering, partial failures and CloudFormation/SAM. Ordinary FIFO remains limited to 10 per batch. |
| [Function state events in EventBridge](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-lambda-function-state-events/) | Nov 20 | Implemented: events after committed mutations, durable delivery and owner-account isolation. |
| [Node.js 26](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-lambda-nodejs-26/) | Nov 20 | Already implemented before this batch. |
| [Python 3.15 runtime](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html) | See runtime availability table | Implemented and invoked with the verified official pack (Python 3.15.2 on x86_64). |
| [EventBridge recursive-loop detection](https://aws.amazon.com/about-aws/whats-new/2026/10/lambda-recursive-loops-eventbridge-custom/) | Oct 14 | Follow-up: native trace propagation and recursion configuration are incomplete. Verify the SDK metadata contract before implementing AWS-compatible lineage. |
| [Lambda Web Functions](https://aws.amazon.com/about-aws/whats-new/2026/10/aws-lambda-web-functions/) | Oct 12 | Separate execution form: port-listening HTTP server, streaming, concurrency and its own control plane. Existing Function URLs do not implement it. |
| [Durable execution limits](https://aws.amazon.com/about-aws/whats-new/2026/10/aws-lambda-durable-gen-limit-increase/) | Oct 13 | Requires a real checkpoint/replay engine first. Control-plane metadata persistence is a different feature. |
| [Managed Instances 90-minute timeout](https://aws.amazon.com/about-aws/whats-new/2026/09/aws-lambda-90-minute-function/) | Sep 9 | Separate backend work; applies to asynchronous/ESM invocations in Managed Instances. Do not apply this limit to ordinary functions. |
| [Lambda MicroVMs](https://aws.amazon.com/about-aws/whats-new/2026/06/aws-lambda-microvms/) | Jun 22 | Requires an architecture decision: actual VM isolation conflicts with the current rootless OCI/no-KVM runtime. A container must not be advertised as a MicroVM. |

The first batch was checked through signed AWS CLI/HTTP calls, state after restart,
rejected updates without side effects, real rootless OCI invocations and
Lambda → EventBridge → SQS delivery. Node.js 26.14.0 loaded diagnostics_channel
and read DynamoDB. Native FIFO tests cover group ordering, partial failures and
payload limits. See [Lambda](LAMBDA.md#execution-and-event-sources) for local
capacity and delivery boundaries. Background work starts lazily and remains bounded.

## S3

| Announcement | Date | Compatibility work to track |
| --- | --- | --- |
| [Account regional namespaces](https://aws.amazon.com/blogs/aws/introducing-account-regional-namespaces-for-amazon-s3-general-purpose-buckets/) | Mar 12 | Bucket identity, creation, IAM conditions and multi-account behavior. |
| [S3 Files](https://aws.amazon.com/about-aws/whats-new/2026/04/amazon-s3-files/) | Apr 7 | Separate filesystem service and compute integration. |
| [Five additional checksums](https://aws.amazon.com/about-aws/whats-new/2026/04/s3-five-additional-checksum-algorithms/) | Apr 23 | MD5, XXHash3, XXHash64, XXHash128 and SHA-512; validate writes, multipart completion and stored results. |
| [Replication exclusions and Multi-Region key resolution](https://aws.amazon.com/jp/about-aws/whats-new/2026/11/amazon-s3-replication-exclusions-multi-region-key-resolution/) | Nov 18 | Prefix/tag exclusions and destination-region KMS resolution. |
| [Higher read request rate](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-s3-increases-read-request-rate/) | Nov 20 | AWS throughput guidance; local performance must be measured independently. |
| [Configurable bucket default class](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-s3-intelligent-tiering-default-storage-class/) | Nov 29 | Implemented in the previous batch, including persistence and CloudFormation. |
| [GetPart and per-part notifications](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-s3-supports-reading-parts-multipart-uploads/) | Nov 29 | Implemented in the previous batch; retain documented storage-class, legacy-upload and checksum boundaries. |
| [S3 Tables PutRows](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-s3-tables-direct-streaming-ingestion/) | Nov 29 | Native S3 Tables lifecycle must precede real ingestion and Iceberg commits. |

## DynamoDB

| Announcement | Date | Compatibility work to track |
| --- | --- | --- |
| [Multi-account Global Tables](https://aws.amazon.com/about-aws/whats-new/2026/02/dynamodb-gt-multi-account/) | Feb 3 | Implemented native owned-key MREC, table resource policies, durable replication/recovery and local CloudFormation ownership. Validated with three accounts. Each member requires a distinct account and Region; see [native boundaries](DYNAMODB_GLOBAL_TABLES.md#native-boundaries). |
| [ExtendDB](https://aws.amazon.com/about-aws/whats-new/2026/05/aws-extenddb-dynamodb/) | May 20 | Existing optional adapter; keep native and adapter capabilities explicit. |
| [Native vector search](https://aws.amazon.com/about-aws/whats-new/2026/08/amazon-dynamodb-vector-search/) | Aug 5 | Real vector indexes, query filtering and data synchronization. |
| [ABAC for Streams](https://aws.amazon.com/about-aws/whats-new/2026/08/amazon-dynamodb-streams-abac/) | Aug 19 | Stream tags and authorization independent of parent-table tags. |
| [Filtered S3 export](https://aws.amazon.com/about-aws/whats-new/2026/10/amazon-dynamodb-introduces-filtered-export/) | Oct 1 | Native export currently rejects requests. Implement durable export jobs, PITR snapshot reads, actual S3 files/manifests and idempotency before adding key/filter/projection expressions. |
| [Bulk put items from S3](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-dynamodb-now-supports-bulk-put-items/) | Nov 5 | Implement `StartBulkPutItems`, `DescribeBulkOperation`, `ListBulkOperations` and `CancelBulkOperation`, with caller-authorized S3 reads, conditional writes, stream records and durable progress. |

Multi-account replication uses `CreateTable.GlobalTableSourceArn` and
`GlobalTableSettingsReplicationMode=ENABLED`; adding an account to the existing
same-account `ReplicaUpdates` payload is not that contract. The initial source
must be a regional table. Later accounts may join the existing multi-account
group. Resource policies must grant the replication service access to the members;
table data and local governance remain owned by each account. See
[AWS's model](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/globaltables-MultiAccount.html).

The first DynamoDB batch passed 31 signed HTTP/CLI checks, including actual
bootstrap and writes/deletes across three accounts, permission denial and recovery,
restart, CloudFormation local ownership and PITR restore into an independent
regional table. Native regressions also cover pending-journal limits, transaction
and batch rejection without effects, tombstones and deferred TTL expiry.

## EventBridge

EventBridge is a separate priority for the shared/product/payments architecture.
The native implementation already includes classic buses/rules/targets,
archives/replays, API Destinations, selected Pipes sources and targets, Scheduler,
and Schemas. These do not implement the new enhanced bus API.

| Announcement | Date | Native status and next work |
| --- | --- | --- |
| [Enhanced Custom Event Bus](https://aws.amazon.com/about-aws/whats-new/2026/09/eventbridge-relaunches-custom-event-buses/) | Sep 24 | **P0, missing.** Implement the separate `eventsv2` API, bus and Subscriber lifecycle, JSON publishing, retained records/cursors, real delivery, retry/DLQ and restart recovery. Then add FIFO groups, publishing deduplication, replay and sharing. |
| [Webhook Events](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-eventbridge-webhook-events/) | Nov 20 | **P1 after enhanced buses, missing.** Managed inbound webhook authentication and actual Subscriber delivery. Existing API Destinations provide outbound calls. Prioritize payment-provider callbacks. |
| [Scheduler: 589 additional actions and enhanced-bus targets](https://aws.amazon.com/about-aws/whats-new/2026/11/eventbridge-scheduler-new-api-actions/) | Nov 20 | **P1, missing capability.** Native schedules exist, but enhanced-bus `PutEvents`/`PutRawEvents` targets and universal SDK target dispatch do not. |
| [Scheduler: 619 additional SDK actions](https://aws.amazon.com/about-aws/whats-new/2026/05/amazon-eventbridge-sdk-integrations/) | May 12 | **P1/P2.** Add universal-target dispatch through InternalDispatcher for implemented native operations, with execution-role checks. A registered destination service alone does not execute these targets. |
| [PutEvents data-plane logging in CloudTrail](https://aws.amazon.com/about-aws/whats-new/2026/05/amazon-eventbridge-data-aws-cloudtrail/) | May 4 | **P1 for payments auditing, missing.** CloudTrail data selectors and EventBridge event capture are prerequisites; existing SQS management-event logging does not cover this. |
| [Lambda recursion detection through custom buses](https://aws.amazon.com/about-aws/whats-new/2026/10/lambda-recursive-loops-eventbridge-custom/) | Oct 14 | **P1, missing.** Preserve verified SDK lineage through retained events and Lambda delivery, then apply the recursion contract. Existing tracing does not provide this protection. |
| [Lambda function-state events](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-lambda-function-state-events/) | Nov 20 | **Implemented subset.** Synchronous native activation/update/deletion reaches classic EventBridge with durable delivery. Managed Instances and durable-function asynchronous states remain pending. |

Use the official names when implementing enhanced buses: CLI/endpoint `eventsv2`,
SDK `EventBridgeV2`, IAM namespace `events:` and principal `events.amazonaws.com`.
Enhanced bus ARNs use `event-busv2/<name>/<id>`, and CloudFormation uses
`AWS::EventsV2::*`. See the
[AWS naming contract](https://docs.aws.amazon.com/en_en/eventbridge/latest/userguide/eb-custom-bus-names.html).

Build this as a working event flow first: publisher in a product account → shared
bus → payment Subscriber → SQS/Lambda, with policy denials, duplicate publication,
ordering and restart tests. Sharing must require grants on both sides. Webhooks,
Scheduler targets and CloudTrail follow that delivery foundation.

## Other services used by the stack

| Service and announcement | Date | Compatibility work to track |
| --- | --- | --- |
| [API Gateway backend mTLS](https://aws.amazon.com/about-aws/whats-new/2026/09/amazon-api-gateway-mutual-tls-backend/) | Sep 8 | Actual ACM-backed client certificates and backend TLS validation. |
| [JWT authorizers for REST APIs](https://aws.amazon.com/blogs/compute/securing-rest-apis-with-jwt-authorizers-in-amazon-api-gateway/) | Nov 17 | REST authorizer model, OIDC/JWKS validation, claims and denial paths. |
| [SNS messages up to 1 MiB](https://aws.amazon.com/about-aws/whats-new/2026/09/amazon-sns-1mib-support/) | Sep 18 | Topic MaximumMessageSize, destination restrictions and fanout bounds. |
| [Step Functions automatic SDK integrations](https://aws.amazon.com/about-aws/whats-new/2026/06/aws-step-functions-integrations/) | Sep 15 | Model discovery plus actual native behavior for supported targets. |
| [SSM Parameter Store data types](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-ssm-parameter-store-allows-organization-validation-with-new-data-types/) | Nov 5 | Type/tier validation, updates and invalid values without side effects. |
| [Secrets Manager cross-account replication](https://aws.amazon.com/about-aws/whats-new/2026/11/secrets-manager-cross-account/) | Nov 13 | Replica lifecycle, local KMS ownership, propagation and promotion. |
| [KMS sharing through RAM](https://aws.amazon.com/about-aws/whats-new/2026/11/kms-key-sharing-resource-access-manager/) | Nov 16 | RAM managed permissions combined with actual key authorization. |
| [Kinesis queues](https://aws.amazon.com/about-aws/whats-new/2026/11/kinesis-data-streams-queues/) | Nov 17 | Per-record delivery state, acknowledgments, retries and DLQs. |

For the shared/product/payments account layout, prioritize DynamoDB multi-account
replication and enhanced EventBridge buses after the Lambda batch. For client compatibility,
review S3 checksums, SNS size settings, Parameter Store types and REST JWT authorizers.
