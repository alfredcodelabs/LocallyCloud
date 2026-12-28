# Billing

Estimate the monthly cost of a local workload in the dashboard. In **Billing**,
choose an account, Region and optional stack. Start and finish a test, then enter
the event count and target traffic. Concurrent traffic in the same
scope is included. Finish the test before midnight UTC.

Measured estimates include Lambda execution and selected SQS, SNS, S3 and
DynamoDB requests. They also cover custom EventBridge ingestion, successful
same-account REST and HTTP API Gateway invocations, selected Secrets Manager
and symmetric KMS API calls, CloudWatch Logs `PutLogEvents` ingestion and
Direct PUT ingestion for non-Iceberg Firehose destinations.

EventBridge and HTTP API payloads round per event or request. Firehose rounds
each accepted record. CloudWatch Logs counts accepted message bytes. The
usage report shows observed requests, measured billing units and pricing coverage.
Older requests without measured units for these services stay unpriced.

The monthly forecast scales measured usage to the target traffic and keeps
resource costs separate. It prices known rates for stored Secrets Manager secrets,
Application Load Balancer hours, zonal NAT gateway hours and Elastic IPv4
allocations. ALB traffic is reported separately as hourly LCU usage where measured.
Compare scenarios from 100,000 to 1 million events.

Rates use the first paid tier. DynamoDB request counts approximate capacity
units. Measured forecasts exclude SQS
receives because LocallyCloud cannot distinguish empty polls from successful
receives. Use the editable scenario if receives matter to your estimate.

Unpriced usage includes general data transfer, storage outside the supported
resource charges, regional NAT gateway hours, NAT data processing, discounts and
taxes. Other gaps include Step Functions transitions and execution duration,
EventBridge Scheduler and Pipes, Athena query scans, Kinesis ingestion,
API Gateway WebSockets, and ECS, EC2 and RDS compute charges.

For scripts, `locallycloud cost report --days 7` reads the running dashboard over
loopback HTTP. Match the server's host and port. Use the browser dashboard when
HTTP is disabled.

The JSON report includes `awsQuoteBasis` with observed usage and monthly
resource quantities formatted for the AWS Pricing Calculator. LocallyCloud
prepares these requests locally without sending them to AWS.

The built-in catalog covers us-east-1. Run
`locallycloud pricing update --region us-east-2` to load rates for another Region.
This contacts AWS for public prices and does not send local usage. New rates
also apply to stored usage.
