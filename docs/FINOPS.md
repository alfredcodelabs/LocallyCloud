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

Rates use the first paid tier. Storage, resource-hours, data transfer,
discounts, and taxes are outside the measured estimate. DynamoDB request counts
approximate capacity units. Measured forecasts exclude SQS
receives because LocallyCloud cannot distinguish empty polls from successful
receives. Use the editable scenario if receives matter to your estimate.

Remaining coverage includes Step Functions transitions and execution duration,
EventBridge Scheduler and Pipes, Athena query scans, Kinesis ingestion,
API Gateway WebSockets, and ECS, EC2, RDS and load balancer runtime charges.

For scripts, `locallycloud cost report --days 7` reads the running dashboard over
loopback HTTP. Match the server's host and port. Use the browser dashboard when
HTTP is disabled.

The built-in catalog covers us-east-1. Run
`locallycloud pricing update --region us-east-2` to load rates for another Region.
This contacts AWS for public prices and does not send local usage. New rates
also apply to stored usage.
