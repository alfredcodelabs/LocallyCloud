# Billing

Estimate the monthly cost of a local workload in the dashboard. In **Billing**,
choose an account, Region and optional stack. Start and finish a test, then enter
the event count and target traffic. Concurrent traffic in the same
scope is included. Finish the test before midnight UTC.

Estimates use a subset of AWS rates. Unpriced calls stay visible, while storage,
transfer, discounts, and taxes are excluded. Measured forecasts exclude SQS
receives because LocallyCloud cannot distinguish empty polls from successful
receives. Use the editable scenario if receives matter to your estimate.

For scripts, `locallycloud cost report --days 7` reads the running dashboard over
loopback HTTP. Match the server's host and port. Use the browser dashboard when
HTTP is disabled.

The built-in catalog covers us-east-1. Run
`locallycloud pricing update --region us-east-2` to load rates for another Region.
This contacts AWS for public prices and does not send local usage. New rates
also apply to stored usage.
