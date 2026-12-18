# SES email capture and provider delivery

Capture email locally or opt into Resend delivery on the same AWS endpoint.

## Supported contract

SES v2 and selected classic APIs support identity management and Simple text or
HTML sends. Strict IAM and account/Region isolation apply. Sends accept UTF-8 or
US-ASCII, up to 50 recipients, with a 10 MiB local request ceiling.

New identities start pending. Set `ses.auto_verify_identities` for isolated
tests, then create or verify the identity. Existing pending identities remain
pending until explicitly reverified. With Resend, verify the sender's domain
with the provider separately.

Raw MIME, attachments, templates, configuration sets, bulk sends and provider
delivery, bounce or complaint events are unsupported.

## Configure delivery

See the [SES configuration](SETUP.md#ses-configuration) for settings.
Capture is the default. Encrypted messages survive restart with the original
master key. Reading captured message bodies through an AWS API or inbox UI is
unsupported.

For real delivery, select `resend` and pass
`LOCALLYCLOUD_SES_PROVIDER_API_KEY` as a secret environment variable.

For a local capture example, merge this section into the existing startup JSON
file and restart LocallyCloud with the same master key. This explicitly enables
verification simulation for newly created identities:

```json
{
  "ses": {
    "provider": "capture",
    "auto_verify_identities": true
  }
}
```

Use the dedicated [local AWS profile](SETUP.md#local-aws-profile):

```sh
aws --profile locallycloud sesv2 create-email-identity \
  --email-identity sender@example.com

aws --profile locallycloud sesv2 send-email \
  --from-email-address sender@example.com \
  --destination '{"ToAddresses":["recipient@example.net"]}' \
  --content '{"Simple":{"Subject":{"Data":"Local SES"},"Body":{"Text":{"Data":"Hello"}}}}'
```

With Resend enabled, choose actual addresses authorized by your provider. Running
the send command requests a real email; creating an identity alone does not.

## CloudFormation and Cognito

CloudFormation supports `AWS::SES::EmailIdentity` with `EmailIdentity` and `Tags`;
tag changes update the identity in place and a new `EmailIdentity` replaces it.
`Ref` returns the identity name; domain identities expose the three DKIM token
name/value attribute pairs. These records do not perform DNS verification.

Cognito user pools can send sign-up confirmation email through native SES with
`EmailConfiguration.EmailSendingAccount` set to `DEVELOPER`. Set `SourceArn` to
an SES identity in the pool's account and region, and `From` to an address covered
by that identity. SES verification and sending permissions still apply. A failed
SES acceptance releases the reserved username without publishing the user;
successful acceptance does not guarantee provider delivery. Other Cognito email
flows and sending-authorization contracts are outside this milestone.

## Acceptance, retries and restart

A successful send returns a message ID after local acceptance. A provider
response records a separate provider ID.

Pending Resend deliveries resume after restart with the same payload and
idempotency key. Automatic retries stop after eight attempts or 23 hours.
A changed provider key blocks pending deliveries. Captured messages stay local
if you switch providers.

SNS `email` and `email-json` use the same provider with `sns.email_sender`.
They do not require an SES identity. Captured and delivered messages have no
automatic retention cleanup.

References: [SES v2 SendEmail](https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html),
[Resend Send Email](https://resend.com/docs/api-reference/emails/send-email),
[Resend idempotency](https://resend.com/docs/dashboard/emails/idempotency-keys).
