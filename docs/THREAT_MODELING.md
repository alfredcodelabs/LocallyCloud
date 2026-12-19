# Threat modeling

[← README](../README.md) · [Setup](SETUP.md) · [Services](SERVICES.md) · [Lambda](LAMBDA.md) · [Platforms](PLATFORMS.md) · [Throttling](THROTTLING.md) · [FAQ](FAQ.md)

Build a threat model from a deployed CloudFormation stack. Review configuration
facts, unresolved flows and control gaps with OWASP/STRIDE prompts. Humans validate
decisions; the MCP companion proposes them. OWASP Threat Dragon v2 import/export
is supported.

[Workflow](#workflow) · [Evidence](#what-the-view-reads) · [Catalog](#threat-catalog) · [Saving](#saving-and-refreshing) · [MCP](#agent-companion-mcp) · [Limits](#limits)

## Workflow

Open the dashboard at `http://127.0.0.1:4566/_locallycloud/ui`, choose
**Threat modeling**, then a stack. The review follows the four
[OWASP threat modeling](https://owasp.org/www-community/Threat_Modeling) questions;
each step shows only what answers it, with a count of what is still pending.

| Step | What you do |
| --- | --- |
| 1. What are we working on? | Answer context questions (purpose, actors, data, tenants, access, trust boundaries), assign components to trust zones and confirm unresolved flows. |
| 2. What can go wrong? | Review catalog threats per element and the STRIDE prompts. Control gaps come from declared configuration; everything else needs a reviewer. |
| 3. What are we going to do about it? | Record findings and decide each one: open, mitigated, accepted or not applicable. |
| 4. Did we do a good enough job? | Use the coverage panel: unanswered questions, unzoned components, unrecorded gaps, open or orphaned findings, and decisions to review again. Each item links to its element. |

Questions are a dependency graph: later questions appear only when earlier answers
make them relevant (for example, tenant isolation only for multi-tenant systems).
`unknown` is always a valid answer and stays pending. A justified `not-applicable`
closes the questions that depend on it.

## What the view reads

The server reads every page of CloudFormation `ListStackResources` and joins it
with the processed template. The dashboard profile needs permission to list stack
resources. A failed page stops the review load to avoid a partial inventory. The browser receives resource identities, flows
and classifications; property values and policy documents stay on the server.

| Evidence | Meaning |
| --- | --- |
| Configured flow | A destination read from deployed configuration (event mappings, rule targets, notifications, state machine tasks, API integrations). Not observed delivery. |
| Dependency | A `Ref`/`GetAtt`/`DependsOn` relation; provisioning order, not a data flow. Hidden by default. |
| Unresolved reference | A destination that is external, ambiguous, dynamic or unsupported, listed with its reason instead of guessed. |
| Declared fact | A classified setting from the processed template or a supported deployed-service read, such as `encryption-at-rest = kms` or `tls-only = not-declared`, with its property path. Values, policy documents and environment values are not exported; secrets in environment variables are detected by variable name only. |
| Configuration digest | A SHA-256 of each resource's type, physical ID and properties, with environment values excluded. Used to re-open only decisions on changed resources. |

## Threat catalog

The catalog is data with stable IDs, so findings and agent proposals can only cite
known entries.

- **Threats** (`LC-*`) follow STRIDE, apply to resource types or flows, and reference
  CWE, CAPEC, OWASP Top 10:2025 and API Security Top 10:2023 by ID.
- **Controls** (`LC-CTL-*`) reference ASVS 5.0 chapters and declare which facts meet
  or contradict them.
- **Risk** uses the [OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology):
  eight likelihood and four technical impact factors (0–9). Severity is computed,
  never chosen, for catalog findings.

Each applicable threat and element gets a state:

| State | Rule |
| --- | --- |
| Control gap | The template contradicts the control or does not declare it, for example a bucket without a TLS-only bucket policy (`tls-only = not-declared`). |
| To review | No fact covers the control, or a fact cannot be evaluated (`unknown`). Some controls (input validation, object-level authorization, idempotency) are never visible in configuration. |
| Controls declared | Every control is shown by a fact. Declared is not verified. |

Current answers adjust risk factors through catalog rules: regulated data raises
confidentiality impact, public access raises opportunity, a flow inside one trust
zone lowers it. Answers awaiting review do not count. Each card lists the rules
applied and the catalog severity. The assessment is recomputed from the model on
every change and never stored; recorded findings are the reviewer's decisions.

A mitigated decision needs a mitigation, an owner and validation evidence. Other
closed decisions need a rationale.

## Saving and refreshing

Reviews are local files. Use **Save review JSON** to keep decisions; nothing is
stored on the server. **Open review JSON** restores a saved review (versions 1 and
2) up to 8 MiB, 512 nodes, 2048 edges, 512 findings, 32 trust zones, 32 saved
views and 32 facts per resource.

**Refresh from server** reloads the topology and keeps decisions for the same
account, region and stack. Decisions are re-opened only on resources whose
configuration digest changed, their flows, and the whole system when resources or
flows appear or disappear. A review saved without digests re-opens everything.

Saved views restrict the diagram to selected resources with their own layout; they
share answers and findings with the full review. **Export SVG** writes the current
diagram.

### OWASP Threat Dragon

**Export Threat Dragon** writes a [Threat Dragon](https://owasp.org/www-project-threat-dragon/)
v2 model that opens in Threat Dragon 2.x: components become actors, processes and
stores, configured and proposed flows become data flows, trust zones become trust
boundary boxes, and recorded findings become threats with their status, severity
and mitigation. Answers, facts, digests, evidence states and system-level findings
stay in the review JSON, and dependencies are not data flows, so they are not
exported. The dashboard lists what was left out.

**Open review JSON** also accepts a Threat Dragon v2 model and turns it into a
design review: every element is a proposed component or flow, each diagram becomes
a saved view, and boxes become trust zones for the components inside them. STRIDE
threats become findings that await review; closed threats without a mitigation or
description are reopened. Threats of other methodologies, curved boundaries and
flows without two connected components are skipped and listed.

## Security report

**Security report**, next to the four review steps, lists the control gaps of the
whole stack ranked by severity (critical, high, medium, low), without answering
any question. It uses the same catalog, facts and OWASP risk rating as the review
and adds no rules of its own: each row shows the rule and its STRIDE category, the
resource or flow, the declared setting that causes it, the control to apply and,
when the review recorded one, its decision. A second table lists the controls that
no declared setting can show, such as input validation, with how many elements
depend on them.

Saved views and the diagram do not change the report. **Download Markdown** and
**Download JSON** save it; **Print / PDF** prints only the report through the
browser. Like the review, it reflects declared configuration, not observed
behavior.

## Documented trust boundaries

Save the review JSON and give the agent the relevant architecture decisions and
control matrix. Ask it to propose `add-boundaries` through `propose_model_change`.
The agent supplies a list of `views`. Each view needs an ID, name, node IDs and a
`boundary` with the stage, crossing, actor, data, control, owner, source and flow IDs.
Optionally include `boundary.context` (up to 1,024 characters) to describe who
has access, typical volume, inherited controls and the impact of an incorrect
change. Edit that context in the dashboard and save the review JSON to keep it.
Avoid secrets and personal data. Context appears in exports and is available to
the MCP companion. It does not change severity or verify a control.

Expand a boundary to review open findings and decisions due for another review.
Select a title to edit its decision. A crossing without a configured flow still
needs a check even if its gap count is zero.

Use an empty `flowIds` list for a documented crossing with no matching flow.
Only configured or proposed flows between selected resources qualify.

Open the proposal against the exact saved review, check the scope and accept it
to add the views. Save the updated JSON. To refresh later, open that file first
and choose **Refresh from server**. Missing resources and flows appear in the
boundary summary. The dashboard never reads source documents from disk.

A resource can participate in several crossings. The report counts gaps within
each view independently, so the counts can overlap. STRIDE progress counts
categories with a current decision. Evidence counts refer to recorded references.
Verify each control separately.

## Agent companion (MCP)

An optional stdio MCP server lets an agent read a saved review and write proposals.
It cannot change the review: a person opens each proposal in the dashboard, checks
its diff and accepts it.

From the repository root:

```sh
npm ci --prefix tools/architecture-review-mcp
install -d -m 0700 ~/reviews/orders     # private workspace
# save review JSON from the dashboard as ~/reviews/orders/review.json
node tools/architecture-review-mcp/server.mjs --workspace "$HOME/reviews/orders"
```

The workspace must be an absolute path without symlinks, owned by you with mode
`0700`. Proposals are written to its `proposals/` directory. Register the command
in your agent's MCP configuration; Node.js 22 or later is required.

| Tool | Purpose |
| --- | --- |
| `read_review_context` | Scope, revision, digest and graph identities, paged and filterable by type or saved view. |
| `assess_catalog` | Catalog threats per element with state, control facts, adjusted risk and applied rules. |
| `list_pending_questions` | Pending questions per target, or one target's questions and answers. |
| `read_evidence` | Declared facts, unresolved references and recorded evidence for one target. |
| `propose_answer` | A proposed answer for a question; requires the current digest. |
| `propose_model_change` | Propose a component, flow or documented boundary views. |

Agents never compute severity, close findings or verify controls. A proposal made
against an older revision or digest is rejected. Labels, notes and evidence are
treated as untrusted data.

## Limits

- Facts mostly come from the template. Static `sqs:sendMessage` targets reached only
  through deployed Step Functions `Catch` paths also count as failure queues;
  shared normal paths and unresolved targets do not. This does not prove delivery.
- Digests exclude parameter values and direct service updates; review those changes
  explicitly. Resources outside the template have no digest and re-open all decisions.
- Some flows are not extracted yet: Lambda calls made from function code, S3
  notifications to EventBridge, API Gateway integrations with Step Functions, rules
  on the default or an external event bus, and Step Functions tasks beyond Lambda,
  DynamoDB, SQS and EventBridge. They appear as unresolved references or are absent.
- "Not declared" means absent from the template, not absent from the deployment.
  Known false gaps: settings applied after deployment outside the template, for
  example access logs that the Serverless Framework sets with `UpdateStage`. Record
  a finding with that rationale.
- A queue that another resource in the template uses as its dead-letter queue or
  failure destination counts as covered. Write actions that only accept
  `Resource: "*"` (log delivery, log resource policies and X-Ray) do not make a role
  a wildcard-resource gap; the evidence lists them so they can still be reviewed.
- A function without reserved concurrency whose event source mappings all set
  `ScalingConfig.MaximumConcurrency` stays "to review" (`partial`): the cap bounds
  only those sources, not other callers.
- A function's log group is found through `LoggingConfig.LogGroup` (a reference
  or a literal name) or the default `/aws/lambda/<FunctionName>`. A name built at
  deploy time from values the template does not resolve is not matched.
- Secrets in environment variables are suspected by name only. Names ending in
  `_ARN`, `_ID`, `_NAME` or `_PATH`, and values that are ARNs, are treated as
  references to a secret, not as the secret itself.
- The catalog covers serverless resource types and STRIDE. A control without a
  matching fact always stays "to review".
