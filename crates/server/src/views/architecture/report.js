/* Security report: the catalog assessment of a whole stack as findings ranked by severity.
   It reads the same facts and catalog as the threat model and adds no rules of its own. */
import * as A from "./assessment.js";
import * as Catalog from "./catalog.js";

export const FORMAT = "locallycloud-security-report";
export const VERSION = 1;
const RANKED = [...Catalog.SEVERITIES].reverse();

function element(model, target) {
  const id = target.slice(2);
  if (target.startsWith("n:")) {
    const node = model.nodes.find((n) => n.id === id);
    return { target, name: node?.name || id, type: node?.type || "" };
  }
  const edge = model.edges.find((e) => e.id === id);
  return {
    target,
    name: edge ? `${edge.from} → ${edge.to}` : id,
    type: edge ? `flow (${edge.kind})` : "flow",
  };
}

function finding(model, item, language) {
  const threat = Catalog.threat(item.catalogId);
  const unmet = item.controls.filter((c) => c.state === "unmet");
  return {
    severity: item.severity,
    rule: item.catalogId,
    title: Catalog.label(threat, language),
    category: item.category,
    element: element(model, item.target),
    evidence: unmet.flatMap((c) =>
      c.facts
        .filter((f) => f.state === "unmet")
        .map((f) => ({ control: c.id, fact: f.id, value: f.value, source: f.evidence })),
    ),
    recommendation: unmet.map((c) => ({
      control: c.id,
      text: Catalog.label(Catalog.control(c.id), language),
    })),
    decision: item.finding?.status || null,
  };
}

/** Controls that no declared fact could show, with how many elements depend on them. */
function unverified(items, language) {
  const counts = new Map();
  for (const item of items.filter((i) => i.state === "review")) {
    for (const c of item.controls.filter((c) => c.state === "unknown")) {
      const entry = counts.get(c.id) || {
        control: c.id,
        text: Catalog.label(Catalog.control(c.id), language),
        reason: c.facts.length ? "cannot-evaluate" : "no-fact",
        targets: new Set(),
      };
      entry.targets.add(item.target);
      counts.set(c.id, entry);
    }
  }
  return [...counts.values()]
    .map(({ targets, ...entry }) => ({ ...entry, elements: targets.size }))
    .sort((a, b) => b.elements - a.elements || a.control.localeCompare(b.control));
}

/** Context may overlap across views. Never add these counts to stack totals. */
function boundaries(model, findings) {
  const nodes = new Set(model.nodes.filter(n => !["NOT_RECORDED", "CONDITIONAL_NOT_RECORDED", "DELETE_COMPLETE"].includes(n.status)).map(n => n.id));
  const flows = new Map(model.edges.filter(e => e.kind !== "dependency").map(e => [e.id, e]));
  return model.views.filter(v => v.boundary).map(v => {
    const members = new Set(v.nodeIds.filter(id => nodes.has(id)));
    const targets = new Set([...members].map(id => "n:" + id));
    let configured = 0, proposed = 0;
    for (const id of v.boundary.flowIds) {
      const edge = flows.get(id);
      if (edge && members.has(edge.from) && members.has(edge.to)) {
        targets.add("e:" + id);
        if (edge.kind === "configured") { configured++; } else { proposed++; }
      }
    }
    const related = model.threats.filter(f => targets.has(f.target));
    const pending = related.filter(f => f.status === "open" || f.needsReview);
    const decisions = related.filter(f =>
      f.methodology === "STRIDE" && f.status !== "open" && !f.needsReview);
    return {
      id: v.id, name: v.name, ...v.boundary, nodeIds: v.nodeIds,
      configured, proposed, pendingIds: pending.map(f => f.id),
      missing: v.nodeIds.length - members.size + v.boundary.flowIds.length - configured - proposed,
      gaps: findings.filter(f => targets.has(f.element.target)).length,
      decidedCategories: [...new Set(decisions.map(f => f.category))],
      evidenceCount: decisions.filter(f => f.verification === "recorded" && f.evidence).length,
    };
  });
}

/** The report for every element of `model`, independent of saved views and of the diagram. */
export function build(model, language = "en") {
  const items = A.assess(model);
  const gaps = items.filter((i) => i.state === "gap");
  const findings = gaps
    .map((i) => finding(model, i, language))
    .sort(
      (a, b) =>
        RANKED.indexOf(a.severity) - RANKED.indexOf(b.severity) ||
        a.rule.localeCompare(b.rule) ||
        a.element.name.localeCompare(b.element.name),
    );
  const bySeverity = Object.fromEntries(
    RANKED.map((s) => [s, findings.filter((f) => f.severity === s).length]),
  );
  return {
    format: FORMAT,
    version: VERSION,
    catalog: Catalog.VERSION,
    stack: model.title,
    scope: {
      account: model.scope?.account || "",
      region: model.scope?.region || "",
      capturedAt: model.scope?.capturedAt || "",
    },
    basis: "declared-configuration",
    summary: {
      findings: bySeverity,
      toReview: items.filter((i) => i.state === "review").length,
      declared: items.filter((i) => i.state === "declared").length,
    },
    findings,
    boundaries: boundaries(model, findings),
    unverified: unverified(items, language),
  };
}

/** Markdown cell text: no table breaks, no raw HTML, no line breaks. */
function cell(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/[\r\n]+/g, " ");
}

function row(values) {
  return `| ${values.map(cell).join(" | ")} |`;
}

/** Markdown rendering; `t(key, vars)` and the label functions localize headings and values. */
export function markdown(report, { t, severity, category, status }) {
  const lines = [
    `# ${cell(t("arReportTitle"))}: ${cell(report.stack)}`,
    "",
    cell(
      [report.scope.account, report.scope.region, report.scope.capturedAt]
        .filter(Boolean)
        .join(" · "),
    ),
    "",
    `> ${cell(t("arReportBasis"))}`,
    "",
    `## ${cell(t("arReportSummary"))}`,
    "",
    row([t("arReportSeverity"), t("arReportFindings")]),
    row(["---", "---:"]),
    ...Object.entries(report.summary.findings).map(([s, n]) => row([severity(s), n])),
    "",
    cell(
      t("arReportOthers", {
        review: report.summary.toReview,
        declared: report.summary.declared,
      }),
    ),
    "",
  ];
  if (report.boundaries.length) {
    lines.push(`## ${cell(t("arBoundaries"))}`, "", cell(t("arBoundaryNote")), "");
    for (const b of report.boundaries) {
      lines.push(`### ${cell(b.stage)} · ${cell(b.name)}`, "",
        cell(b.crossing), "", cell(b.actor + " · " + b.data), "",
        ...(b.context ? [cell(b.context), ""] : []),
        cell(t("arBoundaryPending", { count: b.pendingIds.length })), "", cell(b.control),
        "", cell(b.owner + " · " + b.source), "", cell(t("arBoundaryCounts", b)),
        "", cell(t("arStrideDecisions", { count: b.decidedCategories.length, evidence: b.evidenceCount })), "");
    }
  }
  lines.push(`## ${cell(t("arReportFindings"))}`, "");
  if (report.findings.length) {
    lines.push(
      row([
        t("arReportSeverity"),
        t("arReportRule"),
        t("arReportCategory"),
        t("arReportElement"),
        t("arReportEvidence"),
        t("arReportFix"),
        t("arReportDecision"),
      ]),
      row(["---", "---", "---", "---", "---", "---", "---"]),
      ...report.findings.map((f) =>
        row([
          severity(f.severity),
          `${f.rule} ${f.title}`,
          category(f.category),
          `${f.element.name} (${f.element.type})`,
          f.evidence.map((e) => `${e.fact}=${e.value} (${e.source})`).join("; "),
          f.recommendation.map((r) => r.text).join("; "),
          f.decision ? status(f.decision) : "—",
        ]),
      ),
    );
  } else {
    lines.push(cell(t("arReportNone")));
  }
  lines.push("", `## ${cell(t("arReportUnverified"))}`, "", cell(t("arReportUnverifiedNote")), "");
  if (report.unverified.length) {
    lines.push(
      row([t("arReportControl"), t("arReportReason"), t("arReportCount")]),
      row(["---", "---", "---:"]),
      ...report.unverified.map((u) =>
        row([`${u.control} ${u.text}`, t("arReportReason_" + u.reason), u.elements]),
      ),
    );
  } else {
    lines.push(cell(t("arReportNone")));
  }
  return lines.join("\n") + "\n";
}

/** Keep accepted gaps in the report, but prioritize only decisions still due. */
export function priority(findings, threats) {
  const stale = new Set(threats.filter((f) => f.needsReview).map((f) => JSON.stringify([f.target, f.catalogId])));
  return findings.find((f) =>
    !f.decision || f.decision === "open" || stale.has(JSON.stringify([f.element.target, f.rule])),
  );
}
