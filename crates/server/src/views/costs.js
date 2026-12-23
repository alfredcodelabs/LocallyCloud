// Compare two snapshots of today's counters without resetting shared history.
export function measuredRun(before, after) {
  const keys = ["accountId", "region", "stack", "start", "catalogId", "omitted"];
  if (keys.some(key => before[key] !== after[key])) return null;
  const id = row => JSON.stringify([row.service, row.operation, row.resource, row.sourceArn]);
  const previous = new Map(before.rows.map(row => [id(row), row]));
  const rows = [];
  let requests = 0, pricedRequests = 0, total = 0;
  for (const row of after.rows) {
    const old = previous.get(id(row));
    previous.delete(id(row));
    const usage = {};
    for (const [key, value] of Object.entries(row.usage)) {
      usage[key] = value - (old?.usage[key] ?? 0);
      if (usage[key] < 0) return null;
    }
    if (!usage.requests) continue;
    // Hourly maxima depend on traffic outside the sample within the same hour.
    if (row.service === "elasticloadbalancing" && row.operation === "LcuUsage") {
      requests += usage.requests;
      rows.push({ ...row, usage, usd: null, pricedRequests: 0, advice: null });
      continue;
    }
    const valued = row.pricedRequests ?? (row.usd == null ? 0 : row.usage.requests);
    const priorValued = old?.pricedRequests ?? (old?.usd == null ? 0 : old.usage.requests);
    const covered = valued - priorValued;
    if (covered < 0 || covered > usage.requests) return null;
    const usd = !covered || row.usd == null ? null : row.usd - (old?.usd ?? 0);
    if (usd != null) {
      if (usd < 0) return null;
      pricedRequests += covered;
      total += usd;
    }
    requests += usage.requests;
    rows.push({ ...row, usage, usd, pricedRequests: covered, advice: null });
  }
  if (previous.size || after.unassigned < before.unassigned) return null;
  return { ...after, rows, requests, pricedRequests, usd: pricedRequests ? total : null,
    unassigned: after.unassigned - before.unassigned, daily: [], spike: false };
}

const isPoll = row => row.service === "sqs" && row.operation === "ReceiveMessage";

const units = [
  ["sqs", "sqs", "SQS · Standard"],
  ["lambda", "lambda", "Lambda"],
  ["lambda", "memory", "Lambda · MiB"],
  ["lambda", "duration", "Lambda · ms"],
  ["dynamodb", "dbRead", "DynamoDB · RRU"],
  ["dynamodb", "dbWrite", "DynamoDB · WRU"],
  ["s3", "s3Write", "S3 · PUT"],
  ["s3", "s3Read", "S3 · GET"],
  ["sns", "sns", "SNS · Publish"],
  ["events", "eventChunks", "EventBridge · 64 KiB"],
  ["apigateway", "restRequests", "API Gateway · REST"],
  ["apigateway", "httpRequests", "API Gateway · HTTP units"],
  ["secretsmanager", "secretCalls", "Secrets Manager · API calls"],
  ["kms", "keyCalls", "KMS · Symmetric calls"],
  ["logs", "logKiB", "CloudWatch Logs · KiB"],
  ["firehose", "firehoseKiB", "Firehose · Billed KiB"],
];

// Editable example of one queue consumer. Resource counts never multiply usage.
export function exampleUnits(inventory) {
  const present = service => !inventory || inventory[service] > 0;
  return { sqs: present("sqs") ? 3 : 0, lambda: present("lambda") ? 1 : 0,
    memory: 512, duration: 100, dbWrite: present("dynamodb") ? 1 : 0,
    dbRead: 0, s3Write: 0, s3Read: 0, sns: 0, eventChunks: 0, restRequests: 0,
    httpRequests: 0, secretCalls: 0, keyCalls: 0, logKiB: 0, firehoseKiB: 0 };
}

export function exampleRows(values, rates, arm) {
  const rows = [];
  for (const [service, key, label] of units) {
    const n = values[key];
    if (!Number.isFinite(n) || n < 0 || n > 1e9) return null;
    if (!n || key === "memory" || key === "duration") continue;
    let price = rates[key];
    let operation = label;
    if (key === "lambda") {
      if (values.memory < 128 || values.memory > 10240 || values.duration < 1 || values.duration > 900000) return null;
      const rate = arm ? "lambdaArm" : "lambda";
      if (rates[rate] == null || rates[rate + "Time"] == null) return null;
      price = rates[rate] + rates[rate + "Time"] * values.memory * values.duration / 1024000;
      operation = "Lambda · " + (arm ? "ARM64" : "x86_64") + " · " + values.memory + " MiB · " + values.duration + " ms";
    }
    if (price == null) return null;
    rows.push({ service, operation, usd: n * price, usage: { requests: n } });
  }
  return rows;
}

// USD per input unit for us-east-1. Sources and assumptions are in docs/FINOPS.md.
const supplemental = [
  ["CloudTrail", "trailCopies", 0.10 / 100000, "reviewTrail"],
  ["Step Functions Express", "expressRuns", 1 / 1000000, "reviewStates"],
  ["Step Functions Express", "expressTime", 0.00001667, "reviewStates"],
];

export function forecast(rows, sample, volume, days, extras = {}, resources = []) {
  if (!Number.isSafeInteger(volume) || volume < 0 || volume > 1e9 ||
      ![1, 7, 30].includes(days)) return null;
  const validSample = Number.isSafeInteger(sample) && sample > 0 && sample <= 1e9;
  if (volume > 0 && !validSample) return null;
  const eventsPerUnit = 30 / days;
  const events = volume * eventsPerUnit;
  const services = new Map(), hops = [];
  let usageRate = null, extraRate = 0, fixed = 0;
  function add(service, driver, cost, review, units) {
    const group = services.get(service) || { service, cost: 0, peak: -1, lines: [] };
    group.lines.push({ driver, cost, units });
    group.cost += cost;
    if (cost > group.peak) Object.assign(group, { peak: cost, driver, review });
    services.set(service, group);
  }
  for (const resource of resources) {
    if (!resource.active || resource.monthlyUsd == null) continue;
    fixed += resource.monthlyUsd;
    add(resource.service, "costResourceKind_" + (resource.kind ?? "secret"),
      resource.monthlyUsd, undefined, resource.active);
  }
  for (const row of rows) {
    if (!validSample || isPoll(row)) continue;
    if (row.sourceArn) {
      hops.push({ source: row.sourceArn, service: row.service, target: row.resource,
        operation: row.operation, perEvent: row.usage.requests / sample,
        cost: row.usd == null ? null : row.usd / sample * events });
    }
    if (row.usd == null) continue;
    const driver = [row.operation, row.resource].filter(Boolean).join(" · ");
    const perEvent = row.usd / sample;
    const amount = perEvent * events;
    usageRate = (usageRate ?? 0) + perEvent;
    add(row.service, driver, amount, "review_" + row.service, row.usage?.requests / sample * events);
  }
  for (const [service, key, rate, review] of supplemental) {
    const units = extras[key] ?? 0;
    if (!Number.isFinite(units) || units < 0 || units > 1e9) return null;
    if (units) {
      extraRate += units * rate;
      add(service, key, units * events * rate, review, units * events);
    }
  }
  const ranked = [...services.values()].sort((a, b) => b.cost - a.cost);
  const total = ranked.reduce((sum, item) => sum + item.cost, 0);
  hops.sort((a, b) => (b.cost ?? -1) - (a.cost ?? -1) || b.perEvent - a.perEvent);
  return { events, eventsPerUnit, ranked, hops, fixed, usageRate, extraRate,
    base: usageRate == null ? null : usageRate * events, extra: extraRate * events,
    total: ranked.length ? total : null };
}

const trafficScenarios = [100_000, 300_000, 500_000, 800_000, 1_000_000];

export function compareTraffic(model, selected) {
  return trafficScenarios.map(volume => {
    const events = volume * model.eventsPerUnit;
    const base = model.usageRate == null ? null : model.usageRate * events;
    const extra = model.extraRate * events;
    return { volume, base, extra,
      total: volume === selected ? model.total : model.fixed + (base ?? 0) + extra };
  });
}

function simulator(data, ui, run) {
  const { h, t, msg, fmtInt, serviceName } = ui;
  const choice = (value, text) => h("option", { value, text });
  const field = (label, control) => h("label", null, t(label), control);
  const volume = h("select", { id: "cost-volume" },
    trafficScenarios.map(n => choice(n, fmtInt(n))));
  const cadence = h("select", { id: "cost-cadence" },
    choice(30, t("perMonth")), choice(7, t("perWeek")), choice(1, t("perDay")));
  const sample = h("input", { type: "number", id: "cost-sample", min: 1, max: 1e9, placeholder: "1, 10, 100…" });
  const measured = data.rows.some(row => !isPoll(row) && row.usd != null);
  const mode = h("select", { id: "cost-mode" }, choice("observed", t("fromSample")),
    data.published ? choice("example", t("fromExample")) : null);
  if (data.published && !run && !measured) mode.value = "example";
  const fields = h("div", { cls: "cost-fields" }, field("forecastBasis", mode),
    field("targetEvents", volume), field("cadence", cadence));
  const sampleField = field("sampleEvents", sample);
  const defaults = exampleUnits(data.inventory);
  const controls = new Map();
  const arch = h("select", { id: "cost-arch" }, choice("arm", "ARM64"), choice("x86", "x86_64"));
  const params = h("div", { cls: "cost-fields" });
  for (const [, key, label] of units) {
    const input = h("input", { type: "number", min: 0, step: "any", max: 1e9, value: defaults[key], id: "units-" + key });
    controls.set(key, input);
    params.append(h("label", null, label, input));
    if (key === "lambda") params.append(h("label", null, "Lambda · CPU", arch));
  }
  const example = h("details", null, h("summary", { text: t("exampleInputs") }),
    msg("exampleHint"), params);
  const sampleBox = h("div", { cls: "cost-fields" }, sampleField);
  const switchMode = () => {
    example.hidden = mode.value !== "example";
    sampleBox.hidden = !example.hidden;
  };
  const inputs = new Map();
  const assumptions = h("details", null, h("summary", { text: t("indirect") }), msg("indirectHint"));
  if (data.region === "us-east-1") {
    const extras = h("div", { cls: "cost-fields" });
    for (const [service, key] of supplemental) {
      const input = h("input", { type: "number", min: 0, max: 1e9, step: "any", placeholder: "—" });
      inputs.set(key, input);
      extras.append(h("label", null, service + " · " + t(key), input));
    }
    assumptions.append(extras);
  } else {
    assumptions.append(msg("extraRegion"));
  }
  const historyRows = ui.historyRows;
  const signed = new Intl.NumberFormat(ui.lang, { style: "currency", currency: "USD", signDisplay: "exceptZero", maximumFractionDigits: 4 });
  const basis = h("div", { cls: "cost-basis" });
  const budget = h("input", { type: "number", min: 0, step: "any", id: "cost-budget", placeholder: "100" });
  const budgetField = field("costLimit", budget);
  const budgetInfo = h("span", { role: "status" });
  const totals = h("div", { "aria-live": "polite" });
  const result = h("div");
  const money = new Intl.NumberFormat(ui.lang, { style: "currency", currency: "USD", maximumFractionDigits: 4 });
  const usd = n => n > 0 && n < 0.0001 ? "< " + money.format(0.0001) : money.format(n);
  const share = new Intl.NumberFormat(ui.lang, { style: "percent", maximumFractionDigits: 1 });
  function refresh() {
    totals.replaceChildren();
    basis.replaceChildren();
    ui.setImpacts(null);
    switchMode();
    const extras = {};
    for (const [key, input] of inputs) {
      if (input.value || input.validity.badInput) extras[key] = input.valueAsNumber;
    }
    const manual = mode.value === "example";
    const rows = manual ? exampleRows(Object.fromEntries([...controls].map(([key, input]) =>
      [key, input.valueAsNumber])), data.unitRates, arch.value === "arm") : data.rows;
    if (!rows) {
      result.replaceChildren(msg("invalidUnits"));
      return;
    }
    const traffic = Number(volume.value);
    const model = forecast(rows, manual ? 1 : sample.valueAsNumber,
      traffic, Number(cadence.value), extras, data.resourceCosts);
    if (!model) {
      result.replaceChildren(msg(manual || sample.value ? "invalidForecast" : "sampleHint"));
      return;
    }
    const routes = [];
    if (model.hops.length) {
      const decimal = new Intl.NumberFormat(ui.lang, { maximumSignificantDigits: 4 });
      const list = h("ol", { cls: "cost-hops" });
      const render = hop => h("li", null,
        h("b", { text: hop.cost == null ? t("unpriced") : usd(hop.cost) }),
        h("span", { text: " · " + decimal.format(hop.perEvent) + " " + t(hop.perEvent === 1 ? "callPerEvent" : "callsPerEvent") }),
        h("div", { text: hop.source + " → " + serviceName(hop.service) + " · " +
          [hop.operation, hop.target].filter(Boolean).join(" · ") }));
      let shown = 0;
      const more = h("button", { type: "button", text: t("loadMore"), onclick: append });
      function append() {
        const batch = model.hops.slice(shown, shown + 5);
        list.append(...batch.map(render));
        shown += batch.length;
        more.hidden = shown >= model.hops.length;
      }
      append();
      routes.push(h("h3", { text: t("costHops") }), msg("hopHint"), list, more);
    }
    if (model.total == null) {
      result.replaceChildren(msg("noForecast"), ...routes);
      return;
    }
    const lead = model.ranked[0];
    const ratio = item => model.total ? item.cost / model.total : 0;
    const summary = h("div", { cls: "stats cost-summary" }, [
      [usd(model.total), t("estimatedMonth")],
      [model.events ? usd(model.total / model.events * 1000) : "—", t("perThousand")],
      [fmtInt(Math.round(model.events)), t("monthEvents")],
      [serviceName(lead.service), t("costLeader") + " · " + share.format(ratio(lead))]
    ].map(([value, text]) => h("div", { cls: "stat" }, h("b", { text: value }), h("span", { text }))));
    if (model.fixed) {
      summary.append(h("div", { cls: "stat" }, h("b", { text: usd(model.fixed) }),
        h("span", { text: t("costResourceTime") })));
    }
    const warning = h("span", { cls: "cost-note", text: t("costPartial") });
    totals.replaceChildren(summary);
    const fmtDriver = driver => inputs.has(driver) || driver.startsWith("costResourceKind_") ? t(driver) : driver;
    const breakdown = h("div", { cls: "cost-bars" }, h("h3", { text: t("costByService") }));
    const serviceKeys = { "CloudWatch Logs": "logs", "CloudTrail": "cloudtrail", KMS: "kms",
      EventBridge: "events", "Step Functions Express": "states" };
    const impacts = new Map();
    const decimal = new Intl.NumberFormat(ui.lang, { maximumSignificantDigits: 5 });
    const rate = new Intl.NumberFormat(ui.lang, { style: "currency", currency: "USD", maximumSignificantDigits: 6 });
    for (const item of model.ranked) {
      const fraction = ratio(item);
      const key = serviceKeys[item.service] || item.service;
      impacts.set(key, { share: share.format(fraction), leader: item === lead });
      const icon = ui.serviceLabel(key).filter(node => typeof node !== "string");
      const row = h("details", null, h("summary", null,
        h("span", { cls: "cost-name" }, ...icon, serviceName(item.service)),
        h("progress", { value: fraction, max: 1, "aria-label": serviceName(item.service) }),
        h("span", { text: share.format(fraction) }), h("strong", { text: usd(item.cost) })));
      row.ontoggle = () => {
        if (!row.open || row.childElementCount > 1) return;
        row.append(h("ul", null, item.lines.map(line =>
          h("li", null, h("strong", { text: fmtDriver(line.driver) }),
            " · " + usd(line.cost), line.units > 0 ? " · " + decimal.format(line.units) + " × " +
              rate.format(line.cost / line.units) + " " + t("costEach") : ""))));
      };
      breakdown.append(row);
    }
    if (data.stack) {
      ui.setImpacts(impacts);
      breakdown.append(ui.link(ui.contextual(ui.homePath() + "architecture/" + encodeURIComponent(ui.stackName)),
        t("costDetailsMap")));
    }
    const grid = h("div", { cls: "cost-compare" }, h("h3", { text: t("costCompare") }),
      h("div", { cls: "cost-line dim" }, [cadence.selectedOptions[0].textContent, t("costBase"), t("costExtra"), t("costTotal")]
        .map(text => h("span", { text }))));
    for (const line of compareTraffic(model, traffic)) {
      const pick = h("button", { type: "button", text: fmtInt(line.volume), "aria-pressed": String(line.volume === traffic),
        onclick: () => {
          if (traffic === line.volume) return;
          volume.value = line.volume;
          refresh();
          volume.focus({ preventScroll: true });
        } });
      grid.append(h("div", { cls: "cost-line" }, pick,
        h("span", { text: line.base == null ? "—" : usd(line.base), title: line.base == null ? t("costNoBase") : null }),
        h("span", { text: usd(line.extra) }), h("strong", { text: usd(line.total) })));
    }
    const advice = h("div", { cls: "cost-advice" }, h("h3", { text: t("costAdvice") }),
      model.ranked.slice(0, 3).map(item => h("article", null,
        h("strong", { text: serviceName(item.service) }), " · ", fmtDriver(item.driver),
        h("p", { text: t(item.review) }), h("span", { text: t("saveQuarter", { amount: usd(item.cost / 4) }) }))));
    function updateBudget() {
      const limit = budget.valueAsNumber;
      const difference = limit - model.total;
      budgetInfo.className = difference < 0 || !budget.validity.valid ? "b-bad" : "";
      budgetInfo.textContent = budget.validity.badInput || limit <= 0 ? t("costInvalidBudget") :
        budget.value ? t(difference < 0 ? "costOver" : "costLeft", { amount: usd(Math.abs(difference)) }) : "";
    }
    updateBudget();
    budget.oninput = event => {
      event.stopPropagation();
      updateBudget();
    };
    const saved = h("div", { cls: "cost-saved" });
    const save = h("button", { type: "button", text: t("costSave"), onclick: () => {
      historyRows.unshift({ name: ui.stackName || t("allStacks"), traffic, days: cadence.value, total: model.total,
        basis: mode.value, extras: model.extra });
      historyRows.splice(4);
      showSaved();
    } });
    function showSaved() {
      saved.replaceChildren();
      if (!historyRows.length) return;
      saved.append(h("h4", { text: t("costSaved") }), h("div", { cls: "dim", text: t("costDelta") }),
        ...historyRows.map(entry => h("div", { cls: "cost-entry" },
          h("span", { text: [entry.name, t(entry.basis === "example" ? "fromExample" : "fromSample"),
            fmtInt(entry.traffic), t({ 1: "perDay", 7: "perWeek", 30: "perMonth" }[entry.days]),
            t("costExtra") + " " + usd(entry.extras)].join(" · ") }),
          h("b", { text: usd(entry.total) }), h("span", { text: signed.format(model.total - entry.total) }))),
        h("button", { type: "button", cls: "cost-quiet", text: t("costClear"), onclick: () => {
          historyRows.length = 0;
          showSaved();
          save.focus();
        } }));
    }
    showSaved();
    const terms = manual ? rows.map(row => decimal.format(row.usage.requests) + " × " + row.operation).join(" · ") :
      t("sampleEvents") + " · " + fmtInt(sample.valueAsNumber);
    const activeExtras = Object.entries(extras).filter(([, n]) => n > 0).map(([key, n]) => decimal.format(n) + " × " + t(key));
    basis.replaceChildren(warning, manual ? t("costPerEvent") + " · " : " ", [terms, ...activeExtras].filter(Boolean).join(" · "));
    result.replaceChildren(h("div", { cls: "cost-pair" }, breakdown, grid),
      h("div", { cls: "cost-actions" }, save, budgetField, budgetInfo), saved, advice, ...routes,
      manual ? msg("exampleLimits") : msg("forecastLimits", {
        n: fmtInt(data.requests - data.pricedRequests) }));
  }
  const section = h("section", { cls: "cost-forecast", oninput: refresh },
    h("h3", { text: t("costSimulate") }), fields, sampleBox, totals, basis, h("div", { cls: "cost-controls" }, example, assumptions), result);
  refresh();
  return section;
}

// These charges need their own usage dimensions even when the service is detected.
export function relatedCharges({ inventory, rows }) {
  const hasUsage = service => rows.some(row => row.service === service);
  return [
    inventory?.logs || hasUsage("logs") ? "costGapLogStorage" : null,
    inventory?.monitoring || hasUsage("monitoring") || hasUsage("cloudwatch") ? "costGapMonitoring" : null,
    inventory?.ec2 || inventory?.elasticloadbalancing || hasUsage("ec2") || hasUsage("elasticloadbalancing") ?
      "costGapNetwork" : null,
  ].filter(Boolean);
}

// Scoped workload report. Simulation never writes state or sends workload data to AWS.
export function mount(root, ui) {
  const { t, h, table, call, msg, fmtInt, fmtBytes, signal, serviceName, link, contextual, servicePath } = ui;
  const money = new Intl.NumberFormat(ui.lang, { style: "currency", currency: "USD", maximumFractionDigits: 10 });
  const usd = (amount) => amount == null ? t("unpriced") : money.format(amount);
  const days = h("select", { "aria-label": t("costPeriod") }, [1, 7, 30, 90].map(n =>
    h("option", { value: n, text: n === 1 ? t("costToday") : t("costScope", { n }) })));
  const options = h("select", { id: "cost-stacks", "aria-label": t("stacks") },
    h("option", { value: "", text: t("allStacks") }), h("option", { value: "*", text: t("otherStack") }));
  const stack = h("input", { hidden: !ui.stack, type: "search", maxlength: 1024, value: ui.stack,
    placeholder: t("costStack"), "aria-label": t("costStack") });
  const submit = h("button", { type: "submit", text: t("refresh") });
  const output = h("div");
  const measure = h("button", { type: "button", text: t("costStart"), onclick: () => load(true) });
  const form = h("form", { cls: "toolbar", onsubmit: e => { e.preventDefault(); load(); } }, options, stack, days, submit, measure);
  root.replaceChildren(form, output);
  if (ui.stack) options.value = "*";
  options.onchange = () => {
    stack.hidden = options.value !== "*";
    stack.value = stack.hidden ? options.value : "";
    if (!stack.hidden) stack.focus();
    else load();
  };
  // Stack discovery is optional. Profiles without ListStacks can still type an authorized name.
  async function listStacks() {
    let token;
    const names = new Set();
    for (let page = 0; page < 20; page++) {
      const response = await ui.api("cloudformation", "ListStacks", { NextToken: token });
      if (signal.aborted) return;
      for (const item of response.StackSummaries || []) {
        if (item.StackStatus !== "DELETE_COMPLETE" && item.StackName) names.add(item.StackName);
      }
      token = response.NextToken;
      if (!token) break;
    }
    for (const name of [...names].sort()) {
      options.insertBefore(h("option", { value: name, text: name }), options.lastChild);
    }
    if (names.has(stack.value)) {
      options.value = stack.value;
      stack.hidden = true;
    }
  }
  listStacks().catch(() => { /* Manual entry remains available. */ });
  days.onchange = () => load();
  let baseline = null;
  async function load(measuring = false) {
    if (measure.disabled || (baseline && !measuring)) return;
    const name = stack.value.trim();
    output.replaceChildren(h("p", { role: "status", text: t("loading") }));
    days.disabled = options.disabled = stack.disabled = submit.disabled = measure.disabled = true;
    try {
      const data = await call("/_locallycloud/costs", { method: "POST",
        signal: AbortSignal.any([signal, AbortSignal.timeout(35000)]),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...ui.readContext(), days: measuring ? 1 : Number(days.value), stack: name || undefined }) });
      if (signal.aborted) return;
      history.replaceState(null, "", contextual(ui.homePath() + "billing/" + encodeURIComponent(name)));
      if (!measuring) {
        draw(data, name, false);
      } else if (!baseline) {
        baseline = data;
        measure.textContent = t("costStop");
        output.replaceChildren(h("p", { role: "status", text: t("costRecording") }));
      } else {
        const run = measuredRun(baseline, data);
        baseline = null;
        measure.textContent = t("costStart");
        if (run) draw(run, name, true);
        else output.replaceChildren(msg("costInvalid"));
      }
    } catch (error) {
      if (!signal.aborted) output.replaceChildren(ui.errBox(error));
    } finally {
      measure.disabled = false;
      days.disabled = options.disabled = stack.disabled = submit.disabled = !!baseline;
    }
  }
  function draw(data, name, run) {
    const scopeKey = JSON.stringify([data.accountId, data.region, ui.readContext().profile]);
    const historyRows = ui.comparisons.get(scopeKey) || [];
    ui.comparisons.set(scopeKey, historyRows);
    const context = { ...ui, stackName: name, historyRows, setImpacts: impacts => ui.setImpacts(name, impacts) };
    const scope = [data.accountId, data.region, name, data.days === 1 ? data.start : data.start + " · " + t("days", { n: data.days })].filter(Boolean).join(" / ");
    const stat = (label, value) => h("div", { cls: "stat" }, value, h("span", { text: t(label) }));
    const stats = h("section", { cls: "stats" },
      stat(run ? "costRun" : "costObserved", h("b", { text: usd(data.usd) })),
      stat("costCoverage", h("b", { text: fmtInt(data.pricedRequests) + " / " + fmtInt(data.requests) })));
    if (!run && data.resourceUsd != null) {
      stats.append(stat("costResourceTime", h("b", { text: usd(data.resourceUsd) })));
    }
    const groups = new Map(), advice = [];
    for (const row of data.rows) {
      const entry = groups.get(row.service) || { requests: 0, priced: 0, usd: null };
      entry.requests += row.usage.requests;
      if (row.usd != null) {
        entry.usd = (entry.usd || 0) + row.usd;
        entry.priced += row.usage.requests;
      }
      groups.set(row.service, entry);
      if (row.advice) advice.push(h("li", null, h("strong", { text: row.resource || serviceName(row.service) }), " · ", t("cost_" + row.advice)));
    }
    const service = key => link(contextual(servicePath(key)), serviceName(key));
    const rank = (a, b) => (b.usd ?? -1) - (a.usd ?? -1);
    const detail = h("details", null, h("summary", { text: t("costDetails") }));
    detail.ontoggle = () => {
      if (!detail.open || detail.childElementCount > 1) return;
      detail.append(table(["service", "costCaller", "resource", "operation", "requests|num", "errors|num", "costBytes|num", "cost|num"],
        data.rows.sort(rank).map(row => [service(row.service), row.sourceArn, row.resource, row.operation, fmtInt(row.usage.requests),
          fmtInt(row.usage.errors), fmtBytes(row.usage.bytesIn), usd(row.usd)])));
    };
    const polls = data.rows.filter(isPoll).reduce((n, row) => n + row.usage.requests, 0);
    const labels = { eventSources: t("eventMappings"), monitoring: t("costAlarms") };
    const badges = counts => Object.entries(counts || {})
      .sort((a, b) => b[1] - a[1])
      .map(([key, count]) => h("span", { text: fmtInt(count) + " " + (labels[key] || serviceName(key)) }));
    const info = [h("p", { cls: "dim", text: scope })];
    const inventory = badges(data.inventory);
    const missing = badges(data.withoutPhysicalId);
    if (inventory.length) info.push(h("div", { cls: "cost-inventory" }, inventory));
    if (missing.length) info.push(h("details", null, h("summary", { text: t("costExcluded") }),
      h("div", { cls: "cost-inventory" }, missing)));
    const pollNote = polls ? h("p", { cls: "cost-polls", text: t("pollNotice", { n: fmtInt(polls) }) }) : null;
    const content = [simulator(data, context, run)];
    if (data.loggedWorkflows) content.push(msg("loggedFlows", { n: fmtInt(data.loggedWorkflows) }));
    content.push(h("details", null, h("summary", { text: t("costScopeInfo") +
      (missing.length ? " · " + t("costExcluded") : "") }), ...info),
      h("h3", { text: t("actualUsage") }), stats,
      h("details", null, h("summary", { text: t("costMethod") }),
        data.published ? msg("costSource", { date: new Intl.DateTimeFormat(ui.lang, { timeZone: "UTC" }).format(new Date(data.published)) }) : null,
        msg("costModel")));
    if (pollNote) content.push(pollNote);
    const charges = relatedCharges(data);
    if (charges.length) {
      content.push(h("details", null, h("summary", { text: t("costRelatedCharges") }),
        h("ul", null, charges.map(key => h("li", { text: t(key) })))));
    }
    if (run && !data.requests) content.push(msg("costEmptyRun"));
    if (!data.published) content.push(msg("costMissing", { region: data.region }));
    const missingResourceCharges = new Set(data.resourceCosts
      ?.map(row => row.unpricedReason).filter(Boolean));
    for (const reason of missingResourceCharges) {
      content.push(msg("costResourceGap_" + reason));
    }
    if (["processedBytesOnly", "mixed"].includes(data.albTrafficCoverage)) {
      content.push(msg("costAlbProcessedBytesOnly"));
    }
    if (run && ["hourlyLcu", "mixed"].includes(data.albTrafficCoverage)) {
      content.push(msg("costAlbSample"));
    }
    if (name) content.push(msg("costUnassigned", { n: fmtInt(data.unassigned) }));
    if (data.omitted) content.push(msg("costOmitted", { n: fmtInt(data.omitted) }));
    if (data.spike) content.push(h("p", { cls: "notice", role: "status", text: t("costSpike") }));
    content.push(table(["service", "costFraction|num", "cost|num"],
      [...groups].sort((a, b) => rank(a[1], b[1])).map(([key, g]) =>
        [service(key), fmtInt(g.priced) + " / " + fmtInt(g.requests), usd(g.usd)])));
    if (advice.length) content.push(h("h3", { text: t("costAdvice") }), h("ul", null, advice));
    if (data.rows.length) content.push(detail);
    if (data.daily.length) content.push(h("details", null, h("summary", { text: t("costDaily") }),
      table(["costDay", "cost|num"], data.daily.map(d => [d.day, usd(d.usd)]))));
    output.replaceChildren(...content);
  }
  load();
}
