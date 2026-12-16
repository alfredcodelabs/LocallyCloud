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
    const usd = row.usd == null ? null : row.usd - (old?.usd ?? 0);
    if (usd != null) {
      if (usd < 0) return null;
      pricedRequests += usage.requests;
      total += usd;
    }
    requests += usage.requests;
    rows.push({ ...row, usage, usd, advice: null });
  }
  if (previous.size || after.unassigned < before.unassigned) return null;
  return { ...after, rows, requests, pricedRequests, usd: pricedRequests ? total : null,
    unassigned: after.unassigned - before.unassigned, daily: [], spike: false };
}

// USD per input unit for us-east-1. Sources and assumptions are in docs/FINOPS.md.
const supplemental = [
  ["CloudWatch Logs", "logKiB", 0.50 / 1048576, "reviewLogs"],
  ["CloudTrail", "trailCopies", 0.10 / 100000, "reviewTrail"],
  ["KMS", "keyCalls", 0.03 / 10000, "reviewKms"],
  ["EventBridge", "customEvents", 1 / 1000000, "reviewBus"],
  ["Step Functions Express", "expressRuns", 1 / 1000000, "reviewStates"],
  ["Step Functions Express", "expressTime", 0.00001667, "reviewStates"],
];

export function forecast(rows, sample, volume, days, extras = {}) {
  if (![volume, sample].every(n => Number.isSafeInteger(n) && n > 0 && n <= 1e9) ||
      ![1, 7, 30].includes(days)) return null;
  const events = volume * 30 / days;
  const services = new Map(), hops = [];
  function add(service, driver, cost, review) {
    const group = services.get(service) || { service, cost: 0, peak: -1 };
    group.cost += cost;
    if (cost > group.peak) Object.assign(group, { peak: cost, driver, review });
    services.set(service, group);
  }
  for (const row of rows) {
    if (row.sourceArn) {
      hops.push({ source: row.sourceArn, service: row.service, target: row.resource,
        operation: row.operation, perEvent: row.usage.requests / sample,
        cost: row.usd == null ? null : row.usd / sample * events });
    }
    if (row.usd == null) continue;
    const driver = [row.operation, row.resource].filter(Boolean).join(" · ");
    add(row.service, driver, row.usd / sample * events, "review_" + row.service);
  }
  for (const [service, key, rate, review] of supplemental) {
    const units = extras[key] ?? 0;
    if (!Number.isFinite(units) || units < 0 || units > 1e9) return null;
    if (units) add(service, key, units * events * rate, review);
  }
  const ranked = [...services.values()].sort((a, b) => b.cost - a.cost);
  const total = ranked.reduce((sum, item) => sum + item.cost, 0);
  hops.sort((a, b) => (b.cost ?? -1) - (a.cost ?? -1) || b.perEvent - a.perEvent);
  return { events, ranked, hops, total: ranked.length ? total : null };
}

function simulator(data, ui) {
  const { h, t, msg, fmtInt, serviceName, table } = ui;
  const choice = (value, text) => h("option", { value, text });
  const field = (label, control) => h("label", null, t(label), control);
  const volume = h("select", { id: "cost-volume" },
    [100000, 1000000, 10000, 10000000].map(n => choice(n, fmtInt(n))), choice("custom", t("customVolume")));
  const custom = h("input", { type: "number", min: 1, max: 1e9, hidden: true, "aria-label": t("customVolume") });
  const cadence = h("select", { id: "cost-cadence" },
    choice(1, t("perDay")), choice(7, t("perWeek")), choice(30, t("perMonth")));
  const sample = h("input", { type: "number", id: "cost-sample", min: 1, max: 1e9, placeholder: "1, 10, 100…" });
  const fields = h("div", { cls: "cost-fields" }, field("sampleEvents", sample),
    field("targetEvents", volume), custom, field("cadence", cadence));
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
  const result = h("div", { "aria-live": "polite" });
  const money = new Intl.NumberFormat(ui.lang, { style: "currency", currency: "USD", maximumFractionDigits: 4 });
  const usd = n => n > 0 && n < 0.0001 ? "< " + money.format(0.0001) : money.format(n);
  function refresh() {
    custom.hidden = volume.value !== "custom";
    const extras = {};
    for (const [key, input] of inputs) {
      if (input.value || input.validity.badInput) extras[key] = input.valueAsNumber;
    }
    const model = forecast(data.rows, sample.valueAsNumber,
      custom.hidden ? Number(volume.value) : custom.valueAsNumber, Number(cadence.value), extras);
    if (!model) {
      result.replaceChildren(msg(sample.value ? "invalidForecast" : "sampleHint"));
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
    const summary = h("div", { cls: "stats" }, [
      [usd(model.total), "estimatedMonth"], [fmtInt(Math.round(model.events)), "monthEvents"],
      [usd(model.total / model.events * 1000), "perThousand"]
    ].map(([value, label]) => h("div", { cls: "stat" }, h("b", { text: value }), h("span", { text: t(label) }))));
    const recommendations = model.ranked.slice(0, 3).map(item => h("li", null,
      h("strong", { text: serviceName(item.service) }), " · ", t(item.review), " ",
      t("saveQuarter", { amount: usd(item.cost / 4) })));
    const breakdown = table(["service", "driver", "share|num", "estimatedMonth|num"], model.ranked.map(item => [
      serviceName(item.service), h("span", { text: inputs.has(item.driver) ? t(item.driver) : item.driver }),
      new Intl.NumberFormat(ui.lang, { style: "percent", maximumFractionDigits: 1 }).format(item.cost / model.total),
      usd(item.cost)]));
    result.replaceChildren(summary, breakdown, ...routes, h("h3", { text: t("costAdvice") }), h("ul", null, recommendations),
      msg("forecastLimits", { n: fmtInt(data.requests - data.pricedRequests) }));
  }
  const section = h("section", { cls: "cost-forecast", oninput: refresh },
    h("h3", { text: t("costSimulate") }), fields, assumptions, result);
  refresh();
  return section;
}

// Scoped workload report. Simulation never writes state or sends workload data to AWS.
export function mount(root, ui) {
  const { t, h, table, call, msg, fmtInt, fmtBytes, signal, serviceName, link, contextual, servicePath } = ui;
  const money = new Intl.NumberFormat(ui.lang, { style: "currency", currency: "USD", maximumFractionDigits: 10 });
  const usd = (amount) => amount == null ? t("unpriced") : money.format(amount);
  const days = h("select", { "aria-label": t("costPeriod") }, [1, 7, 30, 90].map(n =>
    h("option", { value: n, text: n === 1 ? t("costToday") : t("costScope", { n }) })));
  const options = h("datalist", { id: "cost-stacks" });
  const stack = h("input", { list: options.id, type: "search", maxlength: 1024, value: ui.stack,
    placeholder: t("costStack"), "aria-label": t("costStack") });
  const submit = h("button", { type: "submit", text: t("refresh") });
  const output = h("div");
  const measure = h("button", { type: "button", text: t("costStart"), onclick: () => load(true) });
  const form = h("form", { cls: "toolbar", onsubmit: e => { e.preventDefault(); load(); } }, days, stack, submit, measure);
  root.replaceChildren(form, options, output);
  // Stack discovery is optional. Profiles without ListStacks can still type an authorized name.
  ui.api("cloudformation", "ListStacks").then(response => {
    if (signal.aborted) return;
    for (const item of response.StackSummaries || []) {
      if (item.StackStatus !== "DELETE_COMPLETE") options.append(h("option", { value: item.StackName }));
    }
  }).catch(() => {});
  days.onchange = () => load();
  let baseline = null;
  async function load(measuring = false) {
    if (measure.disabled || (baseline && !measuring)) return;
    const name = stack.value.trim();
    output.replaceChildren(h("p", { role: "status", text: t("loading") }));
    days.disabled = stack.disabled = submit.disabled = measure.disabled = true;
    try {
      const data = await call("/_locallycloud/costs", { method: "POST", signal,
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
      days.disabled = stack.disabled = submit.disabled = !!baseline;
    }
  }
  function draw(data, name, run) {
    const scope = [data.accountId, data.region, name, data.days === 1 ? data.start : data.start + " · " + t("days", { n: data.days })].filter(Boolean).join(" / ");
    const stat = (label, value) => h("div", { cls: "stat" }, value, h("span", { text: t(label) }));
    const stats = h("section", { cls: "stats" },
      stat(run ? "costRun" : "costObserved", h("b", { text: usd(data.usd) })),
      stat("costCoverage", h("b", { text: fmtInt(data.pricedRequests) + " / " + fmtInt(data.requests) })));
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
    const content = [h("p", { cls: "dim", text: scope }), simulator(data, ui), stats,
      h("details", null, h("summary", { text: t("costMethod") }),
        data.published ? msg("costSource", { date: new Intl.DateTimeFormat(ui.lang, { timeZone: "UTC" }).format(new Date(data.published)) }) : null,
        msg("costModel"))];
    if (run && !data.requests) content.push(msg("costEmptyRun"));
    if (!data.published) content.push(msg("costMissing", { region: data.region }));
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
