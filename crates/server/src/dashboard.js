    const STATUS_URL = "/_locallycloud/status";
    const POLL_MS = 3000;

    const $ = (id) => document.getElementById(id);
    const store = {
      get: (k, d) => { try { return localStorage.getItem("lc." + k) ?? d; } catch { return d; } },
      set: (k, v) => { try { localStorage.setItem("lc." + k, v); } catch {} },
    };
    const browserLang = (navigator.language || "en").slice(0, 2);
    const state = {
      lang: [store.get("lang"), browserLang].find((l) => I18N[l]) || "en",
      sort: store.get("serviceSort", "priority"),
      serviceFilter: "all",
      query: "",
      doc: null,
      activity: null, activityError: "",
      context: null, identity: null, identityError: "", inventory: null, inventoryError: "", region: "", profile: "", readController: new AbortController(),
      
      errorsOnly: false,
      lastOk: 0,
      health: "offline",
      error: "",
      svc: "", page: "",
    };
    const rowsByName = new Map();

    const t = (key, vars = {}) =>
      (I18N[state.lang][key] ?? I18N.en[key] ?? key).replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? "");
    const fmtInt = (n) => new Intl.NumberFormat(state.lang).format(n ?? 0);
    function fmtUsd(v) {
      v = v ?? 0;
      if (v === 0) return "$0";
      if (v < 0.001) return "< $0.001";
      return "~" + new Intl.NumberFormat(state.lang, {
        style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 3,
      }).format(v);
    }
    const fmtNum = (n) => new Intl.NumberFormat(state.lang, { maximumFractionDigits: 1 }).format(n);
    const fmtUnit = (n, unit) => new Intl.NumberFormat(state.lang, { style: "unit", unit, maximumFractionDigits: 1 }).format(n);
    const fmtMs = (n) => (n < 1000 ? fmtUnit(n, "millisecond") : fmtUnit(n / 1000, "second"));
    const fmtSec = (n) => fmtUnit(+n, "second");
    function fmtBytes(b) {
      const u = ["byte", "kilobyte", "megabyte", "gigabyte"];
      let i = 0; b = +b || 0;
      while (b >= 1024 && i < 3) { b /= 1024; i++; }
      return fmtUnit(b, u[i]);
    }
    // Accepts epoch seconds or ms (number or numeric string) and ISO strings.
    function toDate(v) {
      if (v == null || v === "") return null;
      if (typeof v === "string" && !/^\d+(\.\d+)?$/.test(v)) return new Date(v.replace(/(\.\d{3})\d+/, "$1"));
      v = +v;
      return new Date(v < 1e11 ? v * 1000 : v);
    }
    const fmtDate = (v) => { const d = toDate(v); return d ? new Intl.DateTimeFormat(state.lang, { dateStyle: "medium", timeStyle: "short" }).format(d) : "–"; };
    function fmtClock(ms) {
      const d = new Date(ms), opt = { hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3, hour12: false };
      if (d.toDateString() !== new Date().toDateString()) Object.assign(opt, { month: "short", day: "numeric" });
      return new Intl.DateTimeFormat(state.lang, opt).format(d);
    }

    // Tiny DOM builder: strings become text nodes, never HTML.
    function h(tag, props, ...kids) {
      const e = document.createElement(tag);
      for (const [k, v] of Object.entries(props || {})) {
        if (v == null || v === false) continue;
        if (k === "text") e.textContent = v;
        else if (k.startsWith("on")) e[k] = v;
        else e.setAttribute(k === "cls" ? "class" : k, v === true ? "" : v);
      }
      for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
      return e;
    }
    const svg = (tag, attrs) => {
      const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
      for (const k in attrs) e.setAttribute(k, attrs[k]);
      return e;
    };
    const enc = encodeURIComponent;
    const link = (href, text) => h("a", { href, text });
    const slug = (svc) => svc === "dynamodb" ? "dynamo" : svc;
    const homePath = () => "/" + state.region + "/";
    const servicePath = (svc, id = "") => homePath() + slug(svc) + (id ? "/" + enc(id) : "");
    const contextual = (path) => path + (path.includes("?") ? "&" : "?") + "profile=" + enc(state.profile);
    const R = {
      fn: (n) => contextual(servicePath("lambda", n)), grp: (n) => contextual(servicePath("logs", n)),
      q: (n) => contextual(servicePath("sqs", n)),
      sm: (arn) => {
        const match = String(arn).match(/^arn:[^:]+:states:[^:]+:[^:]+:(stateMachine|execution):(.+)$/);
        if (!match) return contextual(servicePath("states", arn));
        if (match[1] === "execution") {
          const [machine, ...execution] = match[2].split(":");
          return contextual(servicePath("states", machine) + "/executions/" + enc(execution.join(":")));
        }
        return contextual(servicePath("states", match[2]));
      },
    };
    function syncContextLinks() {
      document.querySelector(".brand a").href = contextual(homePath());
      $("nav-overview").href = contextual(homePath());
      renderShortcuts();
      $("nav-billing").href = contextual(homePath() + "billing/");
      $("nav-architecture").href = contextual(homePath() + "architecture/");
    }
    function updateOptions(select, options) {
      if (select.options.length !== options.length || options.some((option, i) => {
        const current = select.options[i];
        return current.value !== option.value || current.textContent !== option.textContent || current.disabled !== option.disabled;
      })) select.replaceChildren(...options);
    }
    function contextControls() {
      if (!state.context) return;
      updateOptions($("profile"), state.context.profiles.map((p) => h("option", {
        value: p.name, text: p.name === "instance" ? t("instanceProfile") : p.name,
      })));
      $("profile").value = state.profile;
      const regions = state.inventory && state.identity && state.inventory.accountId === state.identity.Account ? state.inventory.regions : [];
      const options = regions.map((region) => h("option", { value: region, text: region }));
      if (!regions.includes(state.region)) options.unshift(h("option", {
        value: "", text: t(regions.length ? "regionHasNoResources" : "noResourceRegions"), disabled: true,
      }));
      updateOptions($("region"), options);
      $("region").value = regions.includes(state.region) ? state.region : "";
      $("region").disabled = !regions.length;
      syncContextLinks(); renderIdentity();
    }
    const readContext = () => ({ region: state.region, profile: state.profile });
    async function refreshRegions() {
      const controller = state.readController;
      try {
        const inventory = await call("/_locallycloud/explore/regions", {
          method: "POST", body: JSON.stringify(readContext()), signal: controller.signal,
          headers: { "Content-Type": "application/json" },
        });
        if (controller.signal.aborted) return;
        if (inventory.accountId !== state.identity?.Account) throw new Error("Inventory account mismatch");
        state.inventory = inventory;
        state.inventoryError = "";
        contextControls();
      } catch (e) {
        if (controller.signal.aborted) return;
        state.inventoryError = e.message || String(e);
      }
      renderHeader();
      renderRows();
    }

    async function refreshActivity() {
      if (!state.identity) return;
      const controller = state.readController;
      try {
        const activity = await call("/_locallycloud/activity", {
          method: "POST", body: JSON.stringify(readContext()), signal: controller.signal,
          headers: { "Content-Type": "application/json" },
        });
        if (controller.signal.aborted) return;
        state.activity = activity; state.activityError = "";
      } catch (error) {
        if (controller.signal.aborted) return;
        state.activity = null;
        state.activityError = error.auth ? t("activityDenied") : t("activityUnavailable", { err: error.message || String(error) });
      }
      renderActivity(); renderRows(); renderSvcMeta();
    }

    function renderIdentity() {
      const identity = state.identity;
      const resource = identity?.Arn?.split(":").slice(5).join(":") || "";
      const assumed = resource.startsWith("assumed-role/");
      const kind = resource === "root" ? "iamRoot" : assumed ? "iamRole" : resource.startsWith("user/") ? "iamUser" : "callerIdentity";
      const name = resource === "root" ? "root" : resource.replace(/^(?:user|assumed-role)\//, "");
      $("identity-label").textContent = identity ? name + " @ " + identity.Account : t(state.identityError ? "identityUnavailable" : "identityLoading");
      $("identity-account").textContent = identity?.Account || "–";
      $("identity-kind").textContent = t(identity ? kind : "callerIdentity");
      $("identity-name").textContent = identity ? name : "–";
      $("identity-arn").textContent = identity?.Arn || "–";
      $("identity-id").textContent = identity?.UserId || "–";
      const signed = state.context?.profiles.find((p) => p.name === state.profile)?.signed;
      $("identity-note").textContent = identity ? t(signed ? "stsIdentity" : "unsignedIdentity") : "";
      $("identity-error").hidden = !state.identityError;
      $("identity-error").textContent = state.identityError;
    }
    const SERVICE_NAMES = {
      acm: "AWS Certificate Manager", apigatewayv2: "API Gateway V2", "execute-api": "API Gateway · Invoke",
      "arc-region-switch": "ARC Region Switch", athena: "Athena", cloudfront: "CloudFront", cloudtrail: "CloudTrail", config: "AWS Config",
      "cognito-idp": "Cognito User Pools", ec2: "EC2", ecr: "ECR", ecs: "ECS", elasticloadbalancing: "Elastic Load Balancing",
      glue: "Glue", iam: "IAM", kinesis: "Kinesis Data Streams", rds: "RDS", "rds-data": "RDS Data API",
      route53: "Route 53", "route53-recovery-cluster": "ARC Recovery Cluster",
      "route53-recovery-control-config": "ARC Recovery Control Config", scheduler: "EventBridge Scheduler",
      schemas: "EventBridge Schemas", secretsmanager: "Secrets Manager", ssm: "Systems Manager",
      "streams.dynamodb": "DynamoDB Streams", sts: "STS", wafv2: "WAF V2", xray: "X-Ray",
      kms: "KMS", firehose: "Data Firehose", pipes: "EventBridge Pipes",
      amplify: "Amplify", amplifygen3: "Amplify Gen 3", "bcm-pricing-calculator": "Pricing Calculator",
      ce: "Cost Explorer", organizations: "Organizations", ram: "Resource Access Manager", ses: "Simple Email Service",
      dynamodb: "DynamoDB", s3: "S3", lambda: "Lambda", logs: "CloudWatch Logs", monitoring: "CloudWatch Metrics", states: "Step Functions", sqs: "SQS", sns: "SNS", events: "EventBridge", eventbridge: "EventBridge", apigateway: "API Gateway", cloudformation: "CloudFormation" };
    const serviceName = (slug) => SERVICE_NAMES[slug] || slug;
    // The console groups APIs for navigation. Requests and IAM retain their original service.
    const consoles = [
      ["events", "pipes", "scheduler", "schemas"],
      ["apigateway", "apigatewayv2", "execute-api"],
      ["amplify", "amplifygen3"],
      ["arc-region-switch", "route53-recovery-cluster", "route53-recovery-control-config"],
      ["logs", "monitoring", "xray"],
      ["dynamodb", "streams.dynamodb"],
      ["rds", "rds-data"],
      ["iam", "sts"],
      ["ce", "bcm-pricing-calculator"],
    ];
    const members = new Map(consoles.flatMap(group => group.map(key => [key, group])));
    const parentService = key => members.get(key)?.[0] || key;
    const consoleName = key => {
      const parent = parentService(key);
      if (parent === "ce") return t("costConsole");
      if (parent === "logs") return "CloudWatch";
      if (parent === "arc-region-switch") return "Application Recovery Controller (ARC)";
      return serviceName(parent);
    };
    function sectionName(key) {
      if (key === "amplify") return "Hosting";
      if (key === "amplifygen3") return "Gen 3";
      const names = { events: "eventBuses", pipes: "pipes", scheduler: "schedules", schemas: "eventSchemas",
        logs: "logs", monitoring: "metrics", dynamodb: "tables", apigateway: "restApis",
        apigatewayv2: "httpApis", "execute-api": "apiCalls" };
      return names[key] ? t(names[key]) : serviceName(key);
    }
    function consoleSections(key) {
      const group = members.get(key);
      if (!group) return null;
      const nav = h("nav", { cls: "console-sections", "aria-label": consoleName(key) });
      for (const item of group) {
        nav.append(h("a", { href: contextual(servicePath(item)), text: sectionName(item),
          "aria-current": key === item ? "page" : null }));
      }
      if (group[0] === "ce") nav.append(link(contextual(homePath() + "billing/"), t("costSimulate")));
      return nav;
    }
    function catalogEntries(native) {
      const byName = new Map(native.map(item => [item.name, item]));
      return native.filter(item => parentService(item.name) === item.name || !byName.has(parentService(item.name)))
        .map(item => {
          const parts = (members.get(item.name) || [item.name]).map(key => byName.get(key)).filter(Boolean);
          return { ...item, parts, resources: parts.some(part => part.resources),
            requests: parts.some(part => part.requests) ? 1 : 0, errors: parts.some(part => part.errors) ? 1 : 0 };
        });
    }
    function searchTarget(item, query) {
      if (!query || consoleName(item.name).toLowerCase().includes(query)) return item.name;
      return item.parts.find(part => [part.name, serviceName(part.name), sectionName(part.name),
        ...(part.operations || [])].join(" ").toLowerCase().includes(query))?.name;
    }
    function resultLabel(parent, target) {
      const title = consoleName(parent);
      if (target === parent) return title;
      const section = sectionName(target);
      return section.startsWith(title + " ") ? section : title + " · " + section;
    }
    function serviceLabel(slug, title = serviceName(slug)) {
      const icon = state.doc?.services?.find((service) => service.name === slug)?.icon;
      if (!icon) return [title];
      const image = svg("svg", { width: 24, height: 24, "aria-hidden": "true", focusable: "false" });
      image.append(svg("use", { href: icon }));
      return [image, title];
    }
    const arnName = (arn) => String(arn || "").split(/[:/]/).pop();
    const badge = (text, kind) => h("span", { cls: "badge" + (kind ? " b-" + kind : ""), text });

    // ---- AWS API (same origin, unsigned, read-only operations only) ----
    function xmlValue(node) {
      const children = [...node.children];
      if (!children.length) return node.textContent;
      if (children.every((child) => child.localName === "member")) return children.map(xmlValue);
      if (children.every((child) => child.localName === "entry")) return Object.fromEntries(children.map((child) => [
        child.querySelector("key")?.textContent, child.querySelector("value")?.textContent,
      ]));
      return Object.fromEntries(children.map((child) => [child.localName, xmlValue(child)]));
    }
    async function call(url, init) {
      const res = await fetch(url, { cache: "no-store", ...init, headers: { ...init?.headers, "x-locallycloud-dashboard": "1" } });
      const text = await res.text();
      let body = {};
      try { body = text ? JSON.parse(text) : {}; } catch {
        const xml = new DOMParser().parseFromString(text, "application/xml");
        if (!xml.querySelector("parsererror")) {
          const result = [...xml.documentElement.children].find((node) => node.localName.endsWith("Result"));
          body = result ? xmlValue(result) : { code: xml.querySelector("Code")?.textContent, message: xml.querySelector("Message")?.textContent };
        }
      }
      if (!res.ok) {
        const type = (res.headers.get("x-amzn-errortype") || body.__type || body.code || "").split(":")[0].split("#").pop();
        const err = new Error(body.message || body.Message || type || "HTTP " + res.status);
        err.type = type; err.status = res.status;
        err.auth = res.status === 403 || /AccessDenied|Unrecognized|InvalidClientToken|MissingAuth|Signature|NotAuthorized|ExpiredToken/.test(type);
        throw err;
      }
      return body;
    }
    const read = (request) => call("/_locallycloud/explore/read", {
      method: "POST", body: JSON.stringify({ ...readContext(), ...request }),
      signal: state.readController.signal, headers: { "Content-Type": "application/json" },
    });
    const api = (service, operation, body = {}) => read({ service, operation, body });
    const lambda = (path) => read({ service: "lambda", path });
    const errBox = (e) => h("p", { cls: "notice", role: "alert", text: e.auth ? t("authErr") : t("apiErr", { err: e.message }) });
    const msg = (key, vars) => h("p", { cls: "dim", text: t(key, vars) });

    // Section with title whose body is filled asynchronously by `load` (returns nodes).
    function panel(title, load, extra) {
      const body = h("div", null, h("p", { cls: "dim", role: "status", text: t("loading") }));
      Promise.resolve().then(load).then((n) => body.replaceChildren(...[n].flat()), (e) => body.replaceChildren(errBox(e)));
      return h("section", { cls: "panel" }, h("div", { cls: "phead" }, h("h2", { text: title }), extra), body);
    }
    function table(cols, rows, emptyKey = "empty") {
      if (!rows.length) return msg(emptyKey);
      const tb = h("tbody");
      const el = h("div", { cls: "table" }, h("table", null,
        h("thead", null, h("tr", null, cols.map((c) => { const [k, cls] = c.split("|"); return h("th", { scope: "col", cls, text: t(k) }); }))), tb));
      el.add = (rs) => rs.forEach((r) => tb.append(h("tr", null, r.map((v, i) => h("td", { cls: cols[i].split("|")[1] }, v ?? "–")))));
      el.add(rows);
      return el;
    }
    const kv = (pairs) => h("dl", { cls: "kv" }, pairs.filter((p) => p[1] != null && p[1] !== "")
      .map(([k, v]) => h("div", null, h("dt", { text: t(k) }), h("dd", null, v))));

    // ---- Charts: all charts of a page share one GetMetricData call, last 60 min at 1 min ----
    const charts = [];
    async function loadCharts() {
      const list = [...charts], controller = state.readController;
      const end = Math.floor(Date.now() / 1000), start = end - 3600;
      const series = {};
      try {
        // PartialData results continue on the next page; points are merged by query Id.
        let token;
        for (let page = 0; page < 50; page++) {
          const r = await api("monitoring", "GetMetricData", {
            MetricDataQueries: list.flatMap((c) => c.queries), StartTime: start, EndTime: end, ScanBy: "TimestampAscending", ...(token ? { NextToken: token } : {}),
          });
          for (const m of r.MetricDataResults || []) {
            const s = (series[m.Id] ||= new Map());
            (m.Timestamps || []).forEach((ts, i) => s.set(ts, m.Values[i]));
          }
          token = r.NextToken;
          if (!token) break;
        }
      } catch (e) {
        if (!controller.signal.aborted) list.forEach((c) => c.fail(e));
        return;
      }
      if (!controller.signal.aborted) list.forEach((c) => c.fill(series, start));
    }
    function chart(title, ns, metric, dims, stats, fmt = fmtNum) {
      const fig = h("figure", { cls: "chart" });
      const q = stats.includes("Average") ? [...stats, "SampleCount"] : stats;
      // Ids must match ^[a-z][a-zA-Z0-9_]*$, e.g. "c2_Average".
      const ids = Object.fromEntries(q.map((s) => [s, "c" + charts.length + "_" + s]));
      fig.queries = q.map((s) => ({ Id: ids[s], MetricStat: { Metric: { Namespace: ns, MetricName: metric, Dimensions: dims }, Period: 60, Stat: s } }));
      fig.fail = (e) => fig.replaceChildren(h("figcaption", { text: title }), errBox(e));
      fig.fill = (series, start) => {
        const byTs = new Map();
        for (const s of q) {
          for (const [ts, v] of series[ids[s]] || []) {
            if (!byTs.has(ts)) { byTs.set(ts, { Timestamp: ts }); }
            byTs.get(ts)[s] = v;
          }
        }
        const pts = [...byTs.values()].toSorted((a, b) => a.Timestamp - b.Timestamp);
        const W = 300, H = 56, x = (ts) => ((ts - start) / 3600) * W;
        const sum = (k) => pts.reduce((s, p) => s + (p[k] || 0), 0);
        const summary = stats.map((s) => {
          const v = s === "Sum" ? sum("Sum") : s === "Maximum" ? Math.max(...pts.map((p) => p.Maximum))
            : pts.reduce((a, p) => a + p.Average * (p.SampleCount || 1), 0) / (sum("SampleCount") || pts.length);
          return (stats.length > 1 ? t(s === "Average" ? "avg" : "max") + " " : "") + fmt(v);
        }).join(" · ");
        const cap = h("figcaption", { text: title });
        if (!pts.length) return fig.replaceChildren(cap, h("b", { text: "–" }), h("div", { cls: "empty", text: t("noData") }));
        const top = Math.max(...pts.flatMap((p) => stats.map((s) => p[s] || 0))) || 1;
        const y = (v) => H - (v / top) * (H - 4);
        const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": title + ": " + summary });
        g.append(svg("path", { d: `M0 ${H}H${W}`, class: "base", "vector-effect": "non-scaling-stroke" }));
        stats.forEach((s, i) => {
          if (s === "Sum") {
            for (const p of pts) {
              const r = svg("rect", { x: x(p.Timestamp), y: y(p.Sum), width: W / 60 - 1, height: H - y(p.Sum), class: "bar" });
              const tt = svg("title", {}); tt.textContent = fmtClock(p.Timestamp * 1000).slice(0, 5) + " · " + fmt(p.Sum);
              r.append(tt); g.append(r);
            }
          } else {
            // Contiguous minutes form lines; isolated minutes are drawn as visible dots.
            let d = "", dots = "";
            pts.forEach((p, k) => {
              const xy = x(p.Timestamp).toFixed(1) + " " + y(p[s]).toFixed(1);
              const near = (q) => q && Math.abs(q.Timestamp - p.Timestamp) <= 90;
              const prevNear = near(pts[k - 1]);
              if (!prevNear && !near(pts[k + 1])) { dots += "M" + xy + "h0.01"; } else { d += (prevNear ? "L" : "M") + xy; }
            });
            for (const [path, cls] of [[d, "l" + i], [dots, "dot l" + i]]) {
              if (path) { g.append(svg("path", { d: path, class: cls, "vector-effect": "non-scaling-stroke" })); }
            }
          }
        });
        const rtf = new Intl.RelativeTimeFormat(state.lang, { numeric: "auto", style: "short" });
        fig.replaceChildren(cap, h("b", { text: summary }), g,
          h("div", { cls: "axis", "aria-hidden": "true" }, h("span", { text: rtf.format(-60, "minute") }), h("span", { text: rtf.format(0, "second") })));
      };
      charts.push(fig);
      return fig;
    }
    const chartGrid = (title, list) => h("section", { cls: "panel" }, h("div", { cls: "phead" }, h("h2", { text: title }), h("span", { cls: "dim", text: t("chartRange") })), h("div", { cls: "charts" }, list));

    // ---- Log viewer (FilterLogEvents) with Powertools JSON parsing ----
    const LVL = { TRACE: 5, DEBUG: 10, INFO: 20, WARN: 30, ERROR: 40, CRITICAL: 50, FATAL: 50 };
    const LVL_KIND = { WARN: "warn", ERROR: "bad", CRITICAL: "bad", FATAL: "bad", INFO: "acc" };
    const prefs = { q: "", range: store.get("range", "3600000"), level: store.get("level", "0"), hideEmf: store.get("hideEmf") === "1", live: store.get("live") === "1" };
    function parseEvent(ev) {
      const m = String(ev.message || "").replace(/\n$/, "");
      const o = { ev, raw: m, msg: m };
      const sys = m.match(/^(START|END|REPORT) RequestId: ([\w-]+)/);
      if (sys) return Object.assign(o, { sys: sys[1], rid: sys[2], msg: m.replace(/\t/g, "  ") });
      if (m[0] === "{") {
        try {
          const j = (o.json = JSON.parse(m));
          if (j._aws) {
            o.emf = true;
            o.msg = t("emf", { m: (j._aws.CloudWatchMetrics || []).flatMap((c) => c.Metrics || []).map((x) => x.Name).join(", ") });
            return o;
          }
          const mm = j.message ?? j.msg;
          o.msg = typeof mm === "string" ? mm : mm === undefined ? m : JSON.stringify(mm);
          o.level = String(j.level ?? j.levelname ?? "").toUpperCase();
          const rid = j.function_request_id ?? j.requestId ?? j.request_id;
          if (rid != null && rid !== "") o.rid = String(rid);
          o.cold = j.cold_start === true;
        } catch {}
      }
      if (!o.json) {
        const p = m.match(/(?:^\[|\t)(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|CRITICAL|FATAL)(?:\]|\t)/);
        if (p) o.level = p[1];
        const r = m.match(/\t([0-9a-f]{8}-[0-9a-f-]{27})\t/);
        if (r) o.rid = r[1];
      }
      if (o.level === "WARNING") o.level = "WARN";
      return o;
    }
    function logViewer(group) {
      const MAX = 500, seen = new Set();
      let last = 0, total = 0, busy = false;
      const tb = h("tbody"), status = h("p", { cls: "dim", role: "status", "aria-live": "polite" });
      const q = h("input", { type: "search", id: "lv-q", autocomplete: "off", placeholder: t("filter"), value: prefs.q });
      const sel = (id, val, opts) => { const s = h("select", { id }, opts.map(([v, l]) => h("option", { value: v, text: l }))); s.value = val; return s; };
      const range = sel("lv-range", prefs.range, [["900000", t("r15m")], ["3600000", t("r1h")], ["86400000", t("r24h")]]);
      const level = sel("lv-level", prefs.level, [["0", t("allLevels")], ...["DEBUG", "INFO", "WARN", "ERROR"].map((l) => [String(LVL[l]), "≥ " + l])]);
      const emf = h("input", { type: "checkbox", id: "lv-emf", checked: prefs.hideEmf });
      const live = h("input", { type: "checkbox", id: "lv-live", checked: prefs.live });
      const visible = (o) => !(o.emf && prefs.hideEmf) && !(+prefs.level && !(LVL[o.level] >= +prefs.level));
      function row(o) {
        const btn = h("button", { type: "button", cls: "exp", "aria-expanded": "false", "aria-label": t("details"), text: "▸" });
        const tr = h("tr", { cls: o.sys ? "sys" + (o.sys === "REPORT" ? " inv" : "") : o.emf ? "emf" : null },
          h("td", null, btn, fmtClock(o.ev.timestamp)),
          h("td", null, o.level ? badge(o.level, LVL_KIND[o.level]) : ""),
          h("td", { cls: "msg" },
            o.rid && !o.sys ? h("button", { type: "button", cls: "chip", text: o.rid.slice(0, 8), title: t("byReq", { id: o.rid }), "aria-label": t("byReq", { id: o.rid }),
              onclick: () => { q.value = o.rid; reload(); } }) : null,
            o.cold ? h("span", { cls: "tag", text: "❄ " + t("cold") }) : null, o.msg));
        tr.o = o;
        tr.hidden = !visible(o);
        btn.onclick = () => {
          const open = btn.getAttribute("aria-expanded") === "true";
          btn.setAttribute("aria-expanded", String(!open));
          btn.textContent = open ? "▸" : "▾";
          if (open) tr.nextSibling?.remove();
          else tr.after(h("tr", { cls: "detail" }, h("td", { colspan: "3" },
            h("pre", { text: (o.json ? JSON.stringify(o.json, null, 2) : o.raw) + "\n\n" + o.ev.logStreamName }))));
        };
        return tr;
      }
      const applyFilters = () => tb.querySelectorAll("tr").forEach((tr) => {
        if (tr.o) { tr.hidden = !visible(tr.o); if (tr.nextSibling && !tr.nextSibling.o) tr.nextSibling.hidden = tr.hidden; }
      });
      async function fetchSince(startTime) {
        const out = [];
        let token;
        for (let i = 0; i < 10; i++) {
          const r = await api("logs", "FilterLogEvents", { logGroupName: group, startTime, filterPattern: prefs.q || undefined, limit: 1000, nextToken: token });
          out.push(...(r.events || []));
          token = r.nextToken;
          if (!token) break;
        }
        return out.filter((e) => !seen.has(e.eventId) && seen.add(e.eventId));
      }
      const setStatus = () => {
        const n = [...tb.children].filter((r) => r.o).length;
        status.textContent = !n ? t("noLogs") : n < total ? t("latestOf", { n: fmtInt(n), total: fmtInt(total) }) : t("nEvents", { n: fmtInt(n) });
      };
      function add(events, prepend) {
        total += events.length;
        for (const e of events) { last = Math.max(last, e.timestamp); const tr = row(parseEvent(e)); prepend ? tb.prepend(tr) : tb.append(tr); }
        let rows = [...tb.children];
        while (rows.filter((r) => r.o).length > MAX) { const r = rows.pop(); r.remove(); }
      }
      async function reload() {
        prefs.q = q.value.trim();
        seen.clear(); total = 0; last = 0;
        tb.replaceChildren();
        status.textContent = t("loading");
        try {
          const ev = await fetchSince(Date.now() - +prefs.range);
          add(ev.slice(-MAX).reverse(), false);
          total = ev.length;
          setStatus();
        } catch (e) {
          status.textContent = e.type === "ResourceNotFoundException" ? t("noGroup") : e.auth ? t("authErr") : t("apiErr", { err: e.message });
        }
      }
      async function tick() {
        if (!prefs.live || busy) return;
        if (document.hidden) { status.textContent = t("livePaused"); return; }
        busy = true;
        try { const ev = await fetchSince(last || Date.now() - +prefs.range); if (ev.length) add(ev, true); setStatus(); } catch {}
        busy = false;
      }
      let deb;
      q.oninput = () => { clearTimeout(deb); deb = setTimeout(reload, 500); };
      range.onchange = () => { prefs.range = range.value; store.set("range", prefs.range); reload(); };
      level.onchange = () => { prefs.level = level.value; store.set("level", prefs.level); applyFilters(); };
      emf.onchange = () => { prefs.hideEmf = emf.checked; store.set("hideEmf", emf.checked ? "1" : "0"); applyFilters(); };
      live.onchange = () => { prefs.live = live.checked; store.set("live", live.checked ? "1" : "0"); tick(); };
      every(3000, tick);
      reload();
      return h("section", { cls: "panel" },
        h("div", { cls: "phead" }, h("h2", { text: t("logs") }), link(R.grp(group), group)),
        h("form", { cls: "toolbar", role: "search", onsubmit: (e) => { e.preventDefault(); clearTimeout(deb); reload(); } },
          h("label", { cls: "sr", for: "lv-q", text: t("filter") }), q,
          h("label", { cls: "sr", for: "lv-range", text: t("range") }), range,
          h("label", { cls: "sr", for: "lv-level", text: t("level") }), level,
          h("label", { cls: "check" }, emf, h("span", { text: t("hideEmf") })),
          h("label", { cls: "check live" }, live, h("span", { text: "● " + t("live") }))),
        status,
        h("div", { cls: "table" }, h("table", { cls: "logs" },
          h("thead", null, h("tr", null, h("th", { scope: "col", cls: "c-t", text: t("time") }), h("th", { scope: "col", cls: "c-l", text: t("level") }), h("th", { scope: "col", text: t("message") }))),
          tb)));
    }

    // ---- Pages ----
    const esmTable = (list, byFn) => table([byFn ? "function" : "source", "state", "batch|num"], list.map((m) => [
      byFn ? link(R.fn(arnName(m.FunctionArn)), arnName(m.FunctionArn))
        : m.EventSourceArn?.startsWith("arn:aws:sqs:") ? link(R.q(arnName(m.EventSourceArn)), arnName(m.EventSourceArn)) : m.EventSourceArn,
      m.State, fmtInt(m.BatchSize)]));
    function paginatedPanel(title, fetchPage, key, tokenOut, columns, renderRows) {
      return panel(title, async () => {
        const view = h("div"), controls = h("p", { cls: "more" });
        let list;
        const seen = new Set();
        let token, busy = false;
        async function load() {
          if (busy) return;
          busy = true;
          controls.replaceChildren(msg("loading"));
          try {
            const result = await fetchPage(token);
            const next = result[tokenOut];
            if (next && seen.has(next)) throw new Error(t("repeatedPageToken"));
            const rows = await renderRows(Array.isArray(result[key]) ? result[key] : []);
            if (list?.add) list.add(rows);
            else { list = table(columns, rows); view.replaceChildren(list, controls); }
            token = next;
            if (token) seen.add(token);
            controls.replaceChildren(...(token ? [h("button", {
              type: "button", cls: "link", text: t("loadMore"), onclick: load,
            })] : []));
          } catch (e) { controls.replaceChildren(errBox(e)); }
          finally { busy = false; }
        }
        view.append(controls);
        await load();
        return view;
      });
    }
    async function s3List(bucket, prefix = "", token) {
      const query = new URLSearchParams(readContext());
      if (bucket) query.set("bucket", bucket);
      if (prefix) query.set("prefix", prefix);
      if (token) query.set("token", token);
      const r = await fetch("/_locallycloud/explore/s3?" + query, { cache: "no-store", signal: state.readController.signal, headers: { "x-locallycloud-dashboard": "1" } });
      const xml = new DOMParser().parseFromString(await r.text(), "application/xml");
      if (xml.querySelector("parsererror")) throw new Error("Invalid S3 XML response");
      if (!r.ok) {
        const error = new Error(xml.querySelector("Message")?.textContent || "HTTP " + r.status);
        error.auth = r.status === 403; throw error;
      }
      return xml;
    }
    const xmlText = (node, tag) => node.querySelector(tag)?.textContent || "";
    const bucketLink = (bucket, prefix = "") => contextual(servicePath("s3", bucket) + (prefix ? "/" + enc(prefix) : ""));
    function bucketPage(id) {
      const slash = id.indexOf("/"), bucket = slash < 0 ? id : id.slice(0, slash), prefix = slash < 0 ? "" : id.slice(slash + 1);
      const body = h("div"); let token;
      async function load(more = false) {
        if (!more) { token = undefined; body.replaceChildren(msg("loading")); }
        try {
          const xml = await s3List(bucket, prefix, token);
          const rows = [...xml.querySelectorAll("CommonPrefixes")].map((n) => {
            const path = xmlText(n, "Prefix"); return [link(bucketLink(bucket, path), path.slice(prefix.length)), t("folder"), "–", "–"];
          });
          for (const n of xml.querySelectorAll("Contents")) {
            const key = xmlText(n, "Key");
            rows.push([key.slice(prefix.length), t("object"), fmtBytes(xmlText(n, "Size")), fmtDate(xmlText(n, "LastModified"))]);
          }
          if (more && body.firstChild?.add) body.firstChild.add(rows); else body.replaceChildren(table(["name", "type", "size|num", "lastModified"], rows));
          body.querySelector(".more")?.remove();
          token = xmlText(xml, "NextContinuationToken");
          if (token) body.append(h("p", { cls: "more" }, h("button", { type: "button", cls: "link", text: t("loadMore"), onclick: () => load(true) })));
        } catch (e) { body.replaceChildren(errBox(e)); }
      }
      load();
      const parent = prefix.replace(/\/$/, "").split("/").slice(0, -1).join("/");
      return h("section", { cls: "panel" }, h("div", { cls: "phead" }, h("h2", { text: t("folders") }),
        prefix ? link(bucketLink(bucket, parent ? parent + "/" : ""), t("parent")) : link(contextual(servicePath("s3")), t("buckets")),
        h("button", { type: "button", cls: "link", text: t("refresh"), onclick: () => load() })), body);
    }
    function itemBrowser(name) {
      const body = h("div"); let token, items = [];
      const json = h("pre", { cls: "item" });
      const dialog = h("dialog", { cls: "item-dialog", closedby: "any", "aria-label": t("rawItem") },
        h("div", { cls: "phead" }, h("h2", { text: t("rawItem") }),
          h("form", { method: "dialog" }, h("button", { type: "submit", text: t("close") }))), json);
      const value = (a) => {
        if (a.M) return Object.fromEntries(Object.entries(a.M).map(([key, v]) => [key, value(v)]));
        if (a.L) return a.L.map(value);
        return a.S ?? a.N ?? a.B ?? a.SS ?? a.NS ?? a.BS ?? a.BOOL ?? null;
      };
      function itemTable() {
        if (!items.length) return msg("empty");
        const columns = [...new Set(items.flatMap((item) => Object.keys(item)))].sort();
        const head = h("thead", null, h("tr", null,
          columns.map((key) => h("th", { scope: "col", text: key })), h("th", { scope: "col", text: "JSON" })));
        const rows = items.map((item) => {
          const cells = columns.map((key) => {
            const a = item[key];
            if (!a) return h("td", { text: "–" });
            const v = value(a), text = a.NULL ? "NULL" : typeof v === "object" ? JSON.stringify(v) : String(v);
            return h("td", null, h("code", { cls: "item-value", title: text, text }), " ", badge(Object.keys(a)[0]));
          });
          cells.push(h("td", null, h("button", { type: "button", cls: "link", text: "JSON", "aria-label": t("rawItem"),
            onclick: () => { json.textContent = JSON.stringify(item, null, 2); dialog.showModal(); } })));
          return h("tr", null, cells);
        });
        return h("div", { cls: "table" }, h("table", null, head, h("tbody", null, rows)));
      }
      async function load(more = false) {
        if (!more) { token = undefined; items = []; body.replaceChildren(msg("loading")); }
        try {
          const result = await api("dynamodb", "Scan", { TableName: name, ConsistentRead: true, Limit: 50, ExclusiveStartKey: token });
          items.push(...result.Items || []); body.replaceChildren(itemTable());
          token = result.LastEvaluatedKey;
          if (token && Object.keys(token).length) body.append(h("p", { cls: "more" }, h("button", { type: "button", cls: "link", text: t("loadMore"), onclick: () => load(true) })));
        } catch (e) { body.replaceChildren(errBox(e)); }
      }
      load();
      return h("section", { cls: "panel" }, h("div", { cls: "phead" }, h("h2", { text: t("items") }),
        h("button", { type: "button", cls: "link", text: t("refresh"), onclick: () => load() })), msg("itemScope"), body, dialog);
    }

    const restRead = (service, path) => read({ service, path });
    const jsonDetails = (value) => h("details", null, h("summary", { text: "JSON" }), h("pre", { cls: "item", text: JSON.stringify(value, null, 2) }));
    const resourceHref = (service, id) => contextual(servicePath(service, id));
    function resourceLink(arn) {
      const destination = String(arn || "").match(/\/functions\/(arn:aws:lambda:[^/]+)\/invocations$/);
      if (destination) {
        const linked = resourceLink(destination[1]);
        if (linked instanceof Node) { linked.textContent = arn; return linked; }
      }
      const parts = String(arn || "").split(":");
      if (parts[0] !== "arn" || parts[4] !== state.identity?.Account || parts[3] !== state.region) return arn;
      const service = parts[2], id = parts.slice(5).join(":");
      if (service === "lambda" && id.startsWith("function:")) return link(R.fn(id.slice(9)), arn);
      if (service === "states" && /^(stateMachine|execution):/.test(id)) return link(R.sm(arn), arn);
      if (service === "sqs") return link(R.q(id), arn);
      if (service === "sns") return link(resourceHref("sns", id), arn);
      if (service === "logs" && id.startsWith("log-group:")) return link(R.grp(id.slice(10).replace(/:\*$/, "")), arn);
      return arn;
    }
    function stackResourceLink(resource) {
      const service = {
        "AWS::DynamoDB::Table": "dynamodb", "AWS::S3::Bucket": "s3", "AWS::Lambda::Function": "lambda",
        "AWS::Logs::LogGroup": "logs", "AWS::Events::EventBus": "events",
      }[resource.ResourceType];
      if (service) return link(resourceHref(service, resource.PhysicalResourceId), resource.PhysicalResourceId);
      if (resource.ResourceType === "AWS::SQS::Queue") return link(R.q(arnName(resource.PhysicalResourceId)), resource.PhysicalResourceId);
      return resourceLink(resource.PhysicalResourceId);
    }
    function eventBusPage(id) {
      const split = location.pathname.lastIndexOf("/rules/");
      const bus = split < 0 ? id : decodeURIComponent(location.pathname.slice(0, split).split("/").pop());
      const name = split < 0 ? null : decodeURIComponent(location.pathname.slice(split + 7));
      const body = { EventBusName: bus, ...(name ? { Name: name } : {}) };
      if (name) return [
        panel(t("config"), async () => jsonDetails(await api("events", "DescribeRule", body))),
        paginatedPanel(t("targets"), (token) => api("events", "ListTargetsByRule", { EventBusName: bus, Rule: name, NextToken: token }),
          "Targets", "NextToken", ["name", "resource", "config"], (targets) => targets.map((target) => [target.Id, resourceLink(target.Arn), jsonDetails(target)])),
      ];
      return [panel(t("config"), async () => jsonDetails(await api("events", "DescribeEventBus", body))),
        paginatedPanel(t("rules"), (token) => api("events", "ListRules", { EventBusName: bus, NextToken: token }),
          "Rules", "NextToken", ["name", "state", "config"], (rules) => rules.map((rule) => [
            link(contextual(servicePath("events", bus) + "/rules/" + enc(rule.Name)), rule.Name), rule.State, jsonDetails(rule)]))];
    }
    function apiGatewayPage(id) {
      const [kind, apiId, ...tail] = id.split("/");
      if (!apiId || !["rest", "v2"].includes(kind)) return msg("noMatch");
      const root = kind === "rest" ? "/restapis/" + enc(apiId) : "/v2/apis/" + enc(apiId);
      if (tail.length) {
        const path = root + "/" + tail.map(enc).join("/");
        return panel(t("config"), async () => {
          const data = await restRead("apigateway", path);
          const uri = data.integrationUri || data.uri;
          return [uri ? kv([["resource", resourceLink(uri)]]) : null, jsonDetails(data)].filter(Boolean);
        });
      }
      const lists = kind === "rest" ? [["resources", "resources"], ["stages", "stages"]]
        : [["routes", "routes"], ["integrations", "integrations"], ["stages", "stages"]];
      return [panel(t("config"), async () => jsonDetails(await restRead("apigateway", root))),
        ...lists.map(([title, suffix]) => paginatedPanel(t(title), async (token) => {
          const data = await restRead("apigateway", root + "/" + suffix + (token ? "?" + (kind === "rest" ? "position=" : "nextToken=") + enc(token) : ""));
          return { items: data.items || data.item || [], token: data.nextToken || data.position };
        }, "items", "token", ["name", "config"], (items) => items.map((item) => {
          const name = item.id || item.routeId || item.integrationId || item.stageName || item.path;
          const href = suffix === "resources" ? null : resourceHref(kind === "v2" ? "apigatewayv2" : "apigateway", id + "/" + suffix + "/" + name);
          const label = item.routeKey || item.stageName || item.path || name;
          const config = h("div", null, jsonDetails(item));
          const integration = item.integrationUri || item.uri;
          if (integration) config.prepend(resourceLink(integration));
          if (suffix === "stages") {
            const stage = item.stageName === "$default" ? "$default" : enc(item.stageName);
            const invoke = kind === "rest" ? `/restapis/${enc(apiId)}/${enc(item.stageName)}/_user_request_/`
              : `/execute-api/${enc(apiId)}/${stage}/`;
            config.append(h("p", null, link(invoke, new URL(invoke, location.origin).href)));
          }
          const logArn = item.accessLogSettings?.destinationArn;
          if (logArn) config.prepend(resourceLink(logArn));
          if (suffix === "resources") for (const method of Object.keys(item.resourceMethods || {})) config.append(h("p", null,
            link(resourceHref("apigateway", id + "/resources/" + item.id + "/methods/" + method), method), " · ",
            link(resourceHref("apigateway", id + "/resources/" + item.id + "/methods/" + method + "/integration"), t("integrations"))));
          return [href ? link(href, label) : label, config];
        })))];
    }

    function amplifyPage(id = "") {
      const root = h("section", { cls: "amp", "aria-label": "Amplify" }, msg("loading"));
      const { signal } = state.readController;
      const context = { signal, id, service: state.svc, ...readContext(), account: state.identity.Account,
        inventory: state.inventory?.accountId === state.identity.Account ? state.inventory.services : null,
        h, t, msg, errBox, restRead, resourceHref, link, contextual, fmtDate, fmtInt, refresh: route };
      import("/_locallycloud/views/amplify.js").then(module => {
        if (!signal.aborted) module.mount(root, context);
      }).catch(error => { if (!signal.aborted) root.replaceChildren(errBox(error)); });
      return root;
    }

    const PAGES = {
      amplify: [amplifyPage, amplifyPage],
      amplifygen3: [amplifyPage, amplifyPage],
      events: [
        () => paginatedPanel(t("eventBuses"), (token) => api("events", "ListEventBuses", { NextToken: token }),
          "EventBuses", "NextToken", ["name", "ARN"], (buses) => buses.map((bus) => [link(resourceHref("events", bus.Name), bus.Name), bus.Arn])), eventBusPage,
      ],
      schemas: [
        () => paginatedPanel(t("schemaRegistries"), token => restRead("schemas", "/v1/registries" +
          (token ? "?nextToken=" + enc(token) : "")), "Registries", "NextToken", ["name", "ARN"],
          registries => registries.map(r => [link(resourceHref("schemas", r.RegistryName), r.RegistryName), r.RegistryArn])),
        registry => paginatedPanel(t("eventSchemas"), token => restRead("schemas",
          "/v1/registries/name/" + enc(registry) + "/schemas" + (token ? "?nextToken=" + enc(token) : "")),
          "Schemas", "NextToken", ["name", "schemaVersions", "ARN"],
          schemas => schemas.map(item => [item.SchemaName, fmtInt(item.VersionCount), item.SchemaArn])),
      ],
      scheduler: [
        () => paginatedPanel(t("schedules"), (token) => restRead("scheduler", "/schedules" + (token ? "?NextToken=" + enc(token) : "")),
          "Schedules", "NextToken", ["name", "state", "resource"], (schedules) => schedules.map((schedule) => [
            link(resourceHref("scheduler", (schedule.GroupName || "default") + "/" + schedule.Name), schedule.Name), schedule.State, resourceLink(schedule.Target?.Arn)])),
        (id) => panel(t("config"), async () => {
          const split = id.indexOf("/"), group = split < 0 ? "default" : id.slice(0, split), name = split < 0 ? id : id.slice(split + 1);
          const data = await restRead("scheduler", "/schedules/" + enc(name) + "?groupName=" + enc(group));
          return [kv([["resource", resourceLink(data.Target?.Arn)]]), jsonDetails(data)];
        }),
      ],
      pipes: [
        () => paginatedPanel(t("pipes"), (token) => restRead("pipes", "/v1/pipes" + (token ? "?NextToken=" + enc(token) : "")),
          "Pipes", "NextToken", ["name", "state", "resource"], (pipes) => pipes.map((pipe) => [link(resourceHref("pipes", pipe.Name), pipe.Name), pipe.CurrentState, resourceLink(pipe.Target)])),
        (name) => panel(t("config"), async () => {
          const data = await restRead("pipes", "/v1/pipes/" + enc(name));
          return [kv([["source", resourceLink(data.Source)], ["resource", resourceLink(data.Target)]]), jsonDetails(data)];
        }),
      ],
      sns: [
        () => paginatedPanel(t("topics"), (token) => api("sns", "ListTopics", { NextToken: token }), "Topics", "NextToken", ["name", "ARN"],
          (topics) => topics.map((topic) => [link(resourceHref("sns", arnName(topic.TopicArn)), arnName(topic.TopicArn)), topic.TopicArn])),
        (id) => {
          const split = id.indexOf("/subscriptions/"), name = split < 0 ? id : id.slice(0, split);
          const topicArn = `arn:aws:sns:${state.region}:${state.identity.Account}:${name}`;
          if (split >= 0) return panel(t("config"), async () => kv(Object.entries((await api("sns", "GetSubscriptionAttributes", {
            SubscriptionArn: topicArn + ":" + id.slice(split + 15),
          })).Attributes || {})));
          return [panel(t("config"), async () => kv(Object.entries((await api("sns", "GetTopicAttributes", { TopicArn: topicArn })).Attributes || {}))),
            paginatedPanel(t("subscriptions"), (token) => api("sns", "ListSubscriptionsByTopic", { TopicArn: topicArn, NextToken: token }),
              "Subscriptions", "NextToken", ["protocol", "resource", "ARN"], (subscriptions) => subscriptions.map((sub) => [
                sub.Protocol, resourceLink(sub.Endpoint), sub.SubscriptionArn?.startsWith(topicArn + ":")
                  ? link(contextual(servicePath("sns", name) + "/subscriptions/" + enc(sub.SubscriptionArn.slice(topicArn.length + 1))), sub.SubscriptionArn) : sub.SubscriptionArn]))];
        },
      ],
      apigateway: [
        () => [
          paginatedPanel(t("restApis"), async (token) => {
            const data = await restRead("apigateway", "/restapis" + (token ? "?position=" + enc(token) : ""));
            return { items: data.item || [], position: data.position };
          }, "items", "position", ["name", "type"], (apis) => apis.map((api) => [link(resourceHref("apigateway", "rest/" + api.id), api.name || api.id), "REST"])),
        ], apiGatewayPage,
      ],
      apigatewayv2: [
        () => [
          paginatedPanel(t("httpApis"), (token) => restRead("apigateway", "/v2/apis" + (token ? "?nextToken=" + enc(token) : "")),
            "items", "nextToken", ["name", "type"], (apis) => apis.map((api) => [link(resourceHref("apigatewayv2", "v2/" + api.apiId), api.name || api.apiId), api.protocolType])),
        ], apiGatewayPage,
      ],
      cloudformation: [
        () => paginatedPanel(t("stacks"), (token) => api("cloudformation", "ListStacks", { NextToken: token }),
          "StackSummaries", "NextToken", ["name", "status", "created"], (stacks) => stacks.map((stack) => [link(resourceHref("cloudformation", stack.StackId), stack.StackName), stack.StackStatus, fmtDate(stack.CreationTime)])),
        (name) => [panel(t("config"), async () => {
          const stack = (await api("cloudformation", "DescribeStacks", { StackName: name })).Stacks?.[0];
          return [kv([["status", stack?.StackStatus], ["ARN", stack?.StackId], ["error", stack?.StackStatusReason]]),
            h("p", null, link(contextual(homePath() + "architecture/" + enc(stack?.StackName || name)), t("architecture"))),
            table(["name", "value"], (stack?.Outputs || []).map((output) => [output.OutputKey, output.OutputValue]))];
        }),
        panel(t("resources"), async () => [h("p", { cls: "muted" }, t("stackCleanupNotice")),
          table(["name", "type", "status", "resource", "cleanupReason"],
          ((await api("cloudformation", "DescribeStackResources", { StackName: name })).StackResources || []).map((resource) => [resource.LogicalResourceId, resource.ResourceType, resource.ResourceStatus,
            resource.ResourceStatus === "DELETE_COMPLETE" ? resource.PhysicalResourceId : stackResourceLink(resource),
            resource.ResourceStatusReason || (resource.ResourceStatus === "DELETE_SKIPPED" ? t("retainedByPolicy") : "—")]))]),
        paginatedPanel(t("stackEvents"), (token) => api("cloudformation", "DescribeStackEvents", { StackName: name, NextToken: token }),
          "StackEvents", "NextToken", ["time", "name", "status", "error"], (events) => events.map((event) => [fmtDate(event.Timestamp), event.LogicalResourceId, event.ResourceStatus, event.ResourceStatusReason])),
        ],
      ],
      s3: [
        () => panel(t("buckets"), async () => {
          const xml = await s3List();
          return table(["name", "created"], [...xml.querySelectorAll("Buckets > Bucket")].map((b) => [
            link(bucketLink(xmlText(b, "Name")), xmlText(b, "Name")), fmtDate(xmlText(b, "CreationDate"))]));
        }), bucketPage,
      ],
      dynamodb: [
        () => paginatedPanel(t("tables"),
          (token) => api("dynamodb", "ListTables", { ExclusiveStartTableName: token }),
          "TableNames", "LastEvaluatedTableName", ["name"],
          (names) => names.map((name) => [link(contextual(servicePath("dynamodb", name)), name)])),
        (name) => [panel(t("config"), async () => {
          const { Table: d } = await api("dynamodb", "DescribeTable", { TableName: name });
          return kv([["status", d.TableStatus], ["ARN", d.TableArn], ["itemCount", fmtInt(d.ItemCount)],
            ["keys", (d.KeySchema || []).map((k) => k.AttributeName + " (" + k.KeyType + ")").join(", ")],
            ["attributes", (d.AttributeDefinitions || []).map((a) => a.AttributeName + ": " + a.AttributeType).join(", ")]]);
        }), itemBrowser(name)],
      ],
      lambda: [
        () => paginatedPanel(t("functions"),
          (token) => lambda("functions/" + (token ? "?Marker=" + enc(token) : "")),
          "Functions", "NextMarker", ["name", "runtime", "memory|num", "lastModified"],
          (functions) => functions.map((f) => [link(R.fn(f.FunctionName), f.FunctionName),
            f.Runtime || f.PackageType, fmtUnit(f.MemorySize, "megabyte"), fmtDate(f.LastModified)])),
        (fn) => [
          panel(t("config"), async () => {
            const c = await lambda("functions/" + enc(fn) + "/configuration");
            const envN = Object.keys(c.Environment?.Variables || {}).length;
            return kv([["runtime", c.Runtime], ["handler", c.Handler], ["memory", fmtUnit(c.MemorySize, "megabyte")],
              ["timeout", fmtSec(c.Timeout)], ["arch", (c.Architectures || []).join(", ")], ["codeSize", fmtBytes(c.CodeSize)],
              ["state", c.State], ["lastModified", fmtDate(c.LastModified)], ["env", envN ? t("envHidden", { n: envN }) : null],
              ["role", c.Role]]);
          }),
          chartGrid(t("metrics"), [
            chart(t("invocations"), "AWS/Lambda", "Invocations", [{ Name: "FunctionName", Value: fn }], ["Sum"]),
            chart(t("errors"), "AWS/Lambda", "Errors", [{ Name: "FunctionName", Value: fn }], ["Sum"]),
            chart(t("duration"), "AWS/Lambda", "Duration", [{ Name: "FunctionName", Value: fn }], ["Average", "Maximum"], fmtMs)]),
          panel(t("esm"), async () => esmTable((await lambda("event-source-mappings/?FunctionName=" + enc(fn))).EventSourceMappings || [])),
          panel(t("logs"), async () => {
            const config = await lambda("functions/" + enc(fn) + "/configuration");
            return logViewer(config.LoggingConfig?.LogGroup || "/aws/lambda/" + fn);
          }),
        ],
      ],
      logs: [
        () => {
          const body = h("div");
          const input = h("input", { type: "search", id: "lg-p", autocomplete: "off", placeholder: t("prefix"), value: prefs.prefix || "" });
          function load() {
            body.replaceChildren(paginatedPanel(t("logGroups"), (token) => api("logs", "DescribeLogGroups", {
              logGroupNamePrefix: prefs.prefix || undefined, nextToken: token, limit: 50,
            }), "logGroups", "nextToken", ["name", "stored|num", "retention", "created"], (groups) => groups.map((g) => [
              link(R.grp(g.logGroupName), g.logGroupName), fmtBytes(g.storedBytes),
              g.retentionInDays ? t("days", { n: g.retentionInDays }) : t("never"), fmtDate(g.creationTime)])));
          }
          load();
          return h("div", null,
            h("form", { cls: "toolbar", role: "search", onsubmit: (e) => { e.preventDefault(); prefs.prefix = input.value.trim(); load(); } },
              h("label", { cls: "sr", for: "lg-p", text: t("prefix") }), input), body);
        },
        (g) => [
          paginatedPanel(t("streams"), (token) => api("logs", "DescribeLogStreams", {
            logGroupName: g, orderBy: "LastEventTime", descending: true, limit: 50, nextToken: token,
          }), "logStreams", "nextToken", ["name", "lastEvent"], (streams) => streams.map((stream) => [stream.logStreamName, fmtDate(stream.lastEventTimestamp)])),
          logViewer(g),
        ],
      ],
      states: [
        () => paginatedPanel(t("stateMachines"),
          (token) => api("states", "ListStateMachines", { nextToken: token }),
          "stateMachines", "nextToken", ["name", "type", "created"],
          (machines) => machines.map((m) => [link(R.sm(m.stateMachineArn), m.name), m.type, fmtDate(m.creationDate)])),
        (arn) => arn.includes(":execution:") ? executionPage(arn) : [
          panel(t("config"), async () => {
            const d = await api("states", "DescribeStateMachine", { stateMachineArn: arn });
            const lg = (d.loggingConfiguration?.destinations || []).map((x) => x.cloudWatchLogsLogGroup?.logGroupArn).find(Boolean);
            const lgName = lg && lg.split(":log-group:")[1]?.replace(/:\*$/, "");
            return kv([["type", d.type], ["status", d.status], ["created", fmtDate(d.creationDate)], ["role", d.roleArn],
              ["logGroup", lgName ? h("span", null, link(R.grp(lgName), lgName), " · " + d.loggingConfiguration.level) : null]]);
          }),
          paginatedPanel(t("executions"), (token) => api("states", "ListExecutions", {
            stateMachineArn: arn, maxResults: 50, nextToken: token,
          }), "executions", "nextToken", ["name", "status", "started", "duration|num"], (executions) => executions.map((execution) => [
            link(R.sm(execution.executionArn), execution.name), badge(execution.status, { SUCCEEDED: "ok", RUNNING: "acc", FAILED: "bad", TIMED_OUT: "bad", ABORTED: "warn" }[execution.status]),
            fmtDate(execution.startDate), execution.stopDate ? fmtMs(toDate(execution.stopDate) - toDate(execution.startDate)) : "–"])),
        ],
      ],
      sqs: [
        () => paginatedPanel(t("queues"), (token) => api("sqs", "ListQueues", { MaxResults: 50, NextToken: token }),
          "QueueUrls", "NextToken", ["name", "available|num", "inFlight|num"], async (urls) => Promise.all(urls.map(async (url) => {
            const name = link(R.q(arnName(url)), arnName(url));
            try {
              const { Attributes: attributes = {} } = await api("sqs", "GetQueueAttributes", { QueueUrl: url,
                AttributeNames: ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"] });
              return [name, fmtInt(+attributes.ApproximateNumberOfMessages), fmtInt(+attributes.ApproximateNumberOfMessagesNotVisible)];
            } catch (e) { return [name, errBox(e), "–"]; }
          }))),
        (name) => {
          const dims = [{ Name: "QueueName", Value: name }];
          const info = (async () => {
            const { QueueUrl } = await api("sqs", "GetQueueUrl", { QueueName: name });
            const a = (await api("sqs", "GetQueueAttributes", { QueueUrl, AttributeNames: ["All"] })).Attributes || {};
            return { QueueUrl, a };
          })();
          return [
            panel(t("config"), async () => {
              const { a } = await info;
              const n = (k) => (a[k] == null ? null : fmtInt(+a[k]));
              return kv([["available", n("ApproximateNumberOfMessages")], ["inFlight", n("ApproximateNumberOfMessagesNotVisible")],
                ["delayed", n("ApproximateNumberOfMessagesDelayed")], ["visTimeout", a.VisibilityTimeout && fmtSec(a.VisibilityTimeout)],
                ["msgRetention", a.MessageRetentionPeriod && fmtUnit(a.MessageRetentionPeriod / 86400, "day")],
                ["maxSize", a.MaximumMessageSize && fmtBytes(a.MaximumMessageSize)], ["delay", a.DelaySeconds && fmtSec(a.DelaySeconds)],
                ["wait", a.ReceiveMessageWaitTimeSeconds && fmtSec(a.ReceiveMessageWaitTimeSeconds)],
                ["fifo", t(a.FifoQueue === "true" ? "yes" : "no")], ["created", fmtDate(a.CreatedTimestamp)], ["ARN", a.QueueArn]]);
            }),
            panel(t("redrive"), async () => {
              const { QueueUrl, a } = await info;
              const out = [];
              if (a.RedrivePolicy) {
                const p = JSON.parse(a.RedrivePolicy), dlq = arnName(p.deadLetterTargetArn);
                out.push(["dlqTarget", link(R.q(dlq), dlq)], ["maxReceive", fmtInt(+p.maxReceiveCount)]);
              }
              const src = (await api("sqs", "ListDeadLetterSourceQueues", { QueueUrl }).catch(() => ({}))).queueUrls || [];
              if (src.length) out.push(["dlqFor", h("span", null, src.map((u, i) => [i ? ", " : "", link(R.q(arnName(u)), arnName(u))]))]);
              return out.length ? kv(out) : msg("noRedrive");
            }),
            chartGrid(t("metrics"), [
              chart(t("sent"), "AWS/SQS", "NumberOfMessagesSent", dims, ["Sum"]),
              chart(t("received"), "AWS/SQS", "NumberOfMessagesReceived", dims, ["Sum"]),
              chart(t("deleted"), "AWS/SQS", "NumberOfMessagesDeleted", dims, ["Sum"]),
              chart(t("visibleMax"), "AWS/SQS", "ApproximateNumberOfMessagesVisible", dims, ["Maximum"]),
              chart(t("oldest"), "AWS/SQS", "ApproximateAgeOfOldestMessage", dims, ["Maximum"], fmtSec)]),
            panel(t("consumers"), async () => {
              const { a } = await info;
              return esmTable((await lambda("event-source-mappings/?EventSourceArn=" + enc(a.QueueArn))).EventSourceMappings || [], true);
            }),
          ];
        },
      ],
    };

    PAGES["execute-api"] = [() => [], apiGatewayPage];

    const GLOBAL_SERVICES = new Set(["iam", "sts", "route53", "cloudfront"]);
    const observedRecords = () => (state.activity?.records || []).filter((record) =>
      record.accountId === state.identity?.Account && (record.region === state.region || GLOBAL_SERVICES.has(record.service)));
    const hasError = (record) => record.httpStatus >= 400 || !!record.errorCode;
    function activityResource(record) {
      let resource = record.resource;
      if (!resource) return link(contextual(servicePath(record.service)), t("inspect"));
      if (record.service === "lambda") {
        try { resource = decodeURIComponent(resource); } catch {}
        return link(R.fn(resource), resource);
      }
      if (record.service === "states") return link(R.sm(resource), arnName(resource));
      if (record.service === "sqs") return link(R.q(arnName(resource)), arnName(resource));
      if (record.service === "logs") return link(R.grp(resource), resource);
      if (record.service === "dynamodb") return link(contextual(servicePath("dynamodb", resource)), resource);
      return resource;
    }
    let activityViewKey = "";
    function renderActivity() {
      const body = $("service-activity");
      if (!body) return;
      const records = observedRecords().filter((record) => record.service === state.svc);
      const key = [records[0]?.requestId, state.svc, state.errorsOnly, state.lang, state.activityError].join("|");
      if (key === activityViewKey) return;
      activityViewKey = key;
      if (state.activityError) { body.replaceChildren(h("p", { cls: "notice", role: "alert", text: state.activityError })); return; }
      const visible = records.filter((record) => !state.errorsOnly || hasError(record)).slice(0, 50);
      body.replaceChildren(table(["time", "operation", "resource", "result", "duration", "requestId"], visible.map((record) => [
        fmtClock(record.completedAt), record.operation, activityResource(record),
        badge(record.errorCode || t(hasError(record) ? "httpError" : "httpAccepted", { status: record.httpStatus }), hasError(record) ? "bad" : "ok"),
        fmtMs(record.durationMs), h("code", { title: record.requestId + " · " + record.region + " · " + record.accountId, text: record.requestId.slice(0, 8) }),
      ])), ...(state.activity?.evicted ? [msg("evictedActivity", { n: fmtInt(state.activity.evicted) })] : []));
    }
    function serviceDiagnostics(open) {
      activityViewKey = "";
      return h("details", { cls: "panel", open }, h("summary", { text: t("serviceActivity") }),
        msg("serviceScope"), h("label", { cls: "check" }, h("input", { type: "checkbox", checked: state.errorsOnly,
          onchange: (e) => { state.errorsOnly = e.target.checked; renderActivity(); } }), t("errorsOnly")),
        h("div", { id: "service-activity" }));
    }
    function executionPage(arn) {
      return panel(t("executionHistory"), async () => {
        const d = await api("states", "DescribeExecution", { executionArn: arn });
        const history = await api("states", "GetExecutionHistory", { executionArn: arn, includeExecutionData: false, maxResults: 100 });
        const machine = await api("states", "DescribeStateMachine", { stateMachineArn: d.stateMachineArn });
        const lg = machine.loggingConfiguration?.destinations?.[0]?.cloudWatchLogsLogGroup?.logGroupArn?.split(":log-group:")[1]?.replace(/:\*$/, "");
        return [kv([["status", badge(d.status, d.status === "SUCCEEDED" ? "ok" : d.status === "RUNNING" ? "acc" : "bad")],
          ["errorCode", d.error], ["ARN", arn]]),
          h("p", null, link(R.sm(d.stateMachineArn), t("stateMachine")), " · ", lg ? link(R.grp(lg), t("logs")) : t("logsNotConfigured")),
          table(["time", "historyType", "state", "errorCode"], (history.events || []).map((event) => {
            const details = Object.entries(event).find(([key]) => key.endsWith("EventDetails"))?.[1] || {};
            return [fmtDate(event.timestamp), event.type, details.name, details.error];
          })), ...(history.nextToken ? [msg("historyLimited")] : [])];
      });
    }

    const comparisons = new Map();
    let costImpact = null;
    const impactKey = name => JSON.stringify([state.identity?.Account, state.profile, state.region, name]);
    async function showBilling(stack) {
      document.title = t("billing") + " · LocallyCloud";
      const root = $("cost-report"), { signal } = state.readController;
      root.replaceChildren(msg("loading"));
      renderBilling();
      try {
        const view = await import("/_locallycloud/views/costs.js");
        if (!signal.aborted) view.mount(root, { stack, signal, readContext, api, call, t, h, table, msg, errBox,
          comparisons, serviceLabel, setImpacts: (name, values) => {
            costImpact = values ? { scope: impactKey(name), values } : null;
          },
          fmtInt, fmtBytes, serviceName, link, contextual, servicePath, homePath, lang: state.lang });
      } catch (e) {
        if (!signal.aborted) root.replaceChildren(errBox(e));
      }
    }

    function renderBilling() {
      const services = (state.doc?.services || []).filter((service) => service.requests > 0);
      const noEstimate = services.length > 0 && !services.some((service) => service.priced);
      $("cost").textContent = noEstimate ? t("unpriced") : fmtUsd(state.doc?.estimatedCostUsd);
      $("billing-services").replaceChildren(msg("billingScope"),
        services.length ? table(["service", "requests|num", "cost|num"], services
          .sort((a, b) => b.estimatedUsd - a.estimatedUsd)
          .map((service) => [link(contextual(servicePath(service.name)), serviceName(service.name)), fmtInt(service.requests), service.priced ? fmtUsd(service.estimatedUsd) : t("unpriced")]))
          : h("p", { cls: "dim", text: t(state.doc ? "empty" : "loading") }),
      );
    }

    // The architecture review loads its module and stylesheet only when first opened.
    const ARCHITECTURE_JS = "/_locallycloud/views/architecture/page.js";
    const ARCHITECTURE_CSS = "/_locallycloud/views/architecture/page.css";
    let architecture = null;
    async function showArchitecture(stack) {
      document.title = (stack ? stack + " · " : "") + t("architecture") + " · LocallyCloud";
      if (!document.querySelector('link[data-view="architecture"]')) {
        document.head.append(h("link", { rel: "stylesheet", href: ARCHITECTURE_CSS, "data-view": "architecture" }));
      }
      const root = $("architecture"), controller = state.readController;
      root.replaceChildren(msg("loading"));
      let view;
      try { view = await import(ARCHITECTURE_JS); } catch (e) {
        if (!controller.signal.aborted) root.replaceChildren(errBox(e));
        return;
      }
      if (controller.signal.aborted) return;
      root.replaceChildren();
      architecture = { url: location.pathname + location.search, page: view.mount(root, {
        impacts: costImpact?.scope === impactKey(stack) ? costImpact.values : null,
        t, lang: () => state.lang, call, api, profile: state.profile, region: state.region, stack, signal: controller.signal, contextual, homePath,
      }) };
    }
    // Reserved pages are matched in order before service slugs: `/<region>/<name>/[<rest>]`.
    const RESERVED_PAGES = [
      { name: "billing", nav: "nav-billing", main: "billing", show: showBilling },
      { name: "architecture", nav: "nav-architecture", main: "architecture", show: showArchitecture },
    ];
    // Unsaved review work is only discarded after the user confirms.
    function leaveArchitecture() {
      if (!architecture) return true;
      if (!architecture.page.confirmLeave()) return false;
      architecture.page.unmount(); architecture = null;
      return true;
    }
    const decode = (part) => { try { return decodeURIComponent(part); } catch { return part; } };

    // Dashboard paths are separate from AWS API routes.
    let timers = [];
    function every(ms, fn) { timers.push(setInterval(fn, ms)); }
    async function route() {
      if (architecture?.url === location.pathname + location.search) { architecture.page.relocalize(); return; }
      if (architecture && !leaveArchitecture()) { history.replaceState(null, "", architecture.url); return; }
      timers.forEach(clearInterval); timers = []; charts.length = 0;
      state.readController.abort(); state.readController = new AbortController();
      let path = location.pathname.replace(/^\/(?:dashboard|_locallycloud\/ui)\/?/, "");
      const regional = location.pathname.match(/^\/([a-z][a-z0-9-]*-\d+)\/(.*)$/);
      state.profile = new URLSearchParams(location.search).get("profile") || state.profile || state.context?.defaultProfile || "instance";
      state.region = regional?.[1] || state.region || state.context?.defaultRegion || "us-east-1";
      if (regional) path = regional[2];
      state.identity = null; state.identityError = ""; state.inventoryError = "";
      state.activity = null; state.activityError = "";
      contextControls();
      $("detail").replaceChildren(msg("loading"));
      $("ov").hidden = true; $("detail").hidden = false;
      for (const page of RESERVED_PAGES) $(page.main).hidden = true;
      const controller = state.readController;
      try {
        const identity = await read({ service: "sts", operation: "GetCallerIdentity" });
        if (controller.signal.aborted) return;
        if (!/^\d{12}$/.test(identity.Account || "") || !identity.Arn || !identity.UserId) throw new Error("Invalid STS identity response");
        state.identity = identity; renderIdentity();
        await Promise.all([refreshRegions(), refreshActivity()]);
        if (controller.signal.aborted) return;
      } catch (e) {
        if (controller.signal.aborted) return;
        state.identityError = e.auth ? t("authErr") : t("apiErr", { err: e.message });
        renderIdentity(); $("detail").replaceChildren(errBox(e)); $("crumbs").hidden = true;
        return;
      }
      const parts = path.replace(/\/$/, "").split("/");
      const reserved = RESERVED_PAGES.find((page) => page.name === parts[0]);
      const rest = reserved && parts.length > 1 ? decode(parts.slice(1).join("/")) : "";
      const selected = !reserved && parts[0] ? decodeURIComponent(parts[0]) : "";
      let svc = selected === "dynamo" ? "dynamodb" : selected;
      let id = svc && parts.length > 1 ? decodeURIComponent(parts.slice(1).join("/")) : "";
      if (svc === "apigateway" && id.startsWith("v2/")) svc = "apigatewayv2";
      if (svc === "states" && id && !id.startsWith("arn:")) {
        const [machine, execution] = id.split("/executions/");
        id = `arn:aws:states:${state.region}:${state.identity.Account}:${execution ? "execution" : "stateMachine"}:${machine}${execution ? ":" + execution : ""}`;
      }
      if (!regional && id.startsWith("arn:")) {
        const arnRegion = id.split(":")[3];
        if (arnRegion) state.region = arnRegion;
      }
      store.set("region", state.region); store.set("profile", state.profile);
      contextControls(); activityViewKey = "";
      // Canonicalize non-regional entry paths without losing full resource identifiers.
      if (!regional) {
        const routeId = svc === "states" && id ? R.sm(id) : contextual(servicePath(svc, id));
        history.replaceState(null, "", reserved ? contextual(homePath() + reserved.name + "/" + (rest ? enc(rest) : "")) : svc ? routeId : contextual(homePath()));
      }
      state.svc = svc; state.page = reserved?.name || "";
      $("ov").hidden = !!svc || !!reserved;
      $("detail").hidden = !svc;
      $("crumbs").hidden = !svc;
      if (!svc && !reserved) $("nav-overview").setAttribute("aria-current", "page");
      else $("nav-overview").removeAttribute("aria-current");
      for (const page of RESERVED_PAGES) {
        $(page.main).hidden = page !== reserved;
        if (page === reserved) $(page.nav).setAttribute("aria-current", "page");
        else $(page.nav).removeAttribute("aria-current");
      }
      if (reserved) {
        $("detail").replaceChildren();
        reserved.show(rest);
        return;
      }
      if (!svc) {
        $("detail").replaceChildren(); document.title = "LocallyCloud";
        renderRows(); return;
      }
      if (state.doc?.services.some(item => item.disposition === "Native" && item.name === svc)) {
        rememberVisit(svc);
      } else if (!state.doc) {
        pendingVisit = svc;
      }
      const group = members.get(svc);
      const crumbs = [[t("overview"), contextual(homePath())]];
      if (group) crumbs.push([consoleName(svc), contextual(servicePath(group[0]))]);
      crumbs.push([group ? sectionName(svc) : serviceName(svc), contextual(servicePath(svc))]);
      const isAmplify = svc === "amplify" || svc === "amplifygen3";
      if (isAmplify && id.includes("/")) {
        const app = id.slice(0, id.indexOf("/"));
        crumbs.push([app, resourceHref(svc, app)], [id.slice(app.length + 1)]);
      } else if (id) crumbs.push([svc === "states" ? arnName(id) : id]);
      crumbs[crumbs.length - 1][1] = null;
      $("crumbs").firstElementChild.replaceChildren(...crumbs.map(([txt, href]) =>
        h("li", null, href ? link(href, txt) : h("span", { "aria-current": "page", text: txt }))));
      document.title = crumbs.at(-1)[0] + " · LocallyCloud";
      const page = PAGES[svc];
      const activityMode = new URLSearchParams(location.search).get("activity");
      state.errorsOnly = activityMode === "errors";
      const showActivity = state.errorsOnly || activityMode === "recent" || svc === "execute-api";
      const diagnostics = serviceDiagnostics(showActivity);
      $("detail").replaceChildren(
        h("div", { cls: "phead" }, h("h2", { cls: "title", text: group && !id ? consoleName(svc) : crumbs.at(-1)[0] }), h("button", { type: "button", cls: "link", text: t("refresh"), onclick: route })),
        ...(group ? [consoleSections(svc)] : []), h("p", { cls: "meta", id: "svcmeta" }),
        ...(showActivity ? [diagnostics] : []),
        ...[page ? (id ? page[1](id) : page[0]()) : msg("noExplorer")].flat(),
        ...(showActivity ? [] : [diagnostics]));
      if (charts.length) { loadCharts(); every(60000, () => !document.hidden && loadCharts()); }
      renderSvcMeta(); renderActivity(); renderRows();
      window.scrollTo(0, 0);
    }
    function renderSvcMeta() {
      const el = $("svcmeta"), s = state.doc?.services?.find((x) => x.name === state.svc);
      if (!el || !s) return;
      const records = observedRecords().filter((record) => record.service === state.svc);
      el.textContent = [GLOBAL_SERVICES.has(state.svc) ? t("globalScope", { account: state.identity.Account }) : state.region + " · " + state.identity.Account, t(s.disposition), s.protocol,
        ...(state.activityError ? [t("activityUnavailableShort")] : [fmtInt(records.length) + " " + t("totalRequests"), fmtInt(records.filter(hasError).length) + " " + t("apiErrors")])].join(" · ");
    }

    function applyLanguage() {
      document.documentElement.lang = state.lang;
      $("lang").value = state.lang;
      document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
      document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => { el.placeholder = t(el.dataset.i18nPlaceholder); });
      document.querySelectorAll("[data-i18n-label]").forEach((el) => { el.setAttribute("aria-label", t(el.dataset.i18nLabel)); });
      contextControls(); renderHeader();
      renderRows();
      activityViewKey = "";
      renderActivity();
    }

    function renderHeader() {
      const st = $("status");
      st.className = "status " + state.health;
      st.textContent = t(state.health);
      document.body.classList.toggle("stale", state.health === "offline" && !!state.doc);
      const notice = $("notice");
      notice.hidden = !state.error && !state.inventoryError;
      notice.textContent = state.error ? t("unreachable", { err: state.error }) : state.inventoryError ? t("inventoryUnavailable", { err: state.inventoryError }) : "";
      renderAgo();
      const doc = state.doc;
      if (!doc) return;
      $("version").textContent = doc.version ? "v" + doc.version : "";
      if (!$("billing").hidden && $("session-cost").open) renderBilling();
      renderSvcMeta();
    }

    function renderAgo() {
      if (!state.lastOk) { $("ago").textContent = ""; return; }
      const secs = Math.round((Date.now() - state.lastOk) / 1000);
      const rtf = new Intl.RelativeTimeFormat(state.lang, { numeric: "auto", style: "short" });
      $("ago").textContent = secs < 60 ? rtf.format(-secs, "second") : rtf.format(-Math.round(secs / 60), "minute");
    }

    let pendingVisit = "";
    const visited = () => [...new Set(store.get("visitedServices", "").split(",").filter(Boolean).map(parentService))];
    function rememberVisit(key) {
      const slug = parentService(key);
      store.set("visitedServices", [slug, ...visited().filter(name => name !== slug)].slice(0, 12).join(","));
    }

    function renderShortcuts() {
      const nav = $("svc-shortcuts");
      const active = new Set((state.doc?.services || []).filter(s => s.disposition === "Native").map(s => s.name));
      const names = [...favorites].filter(name => active.has(name));
      const key = JSON.stringify([state.region, state.profile, state.lang, names]);
      if (nav.dataset.key === key) return;
      nav.dataset.key = key;
      nav.hidden = !names.length;
      nav.replaceChildren(...names.map(name => h("a", { href: contextual(servicePath(name)) }, serviceLabel(name, consoleName(name)))));
    }

    function updatePin(pin, key) {
      const slug = parentService(key);
      const favorite = favorites.has(slug);
      pin.textContent = favorite ? "★" : "☆";
      pin.setAttribute("aria-pressed", String(favorite));
      pin.title = t("svcPin", { service: consoleName(slug) });
      pin.setAttribute("aria-label", pin.title);
    }

    function servicePin(key) {
      const slug = parentService(key);
      const pin = h("button", { type: "button", cls: "svc-pin", onclick: () => {
        if (favorites.has(slug)) favorites.delete(slug);
        else favorites.add(slug);
        store.set("favoriteServices", [...favorites].join(","));
        updatePin(pin, slug);
        renderShortcuts();
        renderRows();
      } });
      updatePin(pin, slug);
      return pin;
    }

    function makeRow(slug) {
      return h("tr", null, h("td", { cls: "svc" }, servicePin(slug), h("a")),
        h("td"), h("td", { cls: "svc-last" }), h("td", { cls: "num" }), h("td", { cls: "num" }));
    }

    function serviceOrder(a, b) {
      const byName = () => serviceName(a.name).localeCompare(serviceName(b.name));
      if (state.sort === "name") return byName();
      if (state.sort === "requests") return b.requests - a.requests || byName();
      if (state.sort === "errors") return b.errors - a.errors || byName();
      return b.errors - a.errors || (b.requests - b.polls) - (a.requests - a.polls) ||
        b.requests - a.requests || Number(b.resources) - Number(a.resources) || byName();
    }

    function renderRows() {
      if ($("ov").hidden) return;
      const native = (state.doc?.services || []).filter(s => s.disposition === "Native");
      const inventory = state.inventory?.accountId === state.identity?.Account ? state.inventory?.services : null;
      const records = observedRecords();
      const services = new Map(native.map(({ name, icon }) => {
        const item = inventory?.[name];
        return [name, { name, icon, requests: 0, errors: 0, polls: 0, operations: new Set(),
          resources: !!(item?.global || item?.regions?.includes(state.region)) }];
      }));
      let polls = 0;
      for (const record of records) {
        const s = services.get(record.service);
        if (!s) continue;
        s.last ??= record;
        s.operations.add(record.operation);
        s.requests++;
        if (hasError(record)) {
          s.errors++;
          s.failure ??= record;
        }
        if (s.name === "sqs" && record.operation === "ReceiveMessage") {
          s.polls++;
          polls++;
        }
      }
      const catalog = state.view === "catalog";
      const all = catalog ? catalogEntries([...services.values()]) : [...services.values()];
      const recent = visited();
      const category = $("svc-category").value;
      const filters = {
        visited: s => recent.includes(parentService(s.name)),
        all: () => true, resources: s => s.resources, traffic: s => s.requests > 0,
        errors: s => s.errors > 0, favorites: s => favorites.has(parentService(s.name)),
      };
      const unavailable = { resources: !inventory, traffic: !state.activity, errors: !state.activity };
      const selected = unavailable[state.serviceFilter] ? "all" : state.serviceFilter;
      for (const button of $("svc-filters").children) {
        const key = button.dataset.filter;
        const count = all.filter(filters[key]).length;
        button.disabled = !state.doc || unavailable[key] === true;
        button.firstChild.textContent = button.disabled ? "–" : fmtInt(count);
        button.setAttribute("aria-pressed", String(!category && selected === key));
        button.classList.toggle("has-errors", key === "errors" && count > 0);
      }
      const q = state.query.trim().toLowerCase();
      $("ov").classList.toggle("catalog", catalog);
      for (const button of $("svc-mode").children) {
        button.setAttribute("aria-pressed", String(state.view === button.dataset.mode));
      }
      for (const button of document.querySelectorAll("#svc-groups button")) {
        button.setAttribute("aria-pressed", String(category === button.dataset.category));
      }
      const current = serviceFilterButtons.find(button => button.dataset.filter === selected);
      $("svc-heading").textContent = category ? t(category) : current.lastElementChild.textContent;
      const visible = all.filter(s => filters[selected](s) &&
        (!category || (categories.get(s.name) || "quickOther") === category) &&
        (catalog ? searchTarget(s, q) : !q || [s.name, serviceName(s.name), ...s.operations].join(" ").toLowerCase().includes(q)));
      if (selected === "visited") visible.sort((a, b) => recent.indexOf(parentService(a.name)) - recent.indexOf(parentService(b.name)));
      else if (catalog) visible.sort((a, b) => consoleName(a.name).localeCompare(consoleName(b.name), state.lang));
      else visible.sort(serviceOrder);
      $("sort").disabled = selected === "visited";
      const summary = state.doc ? t(catalog ? "svcResult" : "svcApiResult", { n: fmtInt(visible.length), total: fmtInt(all.length) }) : t("loading");
      if ($("service-count").textContent !== summary) $("service-count").textContent = summary;
      $("svc-reset").hidden = !q && !category && state.serviceFilter === "all";
      $("svc-sample").textContent = state.activityError || (state.activity ?
        [t("svcWindow", { n: fmtInt(records.length) }), polls ? t("svcPoll", { n: fmtInt(polls) }) : ""].join(" ") : "");
      $("sort").title = state.sort === "priority" ? t("svcPriorityHint") : "";
      const tbody = $("rows");
      const seen = new Set(visible.map(s => s.name));
      for (const [name, tr] of rowsByName) {
        if (!seen.has(name)) { tr.remove(); rowsByName.delete(name); }
      }
      let index = 0;
      for (const s of visible) {
        let tr = rowsByName.get(s.name);
        if (!tr) { tr = makeRow(s.name); rowsByName.set(s.name, tr); }
        const [name, resources, last, reqs, errors] = tr.children;
        const [pin, anchor] = name.children;
        updatePin(pin, s.name);
        const target = catalog ? searchTarget(s, q) : s.name;
        const display = catalog ? resultLabel(s.name, target) : serviceName(s.name);
        if (anchor.dataset.icon !== (s.icon || "") || anchor.textContent !== display) {
          anchor.replaceChildren(...serviceLabel(s.name, display));
          anchor.dataset.icon = s.icon || "";
        }
        anchor.href = contextual(servicePath(target));
        resources.textContent = !inventory ? "–" : t(s.resources ? "svcPresent" : "svcNone");
        resources.className = s.resources ? "svc-present" : "dim";
        tr.classList.toggle("idle", !s.resources && !s.requests);
        const activityKey = [state.lang, anchor.href, !!state.activity, s.last?.requestId, s.last?.completedAt,
          s.requests, s.errors, s.polls, s.failure?.requestId].join("|");
        if (tr.dataset.activity !== activityKey) {
          tr.dataset.activity = activityKey;
          last.replaceChildren();
          if (s.last) {
            const activity = link(contextual(servicePath(s.name) + "?activity=recent"), s.last.operation);
            activity.title = t("svcOpen", { service: serviceName(s.name) });
            const time = fmtClock(s.last.completedAt);
            last.append(activity, h("small", { text: s.polls === s.requests ? t("svcOnlyPoll") + " · " + time : time }));
          } else {
            last.append(h("span", { cls: "dim", text: t(state.activity ? "svcEmpty" : "activityUnavailableShort") }));
          }
          reqs.textContent = state.activity ? fmtInt(s.requests) : "–";
          errors.textContent = state.activity ? "0" : "–";
          if (s.errors) {
            const failure = link(contextual(servicePath(s.name) + "?activity=errors"), fmtInt(s.errors));
            failure.className = "b-bad";
            failure.title = s.failure.errorCode || "HTTP " + s.failure.httpStatus;
            failure.setAttribute("aria-label", t("svcErrorOpen", { service: serviceName(s.name) }) + " · " + fmtInt(s.errors));
            errors.replaceChildren(failure);
          }
          reqs.dataset.label = t("requests");
          errors.dataset.label = t("errors");
          resources.dataset.label = t("resources");
        }
        if (tbody.children[index] !== tr) tbody.insertBefore(tr, tbody.children[index] || null);
        index++;
      }
      $("more").hidden = !state.doc || visible.length > 0;
      const empty = { favorites: "svcNoFavorites", visited: "svcFirstVisit" };
      $("more").firstElementChild.textContent = t(!all.some(filters[selected]) && empty[selected] || "noMatch");
    }

    let timer = null;
    async function poll() {
      try {
        state.doc = await call(STATUS_URL);
        if (pendingVisit) {
          if (state.doc.services.some(item => item.disposition === "Native" && item.name === pendingVisit)) rememberVisit(pendingVisit);
          pendingVisit = "";
        }
        if (state.identity) await Promise.all([refreshRegions(), refreshActivity()]);
        state.lastOk = Date.now();
        state.health = state.doc.ready ? "ready" : "starting";
        state.error = "";
      } catch (e) {
        state.health = "offline";
        state.error = e.message || String(e);
      }
      contextControls(); renderHeader();
      renderRows();
      renderActivity();
    }
    function start() { if (!timer) { poll(); timer = setInterval(poll, POLL_MS); } }
    function stop() { clearInterval(timer); timer = null; }

    const groups = {
      quickCompute: "ec2 lambda",
      quickStorage: "s3",
      quickData: "dynamodb rds rds-data streams.dynamodb",
      quickNetworking: "arc-region-switch cloudfront elasticloadbalancing route53 route53-recovery-cluster route53-recovery-control-config",
      quickEvents: "apigateway apigatewayv2 execute-api events pipes scheduler schemas sns sqs states",
      quickContainers: "ecr ecs",
      quickAnalytics: "athena firehose glue kinesis",
      quickSecurity: "acm cognito-idp iam kms ram secretsmanager sts wafv2",
      quickOps: "cloudformation cloudtrail logs monitoring organizations ssm xray",
      quickCost: "bcm-pricing-calculator ce",
      quickFront: "amplify amplifygen3",
      quickMail: "ses",
      quickOther: "",
    };
    const categories = new Map(Object.entries(groups).flatMap(([key, names]) => names.split(" ").map(name => [name, key])));
    const picker = $("quick-services");
    const filter = $("quick-search");
    function findServices() {
      const q = filter.value.trim().toLowerCase();
      const list = catalogEntries((state.doc?.services || []).filter(s => s.disposition === "Native"))
        .filter(s => searchTarget(s, q));
      const results = $("quick-results");
      results.replaceChildren();
      for (const category of Object.keys(groups)) {
        const links = list.filter(s => (categories.get(s.name) || "quickOther") === category)
          .map(s => {
            const target = searchTarget(s, q);
            const title = resultLabel(s.name, target);
            return h("div", { cls: "quick-entry" }, servicePin(s.name),
              h("a", { href: contextual(servicePath(target)), onclick: () => picker.close() }, serviceLabel(s.name, title)));
          });
        if (links.length) results.append(h("h3", { text: t(category) }), ...links);
      }
      if (!list.length) results.append(msg("quickEmpty"));
      picker.scrollTop = 0;
    }
    function openServices() {
      filter.value = "";
      findServices();
      picker.showModal();
      filter.focus();
    }
    $("quick-open").onclick = openServices;
    $("quick-close").onclick = () => picker.close();
    filter.oninput = findServices;
    filter.onkeydown = event => {
      if (event.key === "Enter") $("quick-results").querySelector("a")?.click();
    };
    document.addEventListener("keydown", event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        if (picker.open) picker.close();
        else openServices();
      }
    });
    const favorites = new Set(store.get("favoriteServices", "").split(",").filter(Boolean).map(parentService));
    const serviceFilterButtons = [...$("svc-filters").children];
    const categorySelect = $("svc-category");
    state.view = store.get("serviceView", "catalog") === "diagnostics" ? "diagnostics" : "catalog";
    function changeView(mode) {
      state.view = mode;
      store.set("serviceView", mode);
      renderRows();
    }
    for (const button of $("svc-mode").children) button.onclick = () => changeView(button.dataset.mode);
    function selectServices(key, category = "") {
      state.serviceFilter = key;
      store.set("serviceFilter", key);
      store.set("serviceCategory", category);
      store.set("serviceQuery", "");
      categorySelect.value = category;
      $("search").value = state.query = "";
      if (key === "traffic" || key === "errors") state.view = "diagnostics";
      else state.view = store.get("serviceView", "catalog");
      renderRows();
    }
    for (const button of serviceFilterButtons) {
      button.onclick = () => selectServices(button.dataset.filter);
    }
    for (const key of Object.keys(groups)) {
      if (!groups[key]) continue;
      categorySelect.append(h("option", { value: key, "data-i18n": key, text: t(key) }));
      $("svc-groups").append(h("button", { type: "button", "data-category": key, "data-i18n": key, text: t(key),
        onclick: () => selectServices("all", key) }));
    }
    const preferredFilter = store.get("serviceFilter", "all");
    if (serviceFilterButtons.some(button => button.dataset.filter === preferredFilter)) state.serviceFilter = preferredFilter;
    categorySelect.value = store.get("serviceCategory", "");
    if (categorySelect.selectedIndex < 0) categorySelect.value = "";
    if (categorySelect.value) state.serviceFilter = "all";
    if (["traffic", "errors"].includes(state.serviceFilter)) state.view = "diagnostics";
    categorySelect.onchange = () => selectServices("all", categorySelect.value);
    $("svc-reset").onclick = () => {
      selectServices("all");
      $("search").focus();
    };
    document.addEventListener("click", event => {
      if (!$("service-columns").contains(event.target)) $("service-columns").open = false;
    });
    for (const [index, key] of ["resources", "svcRecent", "requests", "apiErrors"].entries()) {
      const pref = "hideColumn." + key;
      const box = h("input", { type: "checkbox", checked: store.get(pref, "0") !== "1" });
      const apply = () => $("ov").classList.toggle("hide-col-" + (index + 2), !box.checked);
      box.onchange = () => { apply(); store.set(pref, box.checked ? "0" : "1"); };
      $("service-columns").lastElementChild.append(h("label", null, box, h("span", { "data-i18n": key, text: t(key) })));
      apply();
    }
    $("session-cost").ontoggle = () => { if ($("session-cost").open) renderBilling(); };
    $("lang").onchange = (e) => { state.lang = e.target.value; store.set("lang", state.lang); applyLanguage(); route(); };
    $("sort").value = state.sort;
    $("sort").onchange = (e) => { state.sort = e.target.value; store.set("serviceSort", state.sort); renderRows(); };
    $("search").value = state.query = store.get("serviceQuery", "");
    $("search").oninput = (e) => { state.query = e.target.value; store.set("serviceQuery", state.query); renderRows(); };
    document.addEventListener("visibilitychange", () => (document.hidden ? stop() : start()));
    document.addEventListener("click", (e) => {
      const a = e.target.closest("a");
      if (!a || a.hash === "#app" || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || a.origin !== location.origin || !/^\/(?:[a-z][a-z0-9-]*-\d+|dashboard)\//.test(a.pathname)) return;
      e.preventDefault(); history.pushState(null, "", a.href); route();
    });
    window.addEventListener("popstate", route);
    setInterval(renderAgo, 1000);

    function switchContext() {
      $("identity-panel").hidePopover();
      if (!leaveArchitecture()) { contextControls(); return; }
      const profile = state.context.profiles.find((p) => p.name === $("profile").value);
      state.profile = profile.name;
      state.region = $("region").value || state.region;
      history.pushState(null, "", contextual(state.svc ? servicePath(state.svc) : homePath() + (state.page ? state.page + "/" : "")));
      route();
    }
    $("region").onchange = switchContext;
    $("profile").onchange = () => {
      switchContext();
    };
    (async () => {
      try {
        state.context = await call("/_locallycloud/context");
        state.region = store.get("region", state.context.defaultRegion);
        const preferred = store.get("profile", state.context.defaultProfile);
        state.profile = state.context.profiles.some((p) => p.name === preferred) ? preferred : state.context.defaultProfile;
        applyLanguage(); await route(); start();
      } catch (e) { state.error = e.message; renderHeader(); }
    })();
