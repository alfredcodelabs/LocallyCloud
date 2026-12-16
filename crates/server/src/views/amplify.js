// Read only. The example is shown to the user and is never executed by the dashboard.
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";

export function example({ region, profile, account, service }, origin) {
  const gen3 = service === "amplifygen3";
  const name = gen3 ? "local-gen3-demo" : "local-hosting-demo";
  const role = { EnvironmentRoleArn: "arn:aws:iam::" + account + ":role/AmplifyGen3" };
  const resources = gen3 ? {
    Site: { Type: "AWS::AmplifyGen3::App", Properties: {
      AppName: name, ProductionEnvironment: role, PreviewEnvironment: role,
    } },
  } : {
    Site: { Type: "AWS::Amplify::App", Properties: { Name: name, Platform: "WEB" } },
    Main: { Type: "AWS::Amplify::Branch", Properties: {
      AppId: { "Fn::GetAtt": ["Site", "AppId"] }, BranchName: "main",
    } },
  };
  const cli = profile === "instance" ?
    "env -u AWS_SESSION_TOKEN AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test aws" :
    "aws --profile " + quote(profile);
  return [cli, "--endpoint-url", quote(origin), "--region", quote(region),
    "cloudformation create-stack --stack-name", name, "--template-body", quote(JSON.stringify({ Resources: resources }))].join(" ");
}

export function siteUrl(value, gen3, origin) {
  if (typeof value !== "string") return null;
  const prefix = gen3 ? "amplifygen3-site-" : "amplify-site-";
  const url = gen3 ? "https://" + value + "/" : value;
  const port = new URL(origin).port || (origin.startsWith("https:") ? "443" : "80");
  const match = url.match(/^https:\/\/(amplify(?:gen3)?-site-)[a-f0-9]{32}\.aws\.localhost:(\d+)\/$/);
  return match && match[1] === prefix && match[2] === port ? url : null;
}

export function pathFor(gen3, id) {
  if (!id) return "/apps";
  const [app, ...rest] = id.split("/");
  const path = "/apps/" + encodeURIComponent(app) + (gen3 ? "/environments" : "/branches");
  return rest.length ? path + "/" + encodeURIComponent(rest.join("/")) + (gen3 ? "/deployments" : "/jobs") : path;
}

export function mount(root, ui) {
  const { service, id, region, inventory, signal, restRead, resourceHref, link, h, t, msg, errBox, fmtDate, fmtInt } = ui;
  const gen3 = service === "amplifygen3";
  const level = !id ? "apps" : id.includes("/") ? "history" : "children";
  const path = pathFor(gen3, id);
  const read = suffix => restRead(service, path + suffix);
  const title = level === "apps" ? "ampApps" : level === "history" ? "ampHistory" : gen3 ? "ampEnvironments" : "ampBranches";
  const button = (key, onclick) => h("button", { type: "button", text: t(key), onclick });
  const go = target => resourceHref(service, target);
  const origin = location.origin;
  const entries = [];
  const totals = h("div", { cls: "amp-totals" });
  const failed = h("input", { type: "checkbox", onchange: filterHistory });
  const failureFilter = h("label", { cls: "check", hidden: true }, failed, t("ampOnlyErrors"));
  function filterHistory() {
    const summary = { ampLoaded: entries.length, ampSuccessful: 0, ampFailedCount: 0, ampPendingCount: 0 };
    entries.forEach((item, index) => {
      const outcome = item.Status ?? item.status;
      if (outcome === "FAILED") summary.ampFailedCount++;
      else if (outcome === "PENDING") summary.ampPendingCount++;
      else if (["SUCCEED", "SUCCEEDED"].includes(outcome)) summary.ampSuccessful++;
      list.children[index].hidden = failed.checked && outcome !== "FAILED";
    });
    failureFilter.hidden = !summary.ampFailedCount;
    if (entries.length) totals.replaceChildren(...Object.entries(summary).map(([key, n]) =>
      h("div", { cls: "stat" }, h("b", { cls: key === "ampFailedCount" && n ? "b-bad" : "", text: fmtInt(n) }),
        h("span", { text: t(key) }))));
  }
  const tokens = new Set();
  let token;
  const list = h("div", { cls: "amp-list" });
  const count = h("span", { cls: "amp-count" });
  const state = h("div", { role: "status" });
  const search = h("input", { type: "search", placeholder: t("ampSearch"), "aria-label": t("ampSearch"),
    oninput: () => {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      for (const row of list.children) {
        row.hidden = !row.textContent.toLowerCase().includes(q);
        if (!row.hidden) shown++;
      }
      count.textContent = fmtInt(shown) + " / " + fmtInt(entries.length);
      unmatched.hidden = shown > 0;
    } });
  const unmatched = msg("noMatch");
  unmatched.hidden = true;
  const more = button("loadMore", load);
  more.hidden = true;
  const heading = h("div", { cls: "amp-heading" }, h("h3", null, t(title), " ", count), level === "apps" && search, level === "history" && failureFilter);

  function copy(text, key) {
    const control = button(key, async () => {
      try {
        await navigator.clipboard.writeText(text);
        control.textContent = t("ampCopied");
      } catch {
        control.textContent = t("ampCopyFail");
      }
    });
    return control;
  }

  function connection() {
    return h("section", { cls: "amp-connection" }, h("h3", { text: t("ampConnection") }),
      h("dl", null, [["ampEndpoint", origin], ["region", region], ["accountId", ui.account], ["profile", ui.profile]]
        .flatMap(([key, value]) => [h("dt", { text: t(key) }), h("dd", null,
          h("code", { text: value }), copy(value, "ampCopy"))])));
  }

  function welcome() {
    const command = example(ui, origin);
    const guide = h("details", { cls: "amp-guide" }, h("summary", { text: t("ampGuideTitle") }),
      msg(gen3 ? "ampSetup3" : "ampSetup"), h("pre", null, h("code", { text: command })),
      h("div", { cls: "amp-actions" }, copy(command, "ampCLI"), button("ampRefresh", ui.refresh)));
    const other = (inventory?.[service]?.regions || []).filter(r => r !== region);
    const alternate = gen3 ? "amplify" : "amplifygen3";
    const elsewhere = inventory?.[alternate]?.regions?.includes(region);
    const docs = gen3 ? "deploy-your-app-app.html" : "manual-deploys.html";
    const step = (number, label, description) => h("li", null, h("b", { text: number }),
      h("div", null, h("strong", { text: t(label) }), msg(description)));
    return h("div", { cls: "amp-start" },
      h("section", { cls: "amp-welcome" }, h("span", { cls: "amp-kicker", text: t("ampLocal") }),
        h("h3", { text: t("ampEmpty", { region }) }), h("p", { text: t(gen3 ? "ampIntro3" : "ampIntro") }),
        elsewhere && h("p", null, t("ampOtherTab"), " · ", link(resourceHref(alternate, ""), gen3 ? "Hosting" : "Amplify Gen 3")),
        other.length > 0 && h("p", null, t("ampOther"), " · ", other.map(r => link(ui.contextual("/" + r + "/" + service), r + " "))),
        guide, h("a", { href: "https://docs.aws.amazon.com/amplify/latest/userguide/" + docs,
          target: "_blank", rel: "noopener noreferrer", text: t("ampDocs") + " ↗" })),
      connection(),
      h("ol", { cls: "amp-steps" }, step(1, "ampFirst", "ampExampleIntro"),
        step(2, gen3 ? "ampBuild" : "ampPackage", gen3 ? "ampBuildHint" : "ampZip"),
        step(3, "ampSite", "ampTLS")),
      h("div", { cls: "amp-hints" }, msg("ampLimits"), msg("ampCheck")));
  }

  function itemRow(item) {
    const app = level === "apps";
    const name = app ? (gen3 ? item.AppName : item.name) : (gen3 ? item.EnvironmentName : item.branchName);
    const target = app ? (gen3 ? item.AppName : item.appId) : id + "/" + name;
    const detail = app ? (gen3 ? "Gen 3" : item.appId) : (gen3 ? item.Type : item.stage);
    return h("a", { href: go(target), cls: "amp-row" },
      h("div", null, h("strong", { text: name }), h("small", { text: detail === "NONE" ? t("ampNoBranchStage") : detail })),
      h("span", { cls: "dim", text: fmtDate(item.UpdatedAt ?? item.CreatedAt ?? item.updateTime) }),
      h("span", { text: t(app ? (gen3 ? "ampEnvironments" : "ampBranches") : "ampHistory") + " →" }));
  }

  function status(value) {
    const option = { SUCCEED: ["ampDone", "ok"], SUCCEEDED: ["ampDone", "ok"],
      FAILED: ["ampFail", "bad"], PENDING: ["ampPending", "warn"] }[value];
    return h("span", { cls: "badge" + (option ? " b-" + option[1] : ""), text: option ? t(option[0]) : value });
  }

  function deployment(item) {
    const key = item.DeploymentId ?? item.jobId;
    const result = item.Status ?? item.status;
    const content = h("div", { cls: "amp-detail" });
    const row = h("details", { cls: "amp-deploy" }, h("summary", null,
      h("strong", { text: "#" + key }), status(result),
      h("span", { cls: "dim", text: fmtDate(item.CreatedAt ?? item.startTime) }), t("ampSteps")), content);
    let loaded = false;
    async function inspect() {
      if (loaded || !row.open || signal.aborted) return;
      loaded = true;
      content.replaceChildren(msg("loading"));
      try {
        const data = await read("/" + encodeURIComponent(key));
        if (signal.aborted) return;
        const step = data.steps?.find(step => step.stepName === "DEPLOY");
        const reason = data.StatusReason || item.StatusReason || step?.statusReason;
        const url = siteUrl(data.DomainName ?? item.DomainName ?? step?.context, gen3, origin);
        const lines = [];
        if (data.migration) lines.push(h("p", null, t("ampMigrate"), " · ", status(data.migration.Status)));
        if (step) lines.push(h("p", null, step.stepName, " · ", status(step.status), " · ", fmtDate(step.endTime)));
        else if (gen3) lines.push(h("p", null, t("ampDeploy"), " · ", status(data.Status), " · ", fmtDate(data.EndedAt)));
        if (result === "FAILED") {
          if (reason) lines.push(h("p", { cls: "b-bad", text: reason }));
          if (reason?.includes("index.html")) lines.push(msg("ampMissingIndex"));
          if (data.StatusReasonCode === "MIGRATION_FAILED") lines.push(msg("ampMigration"));
          lines.push(msg("ampPrev"));
        } else if (result === "PENDING") lines.push(msg("ampWait"));
        else if (url) {
          lines.push(h("div", { cls: "amp-actions" }, h("a", { href: url, target: "_blank",
            rel: "noopener noreferrer", text: t("ampOpen") + " ↗" }), copy(url, "ampCopyUrl")));
          if (!gen3) lines.push(msg("ampBranchUrl"));
        } else lines.push(msg("ampNoSite"));
        content.replaceChildren(...lines);
      } catch (error) {
        loaded = false;
        if (!signal.aborted) content.replaceChildren(errBox(error), button("ampRetry", inspect));
      }
    }
    row.ontoggle = inspect;
    row.open = entries.length === 0;
    return row;
  }

  async function load() {
    more.hidden = true;
    state.replaceChildren(msg("loading"));
    try {
      const page = await read(token ? "?nextToken=" + encodeURIComponent(token) : "");
      if (signal.aborted) return;
      if (!Array.isArray(page.items)) throw new Error(t("activityUnavailableShort"));
      if (page.nextToken && tokens.has(page.nextToken)) throw new Error(t("repeatedPageToken"));
      if (!entries.length && !page.items.length && !page.nextToken && level === "apps") {
        root.replaceChildren(welcome());
        return;
      }
      for (const item of page.items) {
        list.append(level === "history" ? deployment(item) : itemRow(item));
        entries.push(item);
      }
      token = page.nextToken;
      if (token) tokens.add(token);
      more.hidden = !token;
      count.textContent = fmtInt(entries.length) + (token ? "+" : "");
      if (search.value) search.oninput();
      if (level === "history") filterHistory();
      if (entries.length || token) state.replaceChildren();
      else if (level === "history") state.replaceChildren(msg("ampNoDeploy"),
        msg(gen3 ? "ampFirstRelease3" : "ampFirstRelease"), msg(gen3 ? "ampBuildHint" : "ampZip"));
      else state.replaceChildren(msg(gen3 ? "ampNoEnv" : "ampBranchEmpty"));
    } catch (error) {
      if (!signal.aborted) state.replaceChildren(errBox(error), button("ampRetry", load));
    }
  }

  root.replaceChildren(heading, totals, list, unmatched, state, more);
  if (level === "apps") {
    const alternate = gen3 ? "amplify" : "amplifygen3";
    if (inventory?.[alternate]?.regions?.includes(region)) {
      root.append(h("p", null, t("ampOtherTab"), " · ", link(resourceHref(alternate, ""), gen3 ? "Hosting" : "Amplify Gen 3")));
    }
  }
  if (level === "history") root.append(msg("ampTLS"));
  load();
}
