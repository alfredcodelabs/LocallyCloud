import { test } from "node:test";
import assert from "node:assert/strict";
import { example, pathFor, siteUrl } from "./amplify.js";

const endpoint = "http://127.0.0.1:4566";
const site = "amplify-site-" + "a".repeat(32) + ".aws.localhost:4566";
const domain = site.replace("amplify-", "amplifygen3-");

test("site links require the expected local HTTPS host and instance port", () => {
  const url = "https://" + site + "/";
  assert.equal(siteUrl(url, false, endpoint), url);
  assert.equal(siteUrl(domain, true, endpoint), "https://" + domain + "/");
  for (const unsafe of [url + "?token=x", url.replace("4566", "9999"), url.replace("https:", "http:"),
    "https://example.org/", "https://amplify-upload.aws.localhost:4566/", undefined]) {
    assert.equal(siteUrl(unsafe, false, endpoint), null);
  }
  assert.equal(siteUrl(site, true, endpoint), null);
});

test("a branch containing slashes stays a single REST path segment", () => {
  assert.equal(pathFor(false, "d123/feat/test#2"), "/apps/d123/branches/feat%2Ftest%232/jobs");
  assert.equal(pathFor(true, "demo/preview"), "/apps/demo/environments/preview/deployments");
  assert.equal(pathFor(true, ""), "/apps");
});

test("the copyable template targets the selected local profile and region", () => {
  const ctx = { account: "123456789012", service: "amplifygen3", profile: "team's dev", region: "us-west-2" };
  const command = example(ctx, endpoint);
  assert(command.includes("--profile 'team'\\''s dev'"));
  assert(command.includes("--endpoint-url '" + endpoint + "' --region 'us-west-2'"));
  assert(command.includes("arn:aws:iam::123456789012:role/AmplifyGen3"));
  assert(example({ ...ctx, profile: "instance", service: "amplify" }, endpoint).includes("AWS::Amplify::Branch"));
});
