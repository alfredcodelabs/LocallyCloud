import { test } from "node:test";
import assert from "node:assert/strict";
import { measuredRun, compareTraffic, forecast, exampleUnits, exampleRows, relatedCharges } from "./costs.js";

function snapshot(count) {
  return {
    accountId: "sample", region: "us-east-1", stack: "orders", start: "2026-12-15",
    catalogId: "v1", omitted: 0, unassigned: 2, spike: true,
    rows: [{ service: "sqs", operation: "SendMessage", resource: "orders",
      usage: { requests: count, bytesIn: count * 8, errors: 0 }, usd: count * 0.0000004, advice: "batch" }]
  };
}

test("a single reproduction excludes earlier traffic and period advice", () => {
  const end = snapshot(11);
  end.rows.push({ service: "s3", operation: "CreateBucket", usage: { requests: 1 }, usd: null });
  const run = measuredRun(snapshot(10), end);
  assert.equal(run.requests, 2);
  assert.equal(run.pricedRequests, 1);
  assert.ok(Math.abs(run.usd - 0.0000004) < 1e-15);
  assert.equal(run.rows[0].usage.bytesIn, 8);
  assert.equal(run.rows[0].advice, null);
  assert.equal(run.spike, false);
  assert.equal(run.rows[1].usd, null);
});

test("hourly ALB maxima remain a report cost outside sampled forecasts", () => {
  const before = snapshot(0);
  const after = snapshot(0);
  const alb = { service: "elasticloadbalancing", operation: "LcuUsage", resource: "orders" };
  before.rows.push({ ...alb, usage: { requests: 20 }, usd: 0.01, pricedRequests: 20 });
  after.rows.push({ ...alb, usage: { requests: 30 }, usd: 0.03, pricedRequests: 30 });
  const run = measuredRun(before, after);
  assert.equal(run.requests, 10);
  assert.equal(run.pricedRequests, 0);
  assert.equal(run.rows[0].usd, null);
  assert.equal(forecast(run.rows, 10, 10000, 30).total, null);
});

test("idle time generates no requests or estimates", () => {
  const run = measuredRun(snapshot(10), snapshot(10));
  assert.deepEqual(run.rows, []);
  assert.equal(run.usd, null);
  assert.equal(run.requests, 0);
});

test("incomparable snapshots cannot produce a test estimate", () => {
  for (const change of [{ start: "2026-12-16" }, { stack: "other" }, { catalogId: "v2" },
    { omitted: 1 }, { rows: [] }, { region: "us-east-2" }, { accountId: "other" }]) {
    assert.equal(measuredRun(snapshot(10), { ...snapshot(11), ...change }), null);
  }
  assert.equal(measuredRun(snapshot(10), snapshot(9)), null);
});

test("business volume scales all calls, independent of test duration", () => {
  const rows = snapshot(50).rows;
  rows.push({ service: "cloudformation", usd: null });
  const daily = forecast(rows, 10, 100000, 1);
  assert.ok(Math.abs(daily.total - 6) < 1e-10);
  assert.equal(daily.events, 3000000);
  assert.equal(daily.ranked.length, 1);
  assert.ok(Math.abs(forecast(rows, 10, 1000000, 7).total - 60 / 7) < 1e-10);
  assert.ok(Math.abs(forecast(rows, 10, 1000000, 30).total - 2) < 1e-10);
});

test("indirect costs use explicit per-event assumptions and rank by impact", () => {
  const model = forecast(snapshot(1).rows, 1, 100000, 1, { trailCopies: 3 });
  assert.deepEqual(model.ranked.map(r => r.service), ["CloudTrail", "sqs"]);
  assert.ok(Math.abs(model.total - 10.2) < 1e-10);
  const express = forecast([], 1, 1000000, 30, { expressRuns: 1, expressTime: 0.1 });
  assert.equal(express.ranked.length, 1);
  assert.ok(Math.abs(express.total - 2.667) < 1e-10);
});

test("missing samples, empty coverage and invalid inputs never become a zero quote", () => {
  assert.equal(forecast([], 1, 100000, 1).total, null);
  for (const sample of [0, -1, NaN, 0.5, 1e10]) assert.equal(forecast([], sample, 100000, 1), null);
  assert.equal(forecast([], 1, 100000, 0), null);
  assert.equal(forecast([], 1, 100000, 1, { trailCopies: -1 }), null);
});

test("measured coverage excludes requests with no billable units recorded", () => {
  const before = snapshot(10);
  const after = snapshot(12);
  before.rows[0].pricedRequests = 7;
  after.rows[0].pricedRequests = 8;
  const run = measuredRun(before, after);
  assert.equal(run.requests, 2);
  assert.equal(run.pricedRequests, 1);
});

test("independent callers sharing a queue stay separate without doubling the forecast", () => {
  const pair = (first, second) => ({ ...snapshot(0), rows: [
    { ...snapshot(first).rows[0], sourceArn: "payments" },
    { ...snapshot(second).rows[0], sourceArn: "ledger" }
  ] });
  const run = measuredRun(pair(9, 20), pair(10, 23));
  assert.equal(run.requests, 4);
  const model = forecast(run.rows, 2, 100000, 1);
  assert.equal(model.hops[0].source, "ledger");
  assert.equal(model.hops[0].perEvent, 1.5);
  assert.equal(model.hops[1].perEvent, 0.5);
  assert.ok(Math.abs(model.total - 2.4) < 1e-10);
  assert.equal(model.total, model.hops[0].cost + model.hops[1].cost);
});

test("internal calls without rates remain visible", () => {
  const model = forecast([{ service: "events", sourceArn: "payments", usage: { requests: 2 }, usd: null }], 1, 100000, 1);
  assert.equal(model.hops[0].cost, null);
  assert.equal(model.hops[0].perEvent, 2);
  assert.equal(model.total, null);
});

test("SQS polling remains observable without becoming traffic per business event", () => {
  const poll = { ...snapshot(1735).rows[0], operation: "ReceiveMessage", sourceArn: "consumer" };
  const only = forecast([poll], 1, 100000, 1);
  assert.equal(only.total, null);
  assert.equal(only.hops.length, 0);
  const mixed = forecast([poll, ...snapshot(1).rows], 1, 100000, 1);
  assert.ok(Math.abs(mixed.total - 1.2) < 1e-10);
});

test("an editable example uses unit prices and does not multiply by installed resources", () => {
  const units = exampleUnits({ sqs: 26, lambda: 32, dynamodb: 4 });
  const rates = { sqs: 4e-7, dbWrite: 6.25e-7, lambdaArm: 2e-7, lambdaArmTime: 0.0000133334 };
  const rows = exampleRows(units, rates, true);
  assert.equal(rows.length, 3);
  assert.ok(Math.abs(forecast(rows, 1, 100000, 1).total - 8.07501) < 1e-8);
  assert.equal(exampleRows({ ...units, memory: 0 }, rates, true), null);
  assert.equal(exampleRows(units, {}, true), null);
  assert.equal(exampleUnits({ sqs: 1 }).lambda, 0);
});

test("traffic comparison preserves weekly cadence and splits out optional costs", () => {
  const model = forecast(snapshot(3).rows, 1, 300000, 7, { trailCopies: 10 });
  const lines = compareTraffic(model, 300000);
  assert.deepEqual(lines.map(line => line.volume), [100000, 300000, 500000, 800000, 1000000]);
  assert.equal(lines[1].total, model.total);
  assert.ok(Math.abs(lines[0].base - 3 * 0.0000004 * 100000 * 30 / 7) < 1e-12);
  assert.ok(Math.abs(lines[4].extra - 10 * 0.10 / 100000 * 1e6 * 30 / 7) < 1e-11);
  assert.equal(model.ranked[0].lines[0].units, 10 * model.events);
});

test("an extras-only comparison keeps the unknown base distinct from zero", () => {
  const lines = compareTraffic(forecast([], 1, 100000, 1, { trailCopies: 1 }), 100000);
  assert.equal(lines.length, 5);
  assert.equal(lines[0].base, null);
  assert.equal(lines[0].total, 3);
});

test("storage stays constant when usage doubles or reaches zero", () => {
  const rows = [{ service: "secretsmanager", operation: "GetSecretValue", usage: { requests: 1 }, usd: 0.000005 }];
  const resources = [{ service: "secretsmanager", active: 1, monthlyUsd: 0.40 }];
  for (const [volume, expected] of [[0, 0.40], [100000, 0.90], [200000, 1.40]]) {
    const model = forecast(rows, 1, volume, 30, {}, resources);
    assert.ok(Math.abs(model.total - expected) < 1e-12);
    assert.equal(model.fixed, 0.40);
    const comparison = compareTraffic(model, volume);
    assert.equal(comparison.find(line => line.volume === 100000).total, 0.90);
  }
  assert.equal(forecast([], NaN, 0, 30, {}, resources).total, 0.40);
});

test("related charges follow observed services or stack inventory", () => {
  assert.deepEqual(relatedCharges({ rows: [], inventory: { lambda: 1 } }), []);
  assert.deepEqual(relatedCharges({ rows: [{ service: "logs", usd: 0.5 }],
    inventory: { monitoring: 1, ec2: 1 } }), ["costGapLogStorage", "costGapMonitoring", "costGapNetwork"]);
  assert.deepEqual(relatedCharges({ rows: [{ service: "monitoring" }] }), ["costGapMonitoring"]);
});
