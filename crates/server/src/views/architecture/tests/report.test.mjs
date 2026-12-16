import test from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../catalog.js';
import * as M from '../model.js';
import * as Report from '../report.js';
import { I18N } from '../i18n.js';
import { snapshot } from './fixture.mjs';

const fact = (id, value, evidence = `X.Properties.${id} (template)`) => ({ id, value, evidence });
function model() {
  const base = snapshot({ only: ['Queue', 'Worker', 'Mapping'] });
  base.nodes.push(
    { id: 'Ledger', name: 'Ledger', type: 'AWS::S3::Bucket', status: 'CREATE_COMPLETE', physicalId: 'ledger', facts: [fact('tls-only', 'enforced'), fact('public-access-block', 'enabled'), fact('resource-policy', 'restricted'), fact('versioning', 'enabled')] },
    { id: 'Open', name: 'Open', type: 'AWS::S3::Bucket', status: 'CREATE_COMPLETE', physicalId: 'open', facts: [fact('tls-only', 'not-declared', 'Open|Policy <b> (template)'), fact('resource-policy', 'public')] },
    { id: 'Gone', name: 'Gone', type: 'AWS::S3::Bucket', status: 'DELETE_COMPLETE', physicalId: '' });
  base.nodes.find(n => n.id === 'Queue').facts = [fact('tls-only', 'enforced')];
  base.nodes.find(n => n.id === 'Worker').facts = [fact('role-privilege', 'unknown'), fact('reserved-concurrency', 'limited')];
  return M.validate(base);
}
const rank = (s) => [...C.SEVERITIES].reverse().indexOf(s);

test('the report lists only control gaps, ranked by severity, with the unmet evidence', () => {
  const report = Report.build(model(), 'en');
  assert.equal(report.format, Report.FORMAT);
  assert.equal(report.basis, 'declared-configuration');
  assert(report.findings.length > 0);
  assert(report.findings.every(f => f.element.name !== 'Ledger'), 'a resource with every control declared has no finding');
  assert(report.findings.every(f => f.element.name !== 'Gone'), 'deleted resources are not reported');
  for (let i = 1; i < report.findings.length; i++) {
    assert(rank(report.findings[i - 1].severity) <= rank(report.findings[i].severity), 'most severe first');
  }
  const tls = report.findings.find(f => f.rule === 'LC-S3-I-002' && f.element.name === 'Open');
  assert.deepEqual(tls.evidence.map(e => [e.fact, e.value]), [['tls-only', 'not-declared']]);
  assert(tls.recommendation.length > 0 && tls.recommendation.every(r => r.text));
  assert.equal(tls.decision, null);
  const total = Object.values(report.summary.findings).reduce((a, b) => a + b, 0);
  assert.equal(total, report.findings.length);
});

test('controls without a visible setting are grouped with their reason, not reported as findings', () => {
  const report = Report.build(model(), 'en');
  assert(report.unverified.length > 0);
  assert(report.unverified.every(u => ['no-fact', 'cannot-evaluate'].includes(u.reason) && u.elements > 0));
  const reasons = new Set(report.unverified.map(u => u.reason));
  assert(reasons.has('cannot-evaluate'), 'an unknown role privilege cannot be evaluated');
  assert(reasons.has('no-fact'));
});

test('the report covers the whole stack whatever saved view is open', () => {
  const m = model();
  m.views = [{ id: 'v', name: 'Only queue', nodeIds: ['Queue'], layout: [] }];
  const whole = Report.build(m, 'en');
  assert(whole.findings.some(f => f.element.name === 'Open'));
});

test('markdown keeps every table row intact and carries no raw HTML', () => {
  const report = Report.build(model(), 'es');
  const t = (key, vars = {}) => (I18N.es[key] ?? key).replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? '');
  const text = Report.markdown(report, { t, severity: s => I18N.es['arSeverity_' + s], category: c => c, status: s => s });
  assert(text.startsWith('# Reporte de seguridad: '));
  assert(!text.includes('<b>'), 'evidence is escaped');
  assert(text.includes('Open\\|Policy &lt;b&gt;'));
  for (const line of text.split('\n').filter(l => l.startsWith('|'))) {
    assert(line.endsWith(' |'), line);
  }
});

test('every report text exists in every language', () => {
  const keys = Object.keys(I18N.en).filter(k => k.startsWith('arReport'));
  assert(keys.length > 10);
  for (const language of Object.keys(I18N)) {
    for (const key of [...keys, 'arPhaseNote_report']) {
      assert(I18N[language][key], `${language}.${key}`);
    }
  }
});

test('priority skips settled decisions until a new review is due', () => {
  const findings = Report.build(model()).findings.map(f => ({ ...f, decision: 'accepted' }));
  assert.equal(Report.priority(findings, []), undefined);
  findings[1].decision = 'open';
  assert.equal(Report.priority(findings, []), findings[1]);
  const first = findings[0];
  assert.equal(Report.priority(findings, [{ target: first.element.target, catalogId: first.rule, needsReview: true }]), first);
  first.decision = null;
  assert.equal(Report.priority(findings, []), first);
});

test('documented views share resources, reject dependencies and preserve missing links on refresh', async () => {
  const R = await import('../engine.js');
  const base = M.validate(snapshot());
  const boundary = { stage: 'A', actor: 'Reader', owner: 'Team', control: 'Review', data: 'Events', source: 'ADR', crossing: 'Queue to worker', flowIds: [base.edges[0].id] };
  const view = { id: 'B1', name: 'Delivery', nodeIds: ['Queue', 'Worker', 'Table'], boundary };
  const command = { type: 'add-boundaries', views: [view, { ...view, id: 'B2' }] };
  const reviewed = M.validate(await R.checkProposal(base, await R.proposal(base, command)));
  const report = Report.build(reviewed);
  assert.equal(report.boundaries.length, 2);
  assert.equal(report.boundaries[0].configured, 1);
  assert.equal(report.boundaries[0].evidenceCount, 0);
  assert.deepEqual(report.findings, Report.build(base).findings);
  assert.deepEqual(M.importModel(JSON.parse(JSON.stringify(reviewed))).views, reviewed.views);
  const refreshed = M.merge(reviewed, M.validate(snapshot({ only: ['Queue', 'Table'] })));
  assert.equal(Report.build(refreshed).boundaries[0].missing, 2);
  assert.throws(() => R.command(reviewed, command), /Duplicate/);
  boundary.flowIds = [base.edges.find(e => e.kind === 'dependency').id];
  assert.throws(() => R.command(base, command), /Invalid boundary flow/);
  boundary.flowIds = [];
  boundary.verified = true;
  assert.throws(() => R.command(base, command), /Unsupported/);
});

test('boundary context survives refresh and pending work follows the selected scope', () => {
  const m = M.validate(snapshot());
  const boundary = { stage: 'One', crossing: 'Queue to worker', actor: 'Worker', data: 'Message', owner: 'Ops',
    control: 'Check publisher', source: 'ADR', context: 'Internal publisher only', flowIds: [m.edges[0].id] };
  m.views.push({ id: 'L1', name: 'Delivery', nodeIds: ['Queue', 'Worker'], layout: [], boundary });
  for (const [id, target, status, needsReview] of [
    ['a', 'n:Queue', 'open', false], ['b', 'n:Table', 'open', false],
    ['c', 'e:' + m.edges[0].id, 'accepted', true], ['d', 'n:Worker', 'accepted', false],
  ]) {
    m.threats.push({ id, target, title: id, category: 'Tampering', status, needsReview, note: 'Review' });
  }
  const review = M.importModel(JSON.parse(JSON.stringify(m)));
  const [result] = Report.build(review).boundaries;
  assert.deepEqual(result.pendingIds, ['a', 'c']);
  assert.equal(M.merge(review, M.validate(snapshot())).views[0].boundary.context, boundary.context);
  boundary.context = 'x'.repeat(1025);
  assert.throws(() => M.validate(m), /oversized/);
});
