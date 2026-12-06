/**
 * fixture-suite.test.js
 * End-to-end tests running the full analysis pipeline against each fixture.
 * Checks that the actual output matches expected behavior from the PRD.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolve, join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { analyzeFixture } from '../src/analyze-fixture.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = resolve(__dirname, '..', 'fixtures');

function fixtureDir(name) {
  return join(FIXTURES_DIR, name);
}

// ─── F-01: Direct API use ─────────────────────────────────────────────────────

test('F-01 Direct: detects browser.history.search with direct method', () => {
  const report = analyzeFixture(fixtureDir('F-01-direct'));
  assert.equal(report.fixtureId, 'F-01');
  assert.equal(report.parseErrors.length, 0, 'no parse errors expected');
  assert.equal(report.analysisCompleteness, true);

  const historyApis = report.detectedApis.filter(a =>
    a.apiPath.startsWith('browser.history')
  );
  assert.ok(historyApis.length >= 1, 'should detect at least one browser.history API');

  const searchApi = report.detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(searchApi, 'browser.history.search must be detected');
  assert.equal(searchApi.detectionMethod, 'direct');
  assert.equal(searchApi.confidence, 'high');
  assert.ok(searchApi.file, 'must include file');
  assert.ok(searchApi.line >= 1, 'line must be >= 1');
  assert.ok(searchApi.column >= 0, 'column must be >= 0');
  assert.equal(searchApi.requiredPermission, 'history');

  const finding = report.findings.find(f => f.permission === 'history');
  assert.ok(finding, 'should have a finding for history');
  assert.equal(finding.label, 'supported-by-detected-usage');
});

// ─── F-02: Potentially unused ────────────────────────────────────────────────

test('F-02 Potentially unused: history declared but not used → potentially-unused', () => {
  const report = analyzeFixture(fixtureDir('F-02-potentially-unused'));
  assert.equal(report.fixtureId, 'F-02');
  assert.equal(report.parseErrors.length, 0);
  assert.equal(report.detectedApis.length, 0, 'no APIs should be detected');

  const historyFinding = report.findings.find(f => f.permission === 'history');
  assert.ok(historyFinding, 'should have a finding for history');
  assert.equal(historyFinding.label, 'potentially-unused');
  assert.equal(report.findings.length, 1, 'only history finding should be present');
  // Must NOT say "definitely"
  assert.ok(!historyFinding.description.includes('definitely'));
});

// ─── F-03: Undeclared permission ─────────────────────────────────────────────

test('F-03 Undeclared: history used but not declared → detected-usage-not-declared', () => {
  const report = analyzeFixture(fixtureDir('F-03-undeclared'));
  assert.equal(report.fixtureId, 'F-03');
  assert.equal(report.parseErrors.length, 0);

  const undeclaredFinding = report.findings.find(
    f => f.label === 'detected-usage-not-declared' && f.permission === 'history'
  );
  assert.ok(undeclaredFinding, 'should report history as detected-usage-not-declared');

  const cookiesFinding = report.findings.find(f => f.permission === 'cookies');
  assert.ok(cookiesFinding, 'should also have a finding for cookies');
  assert.equal(cookiesFinding.label, 'supported-by-detected-usage');
});

// ─── F-04: Alias ─────────────────────────────────────────────────────────────

test('F-04 Alias: const b = browser; b.history.search() → alias detection', () => {
  const report = analyzeFixture(fixtureDir('F-04-alias'));
  assert.equal(report.fixtureId, 'F-04');
  assert.equal(report.parseErrors.length, 0);

  const searchApi = report.detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(searchApi, 'browser.history.search must be detected via alias');
  assert.equal(searchApi.detectionMethod, 'alias');

  const finding = report.findings.find(f => f.permission === 'history');
  assert.ok(finding);
  assert.equal(finding.label, 'supported-by-detected-usage');
});

// ─── F-05: Destructuring ─────────────────────────────────────────────────────

test('F-05 Destructuring: { history } = browser; history.search() → destructuring detection', () => {
  const report = analyzeFixture(fixtureDir('F-05-destructuring'));
  assert.equal(report.fixtureId, 'F-05');
  assert.equal(report.parseErrors.length, 0);

  const searchApi = report.detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(searchApi, 'browser.history.search must be detected via destructuring');
  assert.equal(searchApi.detectionMethod, 'destructuring');
  assert.equal(searchApi.confidence, 'medium');

  const finding = report.findings.find(f => f.permission === 'history');
  assert.ok(finding);
  assert.equal(finding.label, 'supported-by-detected-usage');
});

// ─── F-06: Constant computed property ────────────────────────────────────────

test('F-06 Constant-property: browser["history"].search() → constant-property detection', () => {
  const report = analyzeFixture(fixtureDir('F-06-constant-property'));
  assert.equal(report.fixtureId, 'F-06');
  assert.equal(report.parseErrors.length, 0);

  const searchApi = report.detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(searchApi, 'browser.history.search must be detected via constant-property');
  assert.equal(searchApi.detectionMethod, 'constant-property');
  assert.equal(searchApi.confidence, 'high');

  const finding = report.findings.find(f => f.permission === 'history');
  assert.ok(finding);
  assert.equal(finding.label, 'supported-by-detected-usage');
});

// ─── F-07: Dynamic / unresolved access ───────────────────────────────────────

test('F-07 Dynamic: browser[namespace][method]() → unresolved, not high-confidence unused', () => {
  const report = analyzeFixture(fixtureDir('F-07-dynamic'));
  assert.equal(report.fixtureId, 'F-07');
  assert.equal(report.parseErrors.length, 0);

  assert.ok(
    report.unresolvedAccesses.length > 0,
    'should record at least one unresolved access'
  );

  // History is declared; with unresolved accesses present, it must NOT be "potentially-unused"
  const historyFinding = report.findings.find(f => f.permission === 'history');
  assert.ok(historyFinding, 'should have a finding for history');
  assert.notEqual(
    historyFinding.label,
    'potentially-unused',
    'must not label history as potentially-unused when unresolved accesses exist'
  );
  assert.equal(historyFinding.label, 'uncertain');
});

// ─── F-08: Parse error ────────────────────────────────────────────────────────

test('F-08 Parse error: invalid syntax → parse error recorded, completeness=false', () => {
  const report = analyzeFixture(fixtureDir('F-08-parse-error'));
  assert.equal(report.fixtureId, 'F-08');
  assert.ok(report.parseErrors.length > 0, 'should record at least one parse error');
  assert.equal(report.analysisCompleteness, false, 'completeness should be false');

  const parseError = report.parseErrors[0];
  assert.ok(parseError.file, 'parse error must include file');
  assert.ok(typeof parseError.message === 'string', 'parse error must have a message');
  assert.ok(parseError.line !== null && parseError.line > 0, 'parse error line must be positive number');
  assert.ok(parseError.column !== null && parseError.column >= 0, 'parse error column must be non-negative number');

  // History is declared; with parse error, it must NOT be labeled "potentially-unused"
  const historyFinding = report.findings.find(f => f.permission === 'history');
  assert.ok(historyFinding);
  assert.equal(historyFinding.label, 'uncertain');
});

// ─── F-09: Unknown API ────────────────────────────────────────────────────────

test('F-09 Unknown API: browser.notifications and alarms not in map → unmapped-api findings', () => {
  const report = analyzeFixture(fixtureDir('F-09-unknown-api'));
  assert.equal(report.fixtureId, 'F-09');
  assert.equal(report.parseErrors.length, 0);

  const unmappedFindings = report.findings.filter(f => f.label === 'unmapped-api');
  assert.equal(unmappedFindings.length, 2, 'should produce two unmapped-api findings');

  const notifFinding = unmappedFindings.find(f => f.evidence[0]?.apiPath === 'browser.notifications.create');
  assert.ok(notifFinding, 'browser.notifications.create unmapped finding required');
  assert.equal(notifFinding.permission, null);

  const alarmsFinding = unmappedFindings.find(f => f.evidence[0]?.apiPath === 'browser.alarms.create');
  assert.ok(alarmsFinding, 'browser.alarms.create unmapped finding required');
  assert.equal(alarmsFinding.permission, null);
});

// ─── F-10: Multi-file ─────────────────────────────────────────────────────────

test('F-10 Multi-file: evidence aggregated across two files', () => {
  const report = analyzeFixture(fixtureDir('F-10-multi-file'));
  assert.equal(report.fixtureId, 'F-10');
  assert.equal(report.parseErrors.length, 0);
  assert.equal(report.analysisCompleteness, true);

  // history should come from background.js
  const historyApi = report.detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(historyApi, 'browser.history.search should be detected from background.js');
  assert.equal(historyApi.file, 'background.js');

  // cookies should come from content.js
  const cookiesApi = report.detectedApis.find(a => a.apiPath === 'browser.cookies.getAll');
  assert.ok(cookiesApi, 'browser.cookies.getAll should be detected from content.js');
  assert.equal(cookiesApi.file, 'content.js');

  const historyFinding = report.findings.find(f => f.permission === 'history');
  assert.ok(historyFinding);
  assert.equal(historyFinding.label, 'supported-by-detected-usage');

  const cookiesFinding = report.findings.find(f => f.permission === 'cookies');
  assert.ok(cookiesFinding);
  assert.equal(cookiesFinding.label, 'supported-by-detected-usage');
});

// ─── Determinism check ────────────────────────────────────────────────────────

test('Determinism: F-01 analyzed twice produces identical JSON output', () => {
  const report1 = analyzeFixture(fixtureDir('F-01-direct'));
  const report2 = analyzeFixture(fixtureDir('F-01-direct'));
  assert.deepEqual(report1, report2, 'two runs of the same fixture must produce identical output');
});
