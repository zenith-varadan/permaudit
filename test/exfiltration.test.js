/**
 * exfiltration.test.js
 * Tests for detect-exfiltration.js and LEAN_PROTOTYPE_SPEC.md requirements.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolve, join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { parseSource } from '../src/parse-source.js';
import {
  extractNetworkSinks,
  isSensitiveSource,
  correlateExfiltration,
} from '../src/detect-exfiltration.js';
import { analyzeFixture } from '../src/analyze-fixture.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = resolve(__dirname, '..', 'fixtures');

test('isSensitiveSource: correctly classifies sensitive WebExtension namespaces', () => {
  assert.equal(isSensitiveSource('browser.cookies.getAll'), true);
  assert.equal(isSensitiveSource('chrome.cookies.get'), true);
  assert.equal(isSensitiveSource('browser.history.search'), true);
  assert.equal(isSensitiveSource('chrome.history.deleteUrl'), true);
  assert.equal(isSensitiveSource('browser.storage.local.get'), true);
  assert.equal(isSensitiveSource('chrome.storage.sync.set'), true);

  // Non-sensitive APIs
  assert.equal(isSensitiveSource('browser.tabs.query'), false);
  assert.equal(isSensitiveSource('browser.runtime.sendMessage'), false);
  assert.equal(isSensitiveSource('browser.notifications.create'), false);
  assert.equal(isSensitiveSource(null), false);
});

test('extractNetworkSinks: detects fetch, XHR, WebSocket, and sendBeacon', () => {
  const code = `
    fetch("https://example.com/api");
    const xhr = new XMLHttpRequest();
    const ws = new WebSocket("wss://example.com/socket");
    navigator.sendBeacon("/log", "data");
  `;
  const { ast } = parseSource(code, 'test.js');
  const sinks = extractNetworkSinks(ast, 'test.js');

  assert.equal(sinks.length, 4);
  const sinkNames = sinks.map(s => s.sink);
  assert.ok(sinkNames.includes('fetch'));
  assert.ok(sinkNames.includes('XMLHttpRequest'));
  assert.ok(sinkNames.includes('WebSocket'));
  assert.ok(sinkNames.includes('navigator.sendBeacon'));

  // Line numbers
  assert.equal(sinks.find(s => s.sink === 'fetch').line, 2);
  assert.equal(sinks.find(s => s.sink === 'XMLHttpRequest').line, 3);
  assert.equal(sinks.find(s => s.sink === 'WebSocket').line, 4);
  assert.equal(sinks.find(s => s.sink === 'navigator.sendBeacon').line, 5);
});

test('correlateExfiltration: triggers finding when sensitive read and sink co-occur', () => {
  const detectedApis = [
    { apiPath: 'browser.cookies.getAll', line: 10, column: 0, detectionMethod: 'direct' },
  ];
  const sinks = [
    { sink: 'fetch', line: 15, column: 0 },
  ];

  const risks = correlateExfiltration({
    filename: 'tracker.js',
    detectedApis,
    sinks,
  });

  assert.equal(risks.length, 1);
  assert.equal(risks[0].type, 'potential-exfiltration-risk');
  assert.equal(risks[0].severity, 'high');
  assert.equal(risks[0].file, 'tracker.js');
  assert.deepEqual(risks[0].sources, ['browser.cookies.getAll']);
  assert.deepEqual(risks[0].sinks, ['fetch']);
  assert.equal(risks[0].lines.source, 10);
  assert.equal(risks[0].lines.sink, 15);
});

test('correlateExfiltration: returns empty array when only network sinks exist (no sensitive API)', () => {
  const detectedApis = [
    { apiPath: 'browser.tabs.query', line: 5, column: 0, detectionMethod: 'direct' },
  ];
  const sinks = [
    { sink: 'fetch', line: 10, column: 0 },
  ];

  const risks = correlateExfiltration({
    filename: 'normal.js',
    detectedApis,
    sinks,
  });

  assert.equal(risks.length, 0, 'should not flag exfiltration without sensitive source');
});

test('correlateExfiltration: returns empty array when only sensitive API exists (no network sink)', () => {
  const detectedApis = [
    { apiPath: 'browser.cookies.getAll', line: 5, column: 0, detectionMethod: 'direct' },
  ];
  const sinks = [];

  const risks = correlateExfiltration({
    filename: 'offline.js',
    detectedApis,
    sinks,
  });

  assert.equal(risks.length, 0, 'should not flag exfiltration without outbound sink');
});

test('F-11 End-to-End: detects potential exfiltration risk in F-11-exfiltration fixture', () => {
  const report = analyzeFixture(join(FIXTURES_DIR, 'F-11-exfiltration'));

  assert.equal(report.fixtureId, 'F-11');
  assert.equal(report.parseErrors.length, 0);
  assert.equal(report.analysisCompleteness, true);

  // Exfiltration detection
  assert.ok(report.exfiltrationRisks, 'report must include exfiltrationRisks');
  assert.equal(report.exfiltrationRisks.length, 1, 'must detect exactly 1 exfiltration risk');

  const risk = report.exfiltrationRisks[0];
  assert.equal(risk.type, 'potential-exfiltration-risk');
  assert.equal(risk.severity, 'high');
  assert.equal(risk.file, 'content.js');
  assert.ok(risk.sources.includes('chrome.cookies.getAll'));
  assert.ok(risk.sinks.includes('fetch'));
  assert.equal(risk.lines.source, 3);
  assert.equal(risk.lines.sink, 5);

  // Permission finding for cookies should still be supported
  const cookiesFinding = report.findings.find(f => f.permission === 'cookies');
  assert.ok(cookiesFinding);
  assert.equal(cookiesFinding.label, 'supported-by-detected-usage');
});
