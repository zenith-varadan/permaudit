/**
 * api-extraction.test.js
 * Tests for extract-api-usage.js and resolve-limited-aliases.js
 * Verifies detection methods and location accuracy.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSource } from '../src/parse-source.js';
import { resolveAliases } from '../src/resolve-limited-aliases.js';
import { extractApiUsage } from '../src/extract-api-usage.js';

function analyze(source) {
  const { ast, error } = parseSource(source, 'test.js');
  if (error) throw new Error(`Parse failed: ${error.message}`);
  const { aliasMap, destructuredMap } = resolveAliases(ast);
  return extractApiUsage(ast, 'test.js', aliasMap, destructuredMap);
}

// --- Direct detection ---

test('extractApiUsage: detects direct browser.history.search', () => {
  const { detectedApis } = analyze('browser.history.search({});');
  assert.equal(detectedApis.length, 1, 'should detect one API');
  assert.equal(detectedApis[0].apiPath, 'browser.history.search');
  assert.equal(detectedApis[0].detectionMethod, 'direct');
  assert.equal(detectedApis[0].confidence, 'high');
});

test('extractApiUsage: detects direct chrome.cookies.getAll', () => {
  const { detectedApis } = analyze('chrome.cookies.getAll({});');
  assert.equal(detectedApis.length, 1);
  assert.equal(detectedApis[0].apiPath, 'chrome.cookies.getAll');
  assert.equal(detectedApis[0].detectionMethod, 'direct');
});

test('extractApiUsage: records correct line and column', () => {
  const source = '// comment\nbrowser.history.search({});';
  const { detectedApis } = analyze(source);
  assert.equal(detectedApis.length, 1);
  assert.equal(detectedApis[0].line, 2, 'should be on line 2');
  assert.equal(detectedApis[0].column, 0, 'should start at column 0');
});

test('extractApiUsage: detects multiple API calls in same file', () => {
  const source = 'browser.history.search({});\nbrowser.history.deleteUrl({url:"x"});';
  const { detectedApis } = analyze(source);
  assert.equal(detectedApis.length, 2);
  const paths = detectedApis.map(a => a.apiPath);
  assert.ok(paths.includes('browser.history.search'));
  assert.ok(paths.includes('browser.history.deleteUrl'));
});

// --- Alias detection ---

test('extractApiUsage: detects alias b = browser; b.history.search()', () => {
  const source = 'var b = browser;\nb.history.search({});';
  const { detectedApis } = analyze(source);
  const historySearch = detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(historySearch, 'should detect browser.history.search via alias');
  assert.equal(historySearch.detectionMethod, 'alias');
  assert.equal(historySearch.confidence, 'high');
});

// --- Destructuring detection ---

test('extractApiUsage: detects destructured { history } = browser; history.search()', () => {
  const source = 'var { history } = browser;\nhistory.search({});';
  const { detectedApis } = analyze(source);
  const found = detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(found, 'should detect browser.history.search via destructuring');
  assert.equal(found.detectionMethod, 'destructuring');
  assert.equal(found.confidence, 'medium');
});

// --- Constant computed property ---

test('extractApiUsage: detects browser["history"].search()', () => {
  const source = 'browser["history"].search({});';
  const { detectedApis } = analyze(source);
  const found = detectedApis.find(a => a.apiPath === 'browser.history.search');
  assert.ok(found, 'should detect browser.history.search via constant-property');
  assert.equal(found.detectionMethod, 'constant-property');
  assert.equal(found.confidence, 'high');
});

// --- Dynamic / unresolved ---

test('extractApiUsage: records unresolved dynamic access browser[expr]', () => {
  const source = 'var ns = "history";\nbrowser[ns].search({});';
  const { unresolvedAccesses } = analyze(source);
  assert.ok(unresolvedAccesses.length > 0, 'should record at least one unresolved access');
});

// --- No browser accesses ---

test('extractApiUsage: returns empty arrays for source with no browser API', () => {
  const { detectedApis, unresolvedAccesses } = analyze('var x = 1 + 2;');
  assert.equal(detectedApis.length, 0);
  assert.equal(unresolvedAccesses.length, 0);
});
