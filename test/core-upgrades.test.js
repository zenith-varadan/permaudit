/**
 * core-upgrades.test.js
 * Tests for Step 1 core upgrades built on the prototype model:
 *   - ES module parsing
 *   - Chained aliases, global wrappers, conditional polyfills, optional chaining, constant folding
 *   - Method destructuring
 *   - Contextual permission rules (tabs, webRequestBlocking, unlimitedStorage)
 *   - Host permission splitting & narrowing
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSource } from '../src/parse-source.js';
import { resolveAliases } from '../src/resolve-limited-aliases.js';
import { extractApiUsage } from '../src/extract-api-usage.js';
import { classifyFindings } from '../src/classify-findings.js';
import {
  splitManifestPermissions,
  extractHostEvidence,
  analyzeHostPermissions,
} from '../src/host-analyzer.js';

test('parseSource: parses ES module syntax (import/export)', () => {
  const { ast, error } = parseSource('import x from "./x.js"; export const a = 1;', 'mod.js');
  assert.equal(error, null);
  assert.equal(ast.type, 'Program');
});

test('resolveAliases + extractApiUsage: handles chained alias, conditional polyfill, and global wrapper', () => {
  const code = `
    const api = typeof browser !== 'undefined' ? browser : chrome;
    const c = api;
    c.cookies.getAll({});
    window.browser.history.search({});
  `;
  const { ast } = parseSource(code, 'alias.js');
  const { aliasMap, destructuredMap, constStringMap } = resolveAliases(ast);
  const { detectedApis } = extractApiUsage(ast, 'alias.js', aliasMap, destructuredMap, constStringMap);

  const paths = detectedApis.map(a => a.apiPath);
  assert.ok(paths.includes('browser.cookies.getAll'), 'should resolve chained conditional alias');
  assert.ok(paths.includes('browser.history.search'), 'should resolve window.browser wrapper');
});

test('resolveAliases + extractApiUsage: handles optional chaining, folded strings, and destructured methods', () => {
  const code = `
    const ns = 'his' + 'tory';
    browser[ns].search({});
    browser?.cookies?.getAll({});
    const { create } = browser.bookmarks;
    create({ title: 'Test' });
  `;
  const { ast } = parseSource(code, 'evasive.js');
  const { aliasMap, destructuredMap, constStringMap } = resolveAliases(ast);
  const { detectedApis } = extractApiUsage(ast, 'evasive.js', aliasMap, destructuredMap, constStringMap);

  const paths = detectedApis.map(a => a.apiPath);
  assert.ok(paths.includes('browser.history.search'), 'should resolve folded constant ns');
  assert.ok(paths.includes('browser.cookies.getAll'), 'should resolve optional chaining');
  assert.ok(paths.includes('browser.bookmarks.create'), 'should resolve destructured method call');
});

test('contextual rules: tabs sensitive read vs safe tabs call, webRequestBlocking, and unlimitedStorage', () => {
  const sensitiveCode = `
    browser.tabs.query({ url: '*://example.com/*' });
    browser.webRequest.onBeforeRequest.addListener(() => {}, { urls: ['<all_urls>'] }, ['blocking']);
  `;
  const { ast } = parseSource(sensitiveCode, 'bg.js');
  const { aliasMap, destructuredMap, constStringMap } = resolveAliases(ast);
  const { detectedApis, contextHints } = extractApiUsage(ast, 'bg.js', aliasMap, destructuredMap, constStringMap);

  const { findings } = classifyFindings(
    ['tabs', 'webRequestBlocking', 'unlimitedStorage'],
    detectedApis,
    [],
    [],
    contextHints
  );

  assert.equal(findings.find(f => f.permission === 'tabs').label, 'supported-by-detected-usage');
  assert.equal(findings.find(f => f.permission === 'webRequestBlocking').label, 'supported-by-detected-usage');
  assert.equal(findings.find(f => f.permission === 'unlimitedStorage').label, 'info');

  // Safe tabs.create without reading url/title should NOT falsely justify 'tabs'
  const safeCode = `browser.tabs.create({ url: 'https://example.com' });`;
  const { ast: safeAst } = parseSource(safeCode, 'safe.js');
  const safeRes = extractApiUsage(safeAst, 'safe.js');
  const safeFindings = classifyFindings(['tabs'], safeRes.detectedApis, [], [], safeRes.contextHints).findings;
  assert.equal(safeFindings.find(f => f.permission === 'tabs').label, 'potentially-unused');
});

test('host-analyzer: splits MV2/MV3 permissions and narrows <all_urls> when URLs are static', () => {
  const split = splitManifestPermissions({
    permissions: ['cookies', 'https://*.legacy.com/*'],
    host_permissions: ['<all_urls>'],
    optional_permissions: ['history'],
  });
  assert.deepEqual(split.apiPermissions, ['cookies']);
  assert.deepEqual(split.optionalPermissions, ['history']);
  assert.deepEqual(split.hostPermissions, ['https://*.legacy.com/*', '<all_urls>']);

  const code = `
    const id = 42;
    fetch('https://api.example.com/data');
    fetch(\`https://cdn.example.org/items/\${id}\`);
  `;
  const { ast } = parseSource(code, 'net.js');
  const evidence = extractHostEvidence(ast, 'net.js');
  const { findings, observedOrigins } = analyzeHostPermissions(['<all_urls>'], evidence);

  assert.deepEqual(observedOrigins, ['https://api.example.com/*', 'https://cdn.example.org/*']);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].type, 'broad-host');
  assert.equal(findings[0].canNarrow, true);
  assert.deepEqual(findings[0].suggested, ['https://api.example.com/*', 'https://cdn.example.org/*']);
});

test('host-analyzer: refuses to narrow <all_urls> when dynamic URL sinks exist', () => {
  const code = `
    function send(endpoint) {
      fetch(endpoint);
    }
  `;
  const { ast } = parseSource(code, 'dyn.js');
  const evidence = extractHostEvidence(ast, 'dyn.js');
  const { findings } = analyzeHostPermissions(['<all_urls>'], evidence);

  assert.equal(findings[0].canNarrow, false);
  assert.equal(findings[0].suggested.length, 0);
});
