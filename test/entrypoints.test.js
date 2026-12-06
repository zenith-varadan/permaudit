/**
 * entrypoints.test.js
 * Tests for Step 2: Manifest & Entry-Point Discovery
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'path';
import { parseSource } from '../src/parse-source.js';
import {
  normalizeExtPath,
  extractHtmlScriptSrcs,
  extractJsScriptLoads,
  discoverEntrypoints,
} from '../src/entrypoints.js';
import { analyzeFixture } from '../src/analyze-fixture.js';

test('normalizeExtPath: resolves dot segments and forward slashes', () => {
  assert.equal(normalizeExtPath('./popup/../shared/util.js'), 'shared/util.js');
  assert.equal(normalizeExtPath('\\bg\\index.js'), 'bg/index.js');
});

test('extractHtmlScriptSrcs: finds relative script tags and ignores remote URLs', () => {
  const html = `
    <!doctype html>
    <html>
      <script src="libs/acorn.js"></script>
      <script src='./popup.js'></script>
      <script src="https://evil.example.com/remote.js"></script>
    </html>
  `;
  const srcs = extractHtmlScriptSrcs(html, 'ui/popup.html');
  assert.deepEqual(srcs, ['ui/libs/acorn.js', 'ui/popup.js']);
});

test('extractJsScriptLoads: extracts static import, importScripts, Worker, and executeScript targets', () => {
  const code = `
    import { helper } from './helper.js';
    importScripts('worker-lib.js');
    new Worker('./subworker.js');
    browser.tabs.executeScript({ file: '/injected/cs.js' });
    browser.scripting.executeScript({ files: ['injected/extra.js'] });
  `;
  const { ast } = parseSource(code, 'bg/main.js');
  const targets = extractJsScriptLoads(ast, 'bg/main.js');
  assert.ok(targets.includes('bg/helper.js'));
  assert.ok(targets.includes('bg/worker-lib.js'));
  assert.ok(targets.includes('bg/subworker.js'));
  assert.ok(targets.includes('injected/cs.js'));
  assert.ok(targets.includes('bg/injected/extra.js'));
});

test('discoverEntrypoints: finds reachable JS via manifest + HTML and identifies unreferenced/missing files', () => {
  const manifest = {
    manifest_version: 3,
    background: { service_worker: 'bg.js' },
    action: { default_popup: 'popup/index.html' },
    content_scripts: [{ matches: ['<all_urls>'], js: ['cs/main.js'] }],
  };
  const files = new Map([
    ['bg.js', "import './lib/utils.js';"],
    ['lib/utils.js', 'export const ok = true;'],
    ['popup/index.html', '<script src="popup.js"></script>'],
    ['popup/popup.js', 'console.log("hi");'],
    ['unused-script.js', 'browser.cookies.getAll({});'],
  ]);

  const result = discoverEntrypoints(manifest, files, parseSource);
  assert.ok(result.reachableFiles.has('bg.js'));
  assert.ok(result.reachableFiles.has('lib/utils.js'));
  assert.ok(result.reachableFiles.has('popup/popup.js'));
  assert.deepEqual(result.unreferencedFiles, ['unused-script.js']);
  assert.deepEqual(result.missingEntryPoints, ['cs/main.js']);
});

test('self-audit: PermAudit extension/ directory passes with zero permissions and discovers popup scripts', () => {
  const report = analyzeFixture(join(process.cwd(), 'extension'));
  assert.deepEqual(report.declaredPermissions, []);
  assert.deepEqual(report.hostPermissions, []);
  assert.ok(report.entryPoints.some(e => e.path === 'popup.html'));
  assert.ok(report.entryPoints.some(e => e.path === 'popup.js'));
  assert.ok(report.entryPoints.some(e => e.path === 'engine.js'));
});
