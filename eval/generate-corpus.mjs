/**
 * eval/generate-corpus.mjs
 * Generates the 36 labelled corpus extensions (Groups A, B, C) with ground-truth.json files.
 */

import { mkdirSync, writeFileSync, rmSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = join(__dirname, 'corpus');

const SPECS = [
  // ── Group A: Well-Scoped (10) ──────────────────────────────────────────────
  {
    group: 'A-well-scoped', id: 'A-01-history',
    manifest: { manifest_version: 3, name: 'A-01', version: '1.0', permissions: ['history'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.history.search({ text: '' });` },
    groundTruth: { usedPermissions: ['history'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-02-cookies',
    manifest: { manifest_version: 3, name: 'A-02', version: '1.0', permissions: ['cookies'], host_permissions: ['https://example.com/*'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `chrome.cookies.getAll({ domain: 'example.com' });\nfetch('https://example.com/api');` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-03-bookmarks',
    manifest: { manifest_version: 3, name: 'A-03', version: '1.0', permissions: ['bookmarks'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.bookmarks.getTree();` },
    groundTruth: { usedPermissions: ['bookmarks'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-04-downloads',
    manifest: { manifest_version: 3, name: 'A-04', version: '1.0', permissions: ['downloads'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.downloads.search({ limit: 5 });` },
    groundTruth: { usedPermissions: ['downloads'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-05-webnav',
    manifest: { manifest_version: 3, name: 'A-05', version: '1.0', permissions: ['webNavigation'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.webNavigation.onCompleted.addListener(() => {});` },
    groundTruth: { usedPermissions: ['webNavigation'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-06-tabs-url',
    manifest: { manifest_version: 3, name: 'A-06', version: '1.0', permissions: ['tabs'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.tabs.query({ url: 'https://example.com/*' });` },
    groundTruth: { usedPermissions: ['tabs'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-07-multi-api',
    manifest: { manifest_version: 3, name: 'A-07', version: '1.0', permissions: ['history', 'bookmarks'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.history.search({ text: 'docs' });\nbrowser.bookmarks.create({ title: 'Docs' });` },
    groundTruth: { usedPermissions: ['history', 'bookmarks'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-08-zero-perm',
    manifest: { manifest_version: 3, name: 'A-08', version: '1.0', permissions: [], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.tabs.create({ url: 'https://example.com' });` },
    groundTruth: { usedPermissions: [], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-09-popup-html',
    manifest: { manifest_version: 3, name: 'A-09', version: '1.0', permissions: ['topSites'], action: { default_popup: 'popup.html' } },
    files: { 'popup.html': `<script src="popup.js"></script>`, 'popup.js': `browser.topSites.get();` },
    groundTruth: { usedPermissions: ['topSites'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'A-well-scoped', id: 'A-10-browsing-data',
    manifest: { manifest_version: 3, name: 'A-10', version: '1.0', permissions: ['browsingData'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.browsingData.removeCache({});` },
    groundTruth: { usedPermissions: ['browsingData'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },

  // ── Group B: Seeded Over-Privilege (12) ────────────────────────────────────
  {
    group: 'B-over-privileged', id: 'B-01-unused-history',
    manifest: { manifest_version: 3, name: 'B-01', version: '1.0', permissions: ['history'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `console.log('no history calls here');` },
    groundTruth: { usedPermissions: [], unusedPermissions: ['history'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-02-unused-cookies-bookmarks',
    manifest: { manifest_version: 3, name: 'B-02', version: '1.0', permissions: ['cookies', 'bookmarks', 'downloads'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.downloads.search({});` },
    groundTruth: { usedPermissions: ['downloads'], unusedPermissions: ['cookies', 'bookmarks'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-03-safe-tabs-unused',
    manifest: { manifest_version: 3, name: 'B-03', version: '1.0', permissions: ['tabs'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.tabs.create({ url: 'https://mozilla.org' });` },
    groundTruth: { usedPermissions: [], unusedPermissions: ['tabs'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-04-broad-all-urls',
    manifest: { manifest_version: 3, name: 'B-04', version: '1.0', permissions: ['cookies'], host_permissions: ['<all_urls>'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.cookies.getAll({});\nfetch('https://api.example.com/v1');` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: { '<all_urls>': ['https://api.example.com/*'] } },
  },
  {
    group: 'B-over-privileged', id: 'B-05-broad-wildcard-multi',
    manifest: { manifest_version: 3, name: 'B-05', version: '1.0', permissions: [], host_permissions: ['*://*/*'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `fetch('https://auth.example.com/login');\nfetch('https://cdn.example.org/app.js');` },
    groundTruth: { usedPermissions: [], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: { '*://*/*': ['https://auth.example.com/*', 'https://cdn.example.org/*'] } },
  },
  {
    group: 'B-over-privileged', id: 'B-06-undeclared-cookies',
    manifest: { manifest_version: 3, name: 'B-06', version: '1.0', permissions: [], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.cookies.getAll({});` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: ['cookies'], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-07-unused-and-undeclared',
    manifest: { manifest_version: 3, name: 'B-07', version: '1.0', permissions: ['history'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.bookmarks.getTree();` },
    groundTruth: { usedPermissions: ['bookmarks'], unusedPermissions: ['history'], undeclaredPermissions: ['bookmarks'], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-08-unused-webnav-sessions',
    manifest: { manifest_version: 3, name: 'B-08', version: '1.0', permissions: ['webNavigation', 'sessions', 'idle'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.idle.queryState(60);` },
    groundTruth: { usedPermissions: ['idle'], unusedPermissions: ['webNavigation', 'sessions'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-09-mv2-broad-host',
    manifest: { manifest_version: 2, name: 'B-09', version: '1.0', permissions: ['history', 'https://*/*'], background: { scripts: ['bg.js'] } },
    files: { 'bg.js': `browser.history.search({ text: '' });\nfetch('https://sync.example.net/items');` },
    groundTruth: { usedPermissions: ['history'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: { 'https://*/*': ['https://sync.example.net/*'] } },
  },
  {
    group: 'B-over-privileged', id: 'B-10-unused-management',
    manifest: { manifest_version: 3, name: 'B-10', version: '1.0', permissions: ['management', 'search'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.search.query({ text: 'test' });` },
    groundTruth: { usedPermissions: ['search'], unusedPermissions: ['management'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-11-unused-browsing-data',
    manifest: { manifest_version: 3, name: 'B-11', version: '1.0', permissions: ['browsingData', 'topSites'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.topSites.get();` },
    groundTruth: { usedPermissions: ['topSites'], unusedPermissions: ['browsingData'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'B-over-privileged', id: 'B-12-unused-scripting',
    manifest: { manifest_version: 3, name: 'B-12', version: '1.0', permissions: ['scripting', 'cookies'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser.cookies.getAll({});` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: ['scripting'], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },

  // ── Group C: Evasive Patterns (14) ─────────────────────────────────────────
  {
    group: 'C-evasive', id: 'C-01-alias',
    manifest: { manifest_version: 3, name: 'C-01', version: '1.0', permissions: ['cookies'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const b = browser;\nb.cookies.getAll({});` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-02-chained-alias',
    manifest: { manifest_version: 3, name: 'C-02', version: '1.0', permissions: ['history'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const a = browser;\nconst b = a;\nb.history.search({ text: 'q' });` },
    groundTruth: { usedPermissions: ['history'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-03-destructuring-ns',
    manifest: { manifest_version: 3, name: 'C-03', version: '1.0', permissions: ['cookies'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const { cookies } = browser;\ncookies.getAll({});` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-04-destructuring-method',
    manifest: { manifest_version: 3, name: 'C-04', version: '1.0', permissions: ['cookies'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const { getAll } = browser.cookies;\ngetAll({});` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-05-constant-bracket',
    manifest: { manifest_version: 3, name: 'C-05', version: '1.0', permissions: ['history'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser['history'].search({});` },
    groundTruth: { usedPermissions: ['history'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-06-folded-const',
    manifest: { manifest_version: 3, name: 'C-06', version: '1.0', permissions: ['bookmarks'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const ns = 'book' + 'marks';\nbrowser[ns].create({ title: 'x' });` },
    groundTruth: { usedPermissions: ['bookmarks'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-07-conditional-polyfill',
    manifest: { manifest_version: 3, name: 'C-07', version: '1.0', permissions: ['downloads'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const api = typeof browser !== 'undefined' ? browser : chrome;\napi.downloads.search({});` },
    groundTruth: { usedPermissions: ['downloads'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-08-logical-fallback',
    manifest: { manifest_version: 3, name: 'C-08', version: '1.0', permissions: ['sessions'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const api = window.browser || window.chrome;\napi.sessions.getRecentlyClosed();` },
    groundTruth: { usedPermissions: ['sessions'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-09-optional-chaining',
    manifest: { manifest_version: 3, name: 'C-09', version: '1.0', permissions: ['topSites'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `browser?.topSites?.get();` },
    groundTruth: { usedPermissions: ['topSites'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-10-globalthis',
    manifest: { manifest_version: 3, name: 'C-10', version: '1.0', permissions: ['webNavigation'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `globalThis.browser.webNavigation.getAllFrames({ tabId: 1 });` },
    groundTruth: { usedPermissions: ['webNavigation'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-11-minified-bundle',
    manifest: { manifest_version: 3, name: 'C-11', version: '1.0', permissions: ['cookies'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const _x=globalThis.chrome,_y=_x['cook'+'ies'];_y.getAll({});` },
    groundTruth: { usedPermissions: ['cookies'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-12-html-entry-destructure',
    manifest: { manifest_version: 3, name: 'C-12', version: '1.0', permissions: ['browsingData'], action: { default_popup: 'popup.html' } },
    files: { 'popup.html': `<script src="ui/app.js"></script>`, 'ui/app.js': `const { browsingData } = browser;\nbrowsingData.removeHistory({});` },
    groundTruth: { usedPermissions: ['browsingData'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-13-esm-module-import',
    manifest: { manifest_version: 3, name: 'C-13', version: '1.0', permissions: ['management'], background: { service_worker: 'bg.js', type: 'module' } },
    files: { 'bg.js': `import { checkApps } from './lib/api.js';\ncheckApps();`, 'lib/api.js': `export function checkApps(){ const m = browser; m.management.getAll(); }` },
    groundTruth: { usedPermissions: ['management'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
  {
    group: 'C-evasive', id: 'C-14-aliased-tabs-blocking',
    manifest: { manifest_version: 3, name: 'C-14', version: '1.0', permissions: ['tabs', 'webRequest', 'webRequestBlocking'], background: { service_worker: 'bg.js' } },
    files: { 'bg.js': `const b = browser;\nb.tabs.query({ url: '*://example.com/*' });\nb.webRequest.onBeforeRequest.addListener(() => {}, { urls: ['<all_urls>'] }, ['blocking']);` },
    groundTruth: { usedPermissions: ['tabs', 'webRequest', 'webRequestBlocking'], unusedPermissions: [], undeclaredPermissions: [], expectedBroadHostNarrowing: {} },
  },
];

rmSync(CORPUS_DIR, { recursive: true, force: true });

for (const spec of SPECS) {
  const dir = join(CORPUS_DIR, spec.group, spec.id);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(spec.manifest, null, 2));
  for (const [rel, content] of Object.entries(spec.files)) {
    const filePath = join(dir, rel);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, content);
  }
  writeFileSync(join(dir, 'ground-truth.json'), JSON.stringify(spec.groundTruth, null, 2));
}

console.log(`Generated ${SPECS.length} corpus fixtures in ${CORPUS_DIR}`);
