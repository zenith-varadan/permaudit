/**
 * unpack.test.js
 * Tests for Step 3: Safe in-memory .xpi / .zip archive unpacking and limits.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { unpackArchive } from '../src/unpack.js';

async function buildZipBuffer(entries) {
  const zip = new JSZip();
  for (const [name, content] of Object.entries(entries)) {
    zip.file(name, content);
  }
  return zip.generateAsync({ type: 'uint8array' });
}

test('unpackArchive: extracts valid manifest.json, JS, and HTML files', async () => {
  const buf = await buildZipBuffer({
    'manifest.json': JSON.stringify({ manifest_version: 3, name: 'TestXPI', permissions: ['cookies'] }),
    'bg.js': 'browser.cookies.getAll({});',
    'popup.html': '<script src="popup.js"></script>',
    'popup.js': 'console.log("popup");',
    'icon.png': 'binary-placeholder',
  });

  const result = await unpackArchive(buf);
  assert.equal(result.manifest.name, 'TestXPI');
  assert.equal(result.files.length, 3); // bg.js, popup.html, popup.js (icon.png skipped)
  assert.ok(result.stats.uncompressedBytes > 0);
});

test('unpackArchive: rejects package missing manifest.json', async () => {
  const buf = await buildZipBuffer({ 'bg.js': 'console.log(1);' });
  await assert.rejects(() => unpackArchive(buf), /Missing manifest\.json/);
});

test('unpackArchive: rejects invalid manifest.json', async () => {
  const buf = await buildZipBuffer({ 'manifest.json': '{ invalid json' });
  await assert.rejects(() => unpackArchive(buf), /Invalid manifest\.json/);
});

test('unpackArchive: enforces MAX_ENTRIES limit', async () => {
  const entries = { 'manifest.json': '{"manifest_version":3,"name":"bomb"}' };
  for (let i = 0; i < 6; i++) entries[`f${i}.js`] = 'var a = 1;';
  const buf = await buildZipBuffer(entries);

  await assert.rejects(
    () => unpackArchive(buf, { MAX_ENTRIES: 5, MAX_TOTAL_BYTES: 1024 * 1024, MAX_FILE_BYTES: 1024 * 1024 }),
    /maximum entry limit/
  );
});

test('unpackArchive: enforces MAX_FILE_BYTES and MAX_TOTAL_BYTES limits', async () => {
  const buf = await buildZipBuffer({
    'manifest.json': '{"manifest_version":3,"name":"big"}',
    'big.js': 'x'.repeat(2000),
  });

  await assert.rejects(
    () => unpackArchive(buf, { MAX_ENTRIES: 100, MAX_TOTAL_BYTES: 100000, MAX_FILE_BYTES: 1000 }),
    /maximum per-file limit/
  );

  await assert.rejects(
    () => unpackArchive(buf, { MAX_ENTRIES: 100, MAX_TOTAL_BYTES: 1500, MAX_FILE_BYTES: 100000 }),
    /maximum uncompressed size limit/
  );
});
