/**
 * uncertainty.test.js
 * Tests for cautious labeling: parse errors, unresolved accesses, and
 * the classify-findings module's uncertainty behavior.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyFindings } from '../src/classify-findings.js';

// Helper to make a minimal detectedApi record
function makeApi(apiPath, detectionMethod = 'direct', confidence = 'high') {
  return { file: 'test.js', line: 1, column: 0, apiPath, detectionMethod, confidence };
}

// --- Potentially unused ---

test('classifyFindings: labels permission potentially-unused when no detected API', () => {
  const { findings } = classifyFindings(['history'], [], [], []);
  const f = findings.find(f => f.permission === 'history');
  assert.ok(f, 'should have a finding for history');
  assert.equal(f.label, 'potentially-unused');
  assert.ok(
    f.description.includes('No detected API usage') || f.description.includes('no supporting'),
    'description should be cautious'
  );
  // Must NOT use the word "definitely"
  assert.ok(!f.description.includes('definitely'), 'must not say "definitely"');
});

// --- Supported by detected usage ---

test('classifyFindings: labels permission supported-by-detected-usage when API detected', () => {
  const apis = [makeApi('browser.history.search')];
  const { findings } = classifyFindings(['history'], apis, [], []);
  const f = findings.find(f => f.permission === 'history');
  assert.ok(f);
  assert.equal(f.label, 'supported-by-detected-usage');
  assert.ok(f.evidence.length > 0, 'should have evidence');
});

// --- Detected but not declared ---

test('classifyFindings: labels detected-usage-not-declared when permission absent', () => {
  const apis = [makeApi('browser.history.search')];
  const { findings } = classifyFindings([], apis, [], []);
  const f = findings.find(f => f.permission === 'history');
  assert.ok(f, 'should produce a finding for history');
  assert.equal(f.label, 'detected-usage-not-declared');
});

// --- Uncertain: parse errors ---

test('classifyFindings: labels uncertain when parse errors present', () => {
  const parseErrors = [{ file: 'bad.js', message: 'Unexpected token', line: 1, column: 5 }];
  const { findings } = classifyFindings(['history'], [], [], parseErrors);
  const f = findings.find(f => f.permission === 'history');
  assert.ok(f);
  assert.equal(f.label, 'uncertain', 'should be uncertain when parse errors exist');
});

// --- Uncertain: unresolved accesses ---

test('classifyFindings: labels uncertain when unresolved accesses present', () => {
  const unresolved = [{ file: 'f.js', line: 3, column: 0, description: 'dynamic', pattern: 'browser[expr]' }];
  const { findings } = classifyFindings(['history'], [], unresolved, []);
  const f = findings.find(f => f.permission === 'history');
  assert.ok(f);
  assert.equal(f.label, 'uncertain');
});

// --- Unmapped API ---

test('classifyFindings: labels unmapped-api for unknown API paths', () => {
  const apis = [makeApi('browser.notifications.create')];
  const { findings } = classifyFindings([], apis, [], []);
  const f = findings.find(f => f.label === 'unmapped-api');
  assert.ok(f, 'should produce an unmapped-api finding');
  assert.equal(f.permission, null);
});

// --- Storage and tabs: mapped but null permission, not asserted ---

test('classifyFindings: browser.storage usage is recorded but no permission finding asserted', () => {
  const apis = [makeApi('browser.storage.local.set')];
  const { findings } = classifyFindings([], apis, [], []);
  // Should not produce a detected-usage-not-declared for storage
  const storagePermFinding = findings.find(
    f => f.permission === 'storage' && f.label === 'detected-usage-not-declared'
  );
  assert.equal(storagePermFinding, undefined, 'storage should not assert a permission requirement');
});
