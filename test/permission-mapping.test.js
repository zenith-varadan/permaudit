/**
 * permission-mapping.test.js
 * Tests for permission-map.js
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { lookupPermission } from '../src/permission-map.js';

test('lookupPermission: browser.history.search maps to "history"', () => {
  const result = lookupPermission('browser.history.search');
  assert.equal(result.mapped, true);
  assert.equal(result.requiredPermission, 'history');
});

test('lookupPermission: browser.history (namespace only) maps to "history"', () => {
  const result = lookupPermission('browser.history');
  assert.equal(result.mapped, true);
  assert.equal(result.requiredPermission, 'history');
});

test('lookupPermission: chrome.cookies.getAll maps to "cookies"', () => {
  const result = lookupPermission('chrome.cookies.getAll');
  assert.equal(result.mapped, true);
  assert.equal(result.requiredPermission, 'cookies');
});

test('lookupPermission: browser.bookmarks.create maps to "bookmarks"', () => {
  const result = lookupPermission('browser.bookmarks.create');
  assert.equal(result.mapped, true);
  assert.equal(result.requiredPermission, 'bookmarks');
});

test('lookupPermission: browser.storage.local maps with null permission', () => {
  const result = lookupPermission('browser.storage.local');
  assert.equal(result.mapped, true);
  assert.equal(result.requiredPermission, null);
});

test('lookupPermission: browser.tabs.query maps with null permission', () => {
  const result = lookupPermission('browser.tabs.query');
  assert.equal(result.mapped, true);
  assert.equal(result.requiredPermission, null);
});

test('lookupPermission: unknown API returns mapped=false and null permission', () => {
  const result = lookupPermission('browser.notifications.create');
  assert.equal(result.mapped, false);
  assert.equal(result.requiredPermission, null);
});

test('lookupPermission: completely unknown path returns mapped=false', () => {
  const result = lookupPermission('browser.totally.unknown.path');
  assert.equal(result.mapped, false);
  assert.equal(result.requiredPermission, null);
});
