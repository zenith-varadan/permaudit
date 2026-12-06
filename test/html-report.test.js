/**
 * html-report.test.js
 * Tests for generate-html-report.js
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateHtmlReport } from '../src/generate-html-report.js';

test('generateHtmlReport: produces valid HTML document with security findings', () => {
  const mockReport = {
    prototypeVersion: '0.1.0',
    fixtureId: 'F-TEST',
    declaredPermissions: ['cookies'],
    detectedApis: [
      {
        file: 'content.js',
        line: 10,
        column: 0,
        apiPath: 'browser.cookies.get',
        requiredPermission: 'cookies',
        detectionMethod: 'direct',
        confidence: 'high',
      },
    ],
    findings: [
      {
        permission: 'cookies',
        label: 'supported-by-detected-usage',
        description: 'Declared permission has detected evidence.',
        evidence: [{ file: 'content.js', line: 10, column: 0 }],
      },
    ],
    exfiltrationRisks: [
      {
        type: 'potential-exfiltration-risk',
        severity: 'high',
        file: 'content.js',
        sources: ['browser.cookies.get'],
        sinks: ['fetch'],
        lines: { source: 10, sink: 12 },
        description: 'Sensitive API access co-occurs with outbound network request in same file.',
      },
    ],
    parseErrors: [],
    unresolvedAccesses: [],
    analysisCompleteness: true,
  };

  const html = generateHtmlReport(mockReport);

  assert.ok(typeof html === 'string', 'must return a string');
  assert.ok(html.startsWith('<!DOCTYPE html>'), 'must be standard HTML5 document');
  assert.ok(html.includes('PermAudit Security Report — F-TEST'), 'must include fixture title');
  assert.ok(html.includes('POTENTIAL DATA EXFILTRATION DETECTED'), 'must display exfiltration badge');
  assert.ok(html.includes('browser.cookies.get'), 'must list detected API');
  assert.ok(html.includes('fetch'), 'must list outbound sink');
  assert.ok(html.includes('Line 10'), 'must include source line');
  assert.ok(html.includes('Line 12'), 'must include sink line');
});

test('generateHtmlReport: handles safe clean report without error', () => {
  const mockCleanReport = {
    prototypeVersion: '0.1.0',
    fixtureId: 'F-CLEAN',
    declaredPermissions: ['history'],
    detectedApis: [],
    findings: [
      {
        permission: 'history',
        label: 'potentially-unused',
        description: 'No detected usage.',
        evidence: [],
      },
    ],
    exfiltrationRisks: [],
    parseErrors: [],
    unresolvedAccesses: [],
    analysisCompleteness: true,
  };

  const html = generateHtmlReport(mockCleanReport);
  assert.ok(html.includes('F-CLEAN'));
  assert.ok(html.includes('UNUSED PERMISSIONS DETECTED'));
  assert.ok(!html.includes('CRITICAL: POTENTIAL DATA EXFILTRATION DETECTED'));
});
