/**
 * detect-exfiltration.js
 * Scans an AST for outbound network sinks and correlates them with
 * sensitive WebExtension API reads in the same file.
 *
 * Implements LEAN_PROTOTYPE_SPEC.md:
 * - Sources: browser.cookies.*, chrome.cookies.*, browser.history.*, chrome.history.*,
 *            browser.storage.*, chrome.storage.*
 * - Sinks: fetch(...), new XMLHttpRequest(), new WebSocket(...), navigator.sendBeacon(...)
 * - Correlation: Co-occurrence of sensitive source + network sink in the same file
 *                emits a "potential-exfiltration-risk" finding.
 */

import * as walk from 'acorn-walk';

const SENSITIVE_PREFIXES = [
  'browser.cookies',
  'chrome.cookies',
  'browser.history',
  'chrome.history',
  'browser.storage',
  'chrome.storage',
];

/**
 * Check if an apiPath belongs to a sensitive namespace.
 * @param {string} apiPath
 * @returns {boolean}
 */
export function isSensitiveSource(apiPath) {
  if (!apiPath) return false;
  return SENSITIVE_PREFIXES.some(
    prefix => apiPath === prefix || apiPath.startsWith(prefix + '.')
  );
}

/**
 * Extract network sinks from an AST.
 * @param {object} ast       Acorn Program node
 * @param {string} filename  Display name
 * @returns {Array<{ sink: string, line: number, column: number }>}
 */
export function extractNetworkSinks(ast, filename) {
  const sinks = [];

  walk.simple(ast, {
    // Sink 1: fetch(...)
    CallExpression(node) {
      if (node.callee.type === 'Identifier' && node.callee.name === 'fetch') {
        sinks.push({
          sink: 'fetch',
          file: filename,
          line: node.loc.start.line,
          column: node.loc.start.column,
        });
        return;
      }

      // Sink 4: navigator.sendBeacon(...)
      if (
        node.callee.type === 'MemberExpression' &&
        !node.callee.computed &&
        node.callee.object.type === 'Identifier' &&
        node.callee.object.name === 'navigator' &&
        node.callee.property.type === 'Identifier' &&
        node.callee.property.name === 'sendBeacon'
      ) {
        sinks.push({
          sink: 'navigator.sendBeacon',
          file: filename,
          line: node.loc.start.line,
          column: node.loc.start.column,
        });
      }
    },

    // Sinks 2 & 3: new XMLHttpRequest(), new WebSocket(...)
    NewExpression(node) {
      if (node.callee.type === 'Identifier') {
        if (node.callee.name === 'XMLHttpRequest' || node.callee.name === 'WebSocket') {
          sinks.push({
            sink: node.callee.name,
            file: filename,
            line: node.loc.start.line,
            column: node.loc.start.column,
          });
        }
      }
    },
  });

  return sinks;
}

/**
 * Correlate sensitive API sources and network sinks within a file.
 * @param {object} params
 * @param {string} params.filename
 * @param {Array<object>} params.detectedApis  Detected APIs in this file
 * @param {Array<object>} params.sinks         Detected network sinks in this file
 * @returns {Array<object>} Array of exfiltration risk findings
 */
export function correlateExfiltration({ filename, detectedApis, sinks }) {
  const risks = [];

  const sensitiveApis = detectedApis.filter(api => isSensitiveSource(api.apiPath));

  if (sensitiveApis.length > 0 && sinks.length > 0) {
    const sourcePaths = [...new Set(sensitiveApis.map(a => a.apiPath))];
    const sinkNames = [...new Set(sinks.map(s => s.sink))];
    const firstSource = sensitiveApis[0];
    const firstSink = sinks[0];

    risks.push({
      type: 'potential-exfiltration-risk',
      severity: 'high',
      file: filename,
      sources: sourcePaths,
      sinks: sinkNames,
      lines: {
        source: firstSource.line,
        sink: firstSink.line,
      },
      description: `Sensitive API access (${sourcePaths.join(', ')}) co-occurs with outbound network request (${sinkNames.join(', ')}) in same file.`,
      evidence: {
        sources: sensitiveApis.map(a => ({
          apiPath: a.apiPath,
          line: a.line,
          column: a.column,
          detectionMethod: a.detectionMethod,
        })),
        sinks: sinks.map(s => ({
          sink: s.sink,
          line: s.line,
          column: s.column,
        })),
      },
    });
  }

  return risks;
}
