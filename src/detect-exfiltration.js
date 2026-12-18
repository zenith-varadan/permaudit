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

const HIGH_SENSITIVITY_PREFIXES = [
  'browser.cookies',
  'chrome.cookies',
  'browser.history',
  'chrome.history',
  'browser.bookmarks',
  'chrome.bookmarks',
  'browser.topSites',
  'chrome.topSites',
  'browser.identity.getAuthToken',
  'chrome.identity.getAuthToken',
  'browser.identity.getProfileUserInfo',
  'chrome.identity.getProfileUserInfo',
];

const SENSITIVE_PREFIXES = [
  ...HIGH_SENSITIVITY_PREFIXES,
  'browser.storage',
  'chrome.storage',
];

const GLOBAL_WRAPPERS = new Set(['window', 'self', 'globalThis']);

export function isHighSensitivitySource(apiPath) {
  if (!apiPath) return false;
  return HIGH_SENSITIVITY_PREFIXES.some(
    prefix => apiPath === prefix || apiPath.startsWith(prefix + '.')
  );
}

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
 * Extract network sinks from an AST (including global wrappers & aliased fetch).
 * @param {object} ast       Acorn Program node
 * @param {string} filename  Display name
 * @returns {Array<{ sink: string, line: number, column: number }>}
 */
export function extractNetworkSinks(ast, filename) {
  const sinks = [];
  const fetchAliases = new Set(['fetch']);

  walk.simple(ast, {
    VariableDeclarator(node) {
      if (node.id.type !== 'Identifier' || !node.init) return;
      const init = node.init;
      if (init.type === 'Identifier' && fetchAliases.has(init.name)) {
        fetchAliases.add(node.id.name);
      } else if (
        init.type === 'MemberExpression' &&
        !init.computed &&
        init.object.type === 'Identifier' &&
        GLOBAL_WRAPPERS.has(init.object.name) &&
        init.property.type === 'Identifier' &&
        init.property.name === 'fetch'
      ) {
        fetchAliases.add(node.id.name);
      }
    },

    // Sink 1 & 4: fetch(...), window.fetch(...), aliased f(...), navigator.sendBeacon(...)
    CallExpression(node) {
      let callee = node.callee;
      if (callee.type === 'ChainExpression') callee = callee.expression;

      if (callee.type === 'Identifier' && fetchAliases.has(callee.name)) {
        sinks.push({
          sink: 'fetch',
          file: filename,
          line: node.loc.start.line,
          column: node.loc.start.column,
        });
        return;
      }

      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
        if (
          callee.object.type === 'Identifier' &&
          GLOBAL_WRAPPERS.has(callee.object.name) &&
          callee.property.name === 'fetch'
        ) {
          sinks.push({
            sink: 'fetch',
            file: filename,
            line: node.loc.start.line,
            column: node.loc.start.column,
          });
          return;
        }

        if (
          callee.object.type === 'Identifier' &&
          callee.object.name === 'navigator' &&
          callee.property.name === 'sendBeacon'
        ) {
          sinks.push({
            sink: 'navigator.sendBeacon',
            file: filename,
            line: node.loc.start.line,
            column: node.loc.start.column,
          });
        }
      }
    },

    // Sinks 2 & 3: new XMLHttpRequest(), new WebSocket(...), new window.WebSocket(...)
    NewExpression(node) {
      let callee = node.callee;
      if (callee.type === 'Identifier') {
        if (callee.name === 'XMLHttpRequest' || callee.name === 'WebSocket') {
          sinks.push({
            sink: callee.name,
            file: filename,
            line: node.loc.start.line,
            column: node.loc.start.column,
          });
        }
      } else if (
        callee.type === 'MemberExpression' &&
        !callee.computed &&
        callee.object.type === 'Identifier' &&
        GLOBAL_WRAPPERS.has(callee.object.name) &&
        callee.property.type === 'Identifier' &&
        (callee.property.name === 'XMLHttpRequest' || callee.property.name === 'WebSocket')
      ) {
        sinks.push({
          sink: callee.property.name,
          file: filename,
          line: node.loc.start.line,
          column: node.loc.start.column,
        });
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
    const hasCriticalSource = sensitiveApis.some(a => isHighSensitivitySource(a.apiPath));

    risks.push({
      type: 'potential-exfiltration-risk',
      severity: hasCriticalSource ? 'high' : 'medium',
      file: filename,
      sources: sourcePaths,
      sinks: sinkNames,
      lines: {
        source: firstSource.line,
        sink: firstSink.line,
      },
      description: hasCriticalSource
        ? `Sensitive API access (${sourcePaths.join(', ')}) co-occurs with outbound network request (${sinkNames.join(', ')}) in same file.`
        : `Extension storage (${sourcePaths.join(', ')}) co-occurs with outbound request (${sinkNames.join(', ')}); review if syncing user data.`,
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
