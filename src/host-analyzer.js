/**
 * host-analyzer.js
 * Separates API permissions from host match patterns (MV2 & MV3),
 * extracts static URL evidence from network/URL calls, and suggests
 * least-privilege host narrowing when broad patterns are declared.
 */

import * as walk from 'acorn-walk';
import { resolveStaticString } from './resolve-limited-aliases.js';

const BROAD_HOST_PATTERNS = new Set([
  '<all_urls>',
  '*://*/*',
  'http://*/*',
  'https://*/*',
  '*://*:*/*',
]);

/**
 * Determine if a manifest permission string is a host match pattern rather than an API name.
 */
export function isHostPattern(token) {
  if (typeof token !== 'string') return false;
  return token === '<all_urls>' || token.includes('://') || token.startsWith('*://');
}

/**
 * Separate MV2 and MV3 manifest permission arrays into API permissions and host patterns.
 */
export function splitManifestPermissions(manifest) {
  const apiPermissions = [];
  const hostPermissions = [];
  const optionalPermissions = [];

  for (const item of manifest.permissions || []) {
    if (isHostPattern(item)) {
      hostPermissions.push(item);
    } else {
      apiPermissions.push(item);
    }
  }

  for (const host of manifest.host_permissions || []) {
    if (!hostPermissions.includes(host)) {
      hostPermissions.push(host);
    }
  }

  for (const opt of manifest.optional_permissions || []) {
    if (isHostPattern(opt)) {
      if (!hostPermissions.includes(opt)) hostPermissions.push(opt);
    } else {
      optionalPermissions.push(opt);
    }
  }

  return { apiPermissions, optionalPermissions, hostPermissions };
}

/**
 * Extract a static URL prefix from a literal, constant string, or template literal.
 * Returns { urlPrefix, isPartial } or null if completely dynamic.
 */
function extractUrlFromNode(node, constStringMap) {
  const exact = resolveStaticString(node, constStringMap);
  if (exact !== null) return { url: exact, isPartial: false };

  if (node && node.type === 'TemplateLiteral' && node.quasis.length > 0) {
    const prefix = node.quasis[0].value.cooked || '';
    if (/^https?:\/\/[^/]+/i.test(prefix) || /^wss?:\/\/[^/]+/i.test(prefix)) {
      return { url: prefix, isPartial: true };
    }
  }

  if (node && node.type === 'BinaryExpression' && node.operator === '+') {
    const leftPrefix = extractUrlFromNode(node.left, constStringMap);
    if (leftPrefix && /^https?:\/\/[^/]+/i.test(leftPrefix.url)) {
      return { url: leftPrefix.url, isPartial: true };
    }
  }

  return null;
}

/**
 * Walk an AST to collect URL/origin evidence and detect unresolved dynamic URL calls.
 */
export function extractHostEvidence(ast, filename, constStringMap = new Map()) {
  const urls = [];
  let hasDynamicUrls = false;
  const fetchAliases = new Set(['fetch']);
  const GLOBAL_FETCH_WRAPPERS = new Set(['window', 'self', 'globalThis']);

  function recordUrlArg(argNode, apiName, line, column) {
    if (!argNode) return;
    const extracted = extractUrlFromNode(argNode, constStringMap);
    if (extracted) {
      try {
        const parsed = new URL(extracted.url);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:' || parsed.protocol === 'ws:' || parsed.protocol === 'wss:') {
          const scheme = parsed.protocol.startsWith('ws')
            ? parsed.protocol.replace('ws', 'http')
            : parsed.protocol;
          urls.push({
            file: filename,
            line,
            column,
            api: apiName,
            rawUrl: extracted.url,
            originPattern: `${scheme}//${parsed.host}/*`,
            host: parsed.host,
          });
          return;
        }
      } catch {
        // Ignore relative paths like '/popup.html' or invalid URLs
        if (!extracted.url.startsWith('http') && !extracted.url.startsWith('ws')) {
          return;
        }
      }
    }
    hasDynamicUrls = true;
  }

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
        GLOBAL_FETCH_WRAPPERS.has(init.object.name) &&
        init.property.type === 'Identifier' &&
        init.property.name === 'fetch'
      ) {
        fetchAliases.add(node.id.name);
      }
    },
    CallExpression(node) {
      const callee = node.callee;
      const line = node.loc.start.line;
      const column = node.loc.start.column;

      if (callee.type === 'Identifier' && fetchAliases.has(callee.name)) {
        recordUrlArg(node.arguments[0], 'fetch', line, column);
      } else if (
        callee.type === 'MemberExpression' &&
        !callee.computed &&
        callee.property.type === 'Identifier'
      ) {
        if (
          callee.object.type === 'Identifier' &&
          (callee.object.name === 'window' || callee.object.name === 'self' || callee.object.name === 'globalThis') &&
          callee.property.name === 'fetch'
        ) {
          recordUrlArg(node.arguments[0], 'fetch', line, column);
        } else if (callee.property.name === 'open' && node.arguments.length >= 2) {
          // XMLHttpRequest.open(method, url)
          recordUrlArg(node.arguments[1], 'XMLHttpRequest.open', line, column);
        } else if (
          callee.object.type === 'Identifier' &&
          callee.object.name === 'navigator' &&
          callee.property.name === 'sendBeacon'
        ) {
          recordUrlArg(node.arguments[0], 'navigator.sendBeacon', line, column);
        }
      }
    },
    NewExpression(node) {
      const callee = node.callee;
      if (callee.type === 'Identifier' && (callee.name === 'WebSocket' || callee.name === 'EventSource' || callee.name === 'URL')) {
        recordUrlArg(node.arguments[0], `new ${callee.name}`, node.loc.start.line, node.loc.start.column);
      } else if (
        callee.type === 'MemberExpression' &&
        !callee.computed &&
        callee.object.type === 'Identifier' &&
        (callee.object.name === 'window' || callee.object.name === 'self' || callee.object.name === 'globalThis') &&
        callee.property.type === 'Identifier' &&
        (callee.property.name === 'WebSocket' || callee.property.name === 'EventSource')
      ) {
        recordUrlArg(node.arguments[0], `new ${callee.property.name}`, node.loc.start.line, node.loc.start.column);
      }
    },
  });

  return { urls, hasDynamicUrls };
}

/**
 * Compare declared host permissions against observed URL evidence and flag broad patterns.
 */
export function analyzeHostPermissions(hostPermissions, hostEvidence) {
  const findings = [];
  const urls = hostEvidence.urls || [];
  const hasDynamicUrls = Boolean(hostEvidence.hasDynamicUrls);
  const uniqueOrigins = [...new Set(urls.map(u => u.originPattern))].sort();

  for (const declared of hostPermissions) {
    if (!BROAD_HOST_PATTERNS.has(declared)) continue;

    if (hasDynamicUrls) {
      findings.push({
        type: 'broad-host',
        declared,
        suggested: [],
        canNarrow: false,
        confidence: 'low',
        description: `Broad host permission '${declared}' declared, but dynamic URL calls prevent safely narrowing the host list.`,
        evidence: urls,
      });
    } else if (uniqueOrigins.length > 0) {
      findings.push({
        type: 'broad-host',
        declared,
        suggested: uniqueOrigins,
        canNarrow: true,
        confidence: 'medium',
        description: `Broad host permission '${declared}' can potentially be narrowed to ${uniqueOrigins.length} observed origin(s): ${uniqueOrigins.join(', ')}.`,
        evidence: urls,
      });
    } else {
      findings.push({
        type: 'broad-host',
        declared,
        suggested: [],
        canNarrow: false,
        confidence: 'low',
        description: `Broad host permission '${declared}' declared with no static outbound URLs observed in JavaScript.`,
        evidence: [],
      });
    }
  }

  return { findings, observedOrigins: uniqueOrigins };
}

function isWildcardTldOrBroad(pattern) {
  if (typeof pattern !== 'string') return false;
  if (BROAD_HOST_PATTERNS.has(pattern)) return true;
  // e.g. *://*.com/* or https://*.org/* or *://*.*/*
  return /^(\*|https?):\/\/\*\.[^./]+\/\*?$/i.test(pattern.trim());
}

/**
 * Inspect manifest attack surface: content_scripts matches, externally_connectable,
 * web_accessible_resources, and broad wildcard domain patterns in host permissions.
 * Kept separate from analyzeHostPermissions() to preserve backward-compatible outputs.
 *
 * @param {object} manifest
 * @param {string[]} hostPermissions
 * @returns {Array<object>}
 */
export function analyzeManifestAttackSurface(manifest = {}, hostPermissions = []) {
  const surfaceFindings = [];
  const seen = new Set();

  function addSurfaceFinding(entry) {
    const key = `${entry.type}:${entry.declared}`;
    if (seen.has(key)) return;
    seen.add(key);
    surfaceFindings.push(entry);
  }

  // 1. Broad TLD wildcards in declared hostPermissions (not already caught by BROAD_HOST_PATTERNS)
  for (const host of hostPermissions) {
    if (!BROAD_HOST_PATTERNS.has(host) && isWildcardTldOrBroad(host)) {
      addSurfaceFinding({
        type: 'wildcard-domain',
        declared: host,
        suggested: [],
        canNarrow: false,
        confidence: 'medium',
        description: `Wildcard top-level host pattern '${host}' grants access across many unrelated domains.`,
        evidence: [],
      });
    }
  }

  // 2. Content scripts match patterns
  for (const cs of manifest.content_scripts || []) {
    for (const pattern of cs.matches || []) {
      if (isWildcardTldOrBroad(pattern)) {
        addSurfaceFinding({
          type: 'broad-content-script',
          declared: pattern,
          suggested: [],
          canNarrow: false,
          confidence: 'high',
          description: `Content script injects extension code into broad pattern '${pattern}'.`,
          evidence: [],
        });
      }
    }
  }

  // 3. Externally connectable matches (web pages allowed to message the extension)
  for (const extMatch of manifest.externally_connectable?.matches || []) {
    if (isWildcardTldOrBroad(extMatch)) {
      addSurfaceFinding({
        type: 'broad-externally-connectable',
        declared: extMatch,
        suggested: [],
        canNarrow: false,
        confidence: 'high',
        description: `externally_connectable allows '${extMatch}' websites to message this extension directly.`,
        evidence: [],
      });
    }
  }

  // 4. Web accessible resources exposed to broad origins (MV3 format)
  for (const war of manifest.web_accessible_resources || []) {
    if (war && typeof war === 'object' && Array.isArray(war.matches)) {
      for (const m of war.matches) {
        if (isWildcardTldOrBroad(m)) {
          addSurfaceFinding({
            type: 'broad-web-accessible',
            declared: m,
            suggested: [],
            canNarrow: false,
            confidence: 'medium',
            description: `web_accessible_resources exposes extension assets to '${m}'.`,
            evidence: [],
          });
        }
      }
    }
  }

  return surfaceFindings;
}
