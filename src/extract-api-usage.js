/**
 * extract-api-usage.js
 * Walks an Acorn AST and extracts:
 *   - Detected API paths rooted at browser/chrome (or their aliases/destructured names).
 *   - Unresolved dynamic accesses that look like browser API calls but cannot be
 *     statically resolved.
 *
 * Detection methods:
 *   direct           - browser.history.search(...)
 *   alias            - const b = browser; b.history.search(...)
 *   destructuring    - const { history } = browser; history.search(...)
 *   constant-property - browser["history"].search(...)
 *
 * Confidence rules:
 *   high   - direct, alias, constant-property
 *   medium - destructuring (the local name is resolved but shadowing is not modeled)
 *   low    - (not produced by this extractor; reserved for dynamic)
 *
 * Limitations:
 *   - Only two levels of member access are extracted (namespace + method).
 *     e.g. browser.history.search is extracted; deeper chains are truncated.
 *   - Cross-file analysis is not performed.
 *   - Re-assignment is not tracked; aliases are resolved only from the pre-pass.
 *   - Dynamic property names that are non-literal strings are recorded as unresolved.
 */

import * as walk from 'acorn-walk';
import { resolveStaticString } from './resolve-limited-aliases.js';

const BROWSER_ROOTS = new Set(['browser', 'chrome']);
const GLOBAL_WRAPPERS = new Set(['window', 'self', 'globalThis']);
const SENSITIVE_TAB_PROPS = new Set(['url', 'title', 'favIconUrl']);

/**
 * @param {object}  ast              Acorn Program node.
 * @param {string}  filename         Display name for location records.
 * @param {Map}     aliasMap         From resolveAliases(): localName → root name.
 * @param {Map}     destructuredMap  From resolveAliases(): localName → 'browser.ns' or 'browser.ns.method'.
 * @param {Map}     [constStringMap] From resolveAliases(): localName → static string.
 * @returns {{
 *   detectedApis: Array<DetectedApi>,
 *   unresolvedAccesses: Array<UnresolvedAccess>,
 *   contextHints: object
 * }}
 */
export function extractApiUsage(
  ast,
  filename,
  aliasMap = new Map(),
  destructuredMap = new Map(),
  constStringMap = new Map()
) {
  const detectedApis = [];
  const unresolvedAccesses = [];
  const contextHints = {
    tabsSensitiveRead: false,
    webRequestBlocking: false,
    clipboardRead: false,
    clipboardWrite: false,
    geolocation: false,
    storageUsed: false,
    activeTabUsed: false,
  };

  function resolveChain(node) {
    const parts = [];
    let current = node;
    if (current.type === 'ChainExpression') current = current.expression;

    while (current && current.type === 'MemberExpression') {
      if (current.computed) {
        const staticKey = resolveStaticString(current.property, constStringMap);
        if (staticKey !== null) {
          parts.unshift({ name: staticKey, computed: true });
        } else {
          return { unresolved: true, node: current };
        }
      } else {
        if (current.property.type !== 'Identifier') return null;
        parts.unshift({ name: current.property.name, computed: false });
      }
      current = current.object;
      if (current && current.type === 'ChainExpression') current = current.expression;
    }

    if (!current || current.type !== 'Identifier') return null;
    let rootName = current.name;

    // Unwrap window.browser / self.browser / globalThis.browser
    if (GLOBAL_WRAPPERS.has(rootName) && parts.length >= 1 && BROWSER_ROOTS.has(parts[0].name)) {
      rootName = parts.shift().name;
    }

    // Case 1: direct root (browser/chrome)
    if (BROWSER_ROOTS.has(rootName)) {
      if (parts.length < 1) return null;
      const namespace = parts[0].name;
      const method = parts.length >= 2 ? parts[1].name : null;
      const hasComputed = parts.some(p => p.computed);
      return {
        apiPath: method ? `${rootName}.${namespace}.${method}` : `${rootName}.${namespace}`,
        namespacePath: `${rootName}.${namespace}`,
        detectionMethod: hasComputed ? 'constant-property' : 'direct',
        confidence: 'high',
        unresolved: false,
      };
    }

    // Case 2: alias (const b = browser; b.history...)
    if (aliasMap.has(rootName)) {
      const actualRoot = aliasMap.get(rootName);
      if (parts.length < 1) return null;
      const namespace = parts[0].name;
      const method = parts.length >= 2 ? parts[1].name : null;
      return {
        apiPath: method ? `${actualRoot}.${namespace}.${method}` : `${actualRoot}.${namespace}`,
        namespacePath: `${actualRoot}.${namespace}`,
        detectionMethod: 'alias',
        confidence: 'high',
        unresolved: false,
      };
    }

    // Case 3: destructured (const { history } = browser; history.search(...))
    if (destructuredMap.has(rootName)) {
      const prefix = destructuredMap.get(rootName); // e.g. 'browser.history' or 'browser.cookies.getAll'
      const prefixDots = (prefix.match(/\./g) || []).length;
      const method = prefixDots === 1 && parts.length >= 1 ? parts[0].name : null;
      const namespacePath = prefixDots >= 2 ? prefix.split('.').slice(0, 2).join('.') : prefix;
      return {
        apiPath: method ? `${prefix}.${method}` : prefix,
        namespacePath,
        detectionMethod: 'destructuring',
        confidence: 'medium',
        unresolved: false,
      };
    }

    return null;
  }

  walk.simple(ast, {
    MemberExpression(node) {
      // Detect contextual tab property reads: tab.url, tab.title, tab.favIconUrl
      if (!node.computed && node.property.type === 'Identifier' && SENSITIVE_TAB_PROPS.has(node.property.name)) {
        if (node.object.type === 'Identifier' && /tab/i.test(node.object.name)) {
          contextHints.tabsSensitiveRead = true;
        }
      }

      // Detect navigator.clipboard / navigator.geolocation
      if (!node.computed && node.object.type === 'MemberExpression' &&
          node.object.object.type === 'Identifier' && node.object.object.name === 'navigator' &&
          node.object.property.type === 'Identifier') {
        if (node.object.property.name === 'clipboard' && node.property.type === 'Identifier') {
          if (node.property.name.startsWith('read')) contextHints.clipboardRead = true;
          if (node.property.name.startsWith('write')) contextHints.clipboardWrite = true;
        }
        if (node.object.property.name === 'geolocation') {
          contextHints.geolocation = true;
        }
      }

      const result = resolveChain(node);
      if (!result) return;

      if (result.unresolved) {
        const objResult = resolveChain(node.object);
        const isBrowserRooted =
          (node.object.type === 'Identifier' && (BROWSER_ROOTS.has(node.object.name) || aliasMap.has(node.object.name))) ||
          (objResult && !objResult.unresolved);

        if (isBrowserRooted) {
          unresolvedAccesses.push({
            file: filename,
            line: node.loc.start.line,
            column: node.loc.start.column,
            description: 'Dynamic property access on browser-rooted object; cannot resolve statically.',
            pattern: 'browser[expr]',
          });
        }
        return;
      }

      const dotCount = (result.apiPath.match(/\./g) || []).length;
      if (dotCount < 1) return;

      if (result.namespacePath && result.namespacePath.endsWith('.storage')) {
        contextHints.storageUsed = true;
      } else if (result.namespacePath && result.namespacePath.endsWith('.scripting')) {
        contextHints.activeTabUsed = true;
      }

      detectedApis.push({
        file: filename,
        line: node.loc.start.line,
        column: node.loc.start.column,
        apiPath: result.apiPath,
        namespacePath: result.namespacePath,
        detectionMethod: result.detectionMethod,
        confidence: result.confidence,
      });
    },

    CallExpression(node) {
      let callee = node.callee;
      if (callee.type === 'ChainExpression') callee = callee.expression;

      // Support standalone destructured method calls: `const { getAll } = browser.cookies; getAll();`
      if (callee.type === 'Identifier' && destructuredMap.has(callee.name)) {
        const fullPath = destructuredMap.get(callee.name);
        if ((fullPath.match(/\./g) || []).length >= 2) {
          detectedApis.push({
            file: filename,
            line: node.loc.start.line,
            column: node.loc.start.column,
            apiPath: fullPath,
            namespacePath: fullPath.split('.').slice(0, 2).join('.'),
            detectionMethod: 'destructuring',
            confidence: 'medium',
          });
        }
      }

      // Contextual checks on API calls
      const chain = callee.type === 'MemberExpression' ? resolveChain(callee) : null;
      if (chain && !chain.unresolved) {
        if (chain.namespacePath && chain.namespacePath.endsWith('.scripting')) {
          contextHints.activeTabUsed = true;
        }
        if (chain.apiPath.endsWith('.tabs.captureVisibleTab')) {
          contextHints.tabsSensitiveRead = true;
          contextHints.activeTabUsed = true;
        }
        if (
          chain.apiPath.endsWith('.tabs.executeScript') ||
          chain.apiPath.endsWith('.tabs.insertCSS') ||
          chain.apiPath.endsWith('.tabs.removeCSS')
        ) {
          contextHints.activeTabUsed = true;
        }
        if (chain.apiPath.endsWith('.tabs.query')) {
          contextHints.activeTabUsed = true;
          if (node.arguments[0]?.type === 'ObjectExpression') {
            for (const prop of node.arguments[0].properties) {
              if (prop.type === 'Property' && prop.key.type === 'Identifier' && SENSITIVE_TAB_PROPS.has(prop.key.name)) {
                contextHints.tabsSensitiveRead = true;
              }
            }
          }
        }
        if (
          chain.namespacePath.endsWith('.webRequest') &&
          callee.property?.type === 'Identifier' &&
          callee.property.name === 'addListener'
        ) {
          const extraInfo = node.arguments[2];
          if (extraInfo && extraInfo.type === 'ArrayExpression') {
            for (const el of extraInfo.elements) {
              if (resolveStaticString(el, constStringMap) === 'blocking') {
                contextHints.webRequestBlocking = true;
              }
            }
          }
        }
      }

      // document.execCommand('copy' | 'cut' | 'paste')
      if (callee.type === 'MemberExpression' &&
          callee.object.type === 'Identifier' && callee.object.name === 'document' &&
          callee.property.type === 'Identifier' && callee.property.name === 'execCommand') {
        const cmd = resolveStaticString(node.arguments[0], constStringMap);
        if (cmd === 'paste') contextHints.clipboardRead = true;
        if (cmd === 'copy' || cmd === 'cut') contextHints.clipboardWrite = true;
      }
    },
  });

  const deduped = deduplicateApis(detectedApis);

  return { detectedApis: deduped, unresolvedAccesses, contextHints };
}

/**
 * Remove records where a shorter apiPath at the same location is shadowed by a
 * longer, more specific apiPath at the same location.
 * Also remove exact duplicates.
 */
function deduplicateApis(apis) {
  // Sort deterministically: file, line, column, apiPath
  apis.sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    return a.apiPath < b.apiPath ? -1 : 1;
  });

  // Group by location; keep longest path per location-group
  const byLocation = new Map();
  for (const api of apis) {
    const key = `${api.file}:${api.line}:${api.column}`;
    const existing = byLocation.get(key);
    if (!existing || api.apiPath.length > existing.apiPath.length) {
      byLocation.set(key, api);
    }
  }

  return Array.from(byLocation.values());
}
