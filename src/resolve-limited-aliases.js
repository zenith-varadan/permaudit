/**
 * resolve-limited-aliases.js
 * Single-pass pre-analysis of an AST to collect:
 *   1. Namespace aliases (direct, global-wrapped, conditional polyfills, and chained):
 *      `const b = browser;`, `const c = b;`, `const api = typeof browser !== 'undefined' ? browser : chrome;`
 *   2. Destructured namespace & method members:
 *      `const { history } = browser;`, `const { getAll } = browser.cookies;`
 *   3. Constant string values for folded computed properties:
 *      `const ns = 'history';` or `const ns = 'his' + 'tory';`
 */

import * as walk from 'acorn-walk';

const BROWSER_ROOTS = new Set(['browser', 'chrome']);
const GLOBAL_WRAPPERS = new Set(['window', 'self', 'globalThis']);

/**
 * Evaluate a static string expression (Literal, TemplateLiteral without expressions,
 * known constant Identifier, or '+' BinaryExpression of static strings).
 */
export function resolveStaticString(node, constStringMap) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value;
  }
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
    return node.quasis[0].value.cooked;
  }
  if (node.type === 'Identifier' && constStringMap && constStringMap.has(node.name)) {
    return constStringMap.get(node.name);
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = resolveStaticString(node.left, constStringMap);
    const right = resolveStaticString(node.right, constStringMap);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

/**
 * Resolve an expression to a canonical browser root ('browser' | 'chrome')
 * or a root.namespace ('browser.cookies') if possible.
 */
function resolveApiInit(node, aliasMap, getterMap = null) {
  if (!node) return null;

  // `browser`, `chrome`, or chained alias `b`
  if (node.type === 'Identifier') {
    if (BROWSER_ROOTS.has(node.name)) return node.name;
    if (aliasMap.has(node.name)) return aliasMap.get(node.name);
    return null;
  }

  // `window.browser`, `self.chrome`, `globalThis.browser`, OR `browser.cookies` / `browser.storage.local`
  if (node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier') {
    if (node.object.type === 'Identifier' && GLOBAL_WRAPPERS.has(node.object.name)) {
      if (BROWSER_ROOTS.has(node.property.name)) return node.property.name;
    }
    const objRoot = resolveApiInit(node.object, aliasMap, getterMap);
    if (objRoot) {
      return `${objRoot}.${node.property.name}`;
    }
  }

  // `browser || chrome`, `browser ?? chrome`
  if (node.type === 'LogicalExpression' && (node.operator === '||' || node.operator === '??')) {
    return resolveApiInit(node.left, aliasMap, getterMap) || resolveApiInit(node.right, aliasMap, getterMap);
  }

  // `typeof browser !== 'undefined' ? browser : chrome`
  if (node.type === 'ConditionalExpression') {
    return resolveApiInit(node.consequent, aliasMap, getterMap) || resolveApiInit(node.alternate, aliasMap, getterMap);
  }

  // IIFE / arrow wrapper returning browser/chrome: `(() => browser || chrome)()`
  if (
    node.type === 'CallExpression' &&
    (node.callee.type === 'FunctionExpression' || node.callee.type === 'ArrowFunctionExpression')
  ) {
    if (node.callee.expression && node.callee.body) {
      return resolveApiInit(node.callee.body, aliasMap, getterMap);
    }
    if (node.callee.body?.type === 'BlockStatement') {
      for (const stmt of node.callee.body.body) {
        if (stmt.type === 'ReturnStatement' && stmt.argument) {
          const ret = resolveApiInit(stmt.argument, aliasMap, getterMap);
          if (ret) return ret;
        }
      }
    }
  }

  // Helper getter call: `const api = getBrowser();`
  if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && getterMap && getterMap.has(node.callee.name)) {
    return getterMap.get(node.callee.name);
  }

  return null;
}

/**
 * @param {object} ast  Acorn Program node.
 * @returns {{
 *   aliasMap: Map<string, string>,        // localName → 'browser' | 'chrome'
 *   destructuredMap: Map<string, string>, // localName → 'browser.history' or 'browser.cookies.getAll'
 *   constStringMap: Map<string, string>   // localName → static string constant
 * }}
 */
export function resolveAliases(ast) {
  const aliasMap = new Map();
  const destructuredMap = new Map();
  const constStringMap = new Map();
  const getterMap = new Map();

  function bindResolved(name, resolvedRoot) {
    if (!name || !resolvedRoot) return;
    if (BROWSER_ROOTS.has(resolvedRoot)) {
      aliasMap.set(name, resolvedRoot);
    } else {
      destructuredMap.set(name, resolvedRoot);
    }
  }

  walk.simple(ast, {
    FunctionDeclaration(node) {
      if (!node.id || !node.body?.body) return;
      for (const stmt of node.body.body) {
        if (stmt.type === 'ReturnStatement' && stmt.argument) {
          const resolved = resolveApiInit(stmt.argument, aliasMap, getterMap);
          if (resolved) {
            getterMap.set(node.id.name, resolved);
            break;
          }
        }
      }
    },

    VariableDeclaration(node) {
      for (const declarator of node.declarations) {
        if (!declarator.init) continue;

        const init = declarator.init;
        const id = declarator.id;

        if (id.type === 'Identifier') {
          if (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression') {
            if (init.expression && init.body) {
              const res = resolveApiInit(init.body, aliasMap, getterMap);
              if (res) getterMap.set(id.name, res);
            } else if (init.body?.type === 'BlockStatement') {
              for (const stmt of init.body.body) {
                if (stmt.type === 'ReturnStatement' && stmt.argument) {
                  const res = resolveApiInit(stmt.argument, aliasMap, getterMap);
                  if (res) {
                    getterMap.set(id.name, res);
                    break;
                  }
                }
              }
            }
          }

          const resolvedRoot = resolveApiInit(init, aliasMap, getterMap);
          if (resolvedRoot) {
            bindResolved(id.name, resolvedRoot);
            continue;
          }

          // Track constant strings for computed property folding
          if (node.kind === 'const') {
            const strVal = resolveStaticString(init, constStringMap);
            if (strVal !== null) {
              constStringMap.set(id.name, strVal);
            }
          }
          continue;
        }

        // Pattern: `const { history } = browser;` or `const { getAll } = browser.cookies;`
        if (id.type === 'ObjectPattern') {
          const resolvedBase = resolveApiInit(init, aliasMap, getterMap);
          if (!resolvedBase) continue;

          for (const prop of id.properties) {
            if (prop.type !== 'Property' || prop.key.type !== 'Identifier') continue;
            const memberName = prop.key.name;
            const localName =
              prop.value.type === 'Identifier' ? prop.value.name : prop.key.name;
            destructuredMap.set(localName, `${resolvedBase}.${memberName}`);
          }
        }
      }
    },

    // Pattern: `let api; api = typeof browser !== 'undefined' ? browser : chrome;`
    AssignmentExpression(node) {
      if (node.left.type !== 'Identifier') return;
      const resolvedRoot = resolveApiInit(node.right, aliasMap, getterMap);
      if (resolvedRoot) {
        bindResolved(node.left.name, resolvedRoot);
      }
    },
  });

  return { aliasMap, destructuredMap, constStringMap };
}
