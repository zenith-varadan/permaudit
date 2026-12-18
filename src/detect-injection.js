/**
 * detect-injection.js
 * Detects toxic code/HTML injection sinks statically using Acorn AST and safe HTML regex.
 * Never executes analyzed source code.
 */

import * as walk from 'acorn-walk';

const GLOBAL_EVAL_WRAPPERS = new Set(['window', 'self', 'globalThis']);
const DOM_HTML_PROP_SINKS = new Set(['innerHTML', 'outerHTML']);
const DOM_HTML_METHOD_SINKS = new Set(['insertAdjacentHTML', 'createContextualFragment']);
const DOC_WRITE_METHODS = new Set(['write', 'writeln']);
const TIMER_FUNCS = new Set(['setTimeout', 'setInterval']);

function makeFinding({ type, severity, file, line, column, sink, description, remediation }) {
  return {
    type,
    severity,
    file,
    line: line ?? 1,
    column: column ?? 0,
    sink,
    description,
    remediation,
  };
}

function isEmptyStringLiteral(node) {
  if (!node) return false;
  if (node.type === 'Literal' && node.value === '') return true;
  return node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.every(q => q.value.cooked === '');
}

function isStaticOnlyExpression(node) {
  if (!node) return false;
  if (node.type === 'Literal') return true;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return true;
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return isStaticOnlyExpression(node.left) && isStaticOnlyExpression(node.right);
  }
  return false;
}

function isStringLikeNode(node) {
  if (!node) return false;
  if (node.type === 'Literal' && typeof node.value === 'string') return true;
  if (node.type === 'TemplateLiteral') return true;
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return isStringLikeNode(node.left) || isStringLikeNode(node.right);
  }
  return false;
}

/**
 * Scan a JS AST for toxic code execution and DOM injection sinks.
 * @param {object} ast
 * @param {string} filename
 * @returns {Array<object>}
 */
export function extractInjectionRisks(ast, filename) {
  const risks = [];
  if (!ast) return risks;

  walk.simple(ast, {
    CallExpression(node) {
      const { callee } = node;
      const line = node.loc?.start.line ?? 1;
      const column = node.loc?.start.column ?? 0;

      // 1. Direct eval(...) or indirect (0, eval)(...)
      if (callee.type === 'Identifier' && callee.name === 'eval') {
        risks.push(makeFinding({
          type: 'eval-call',
          severity: 'critical',
          file: filename,
          line,
          column,
          sink: 'eval()',
          description: 'Direct eval() call executes strings as JavaScript and enables arbitrary code injection.',
          remediation: 'Replace eval() with JSON.parse() or explicit lookup tables.',
        }));
        return;
      }

      if (
        callee.type === 'SequenceExpression' &&
        callee.expressions.some(e => e.type === 'Identifier' && e.name === 'eval')
      ) {
        risks.push(makeFinding({
          type: 'eval-call',
          severity: 'critical',
          file: filename,
          line,
          column,
          sink: 'indirect eval()',
          description: 'Indirect eval() call executes strings in global scope and bypasses static checks.',
          remediation: 'Remove indirect eval() and use safe structured parsing.',
        }));
        return;
      }

      // 2. Function(...) called without `new`
      if (callee.type === 'Identifier' && callee.name === 'Function') {
        risks.push(makeFinding({
          type: 'new-function',
          severity: 'critical',
          file: filename,
          line,
          column,
          sink: 'Function()',
          description: 'Function() constructor compiles runtime strings into executable code.',
          remediation: 'Use static functions instead of runtime code compilation.',
        }));
        return;
      }

      // 3. setTimeout("...", ...) / setInterval("...", ...)
      if (callee.type === 'Identifier' && TIMER_FUNCS.has(callee.name) && node.arguments.length >= 1) {
        const firstArg = node.arguments[0];
        if (isStringLikeNode(firstArg) && !isEmptyStringLiteral(firstArg)) {
          risks.push(makeFinding({
            type: 'dynamic-timer-string',
            severity: 'high',
            file: filename,
            line,
            column,
            sink: `${callee.name}(string)`,
            description: `${callee.name}() receives a string argument, acting like eval().`,
            remediation: `Pass a function callback to ${callee.name}() instead of a code string.`,
          }));
        }
        return;
      }

      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
        const propName = callee.property.name;

        // 1b. window.eval(...) / globalThis.eval(...)
        if (
          callee.object.type === 'Identifier' &&
          GLOBAL_EVAL_WRAPPERS.has(callee.object.name) &&
          propName === 'eval'
        ) {
          risks.push(makeFinding({
            type: 'eval-call',
            severity: 'critical',
            file: filename,
            line,
            column,
            sink: `${callee.object.name}.eval()`,
            description: `${callee.object.name}.eval() executes runtime strings as JavaScript.`,
            remediation: 'Replace eval() with structured JSON parsing or static handlers.',
          }));
          return;
        }

        // 4. document.write(...) / document.writeln(...) — skip purely static string literals
        if (callee.object.type === 'Identifier' && callee.object.name === 'document' && DOC_WRITE_METHODS.has(propName)) {
          if (isStaticOnlyExpression(node.arguments[0])) return;
          risks.push(makeFinding({
            type: 'dom-xss-sink',
            severity: 'high',
            file: filename,
            line,
            column,
            sink: `document.${propName}()`,
            description: `document.${propName}() writes dynamic HTML directly to the document, creating XSS injection risk.`,
            remediation: 'Use DOM element creation (createElement + textContent) instead.',
          }));
          return;
        }

        // 5. el.insertAdjacentHTML(...) / range.createContextualFragment(...) — skip static HTML literals
        if (DOM_HTML_METHOD_SINKS.has(propName)) {
          const htmlArg = propName === 'insertAdjacentHTML' ? node.arguments[1] : node.arguments[0];
          if (isStaticOnlyExpression(htmlArg)) return;
          risks.push(makeFinding({
            type: 'dom-xss-sink',
            severity: 'high',
            file: filename,
            line,
            column,
            sink: `${propName}()`,
            description: `${propName}() parses dynamic HTML strings into the DOM and risks XSS if input is untrusted.`,
            remediation: 'Build nodes with document.createElement() and textContent.',
          }));
          return;
        }

        // 6. postMessage(msg, '*')
        if (propName === 'postMessage' && node.arguments.length >= 2) {
          const targetOrigin = node.arguments[1];
          if (targetOrigin.type === 'Literal' && targetOrigin.value === '*') {
            risks.push(makeFinding({
              type: 'unsafe-postmessage',
              severity: 'medium',
              file: filename,
              line,
              column,
              sink: 'postMessage(*)',
              description: "postMessage() uses wildcard origin '*', exposing messages to any listening frame or page.",
              remediation: 'Specify the exact expected target origin instead of "*".',
            }));
          }
          return;
        }

        // 7. chrome/browser.tabs.executeScript(..., { code: ... })
        if (propName === 'executeScript') {
          const optionsArg = node.arguments.find(arg => arg && arg.type === 'ObjectExpression');
          if (optionsArg) {
            const hasInlineCode = optionsArg.properties.some(
              p => p.type === 'Property' && p.key.type === 'Identifier' && p.key.name === 'code'
            );
            if (hasInlineCode) {
              risks.push(makeFinding({
                type: 'dynamic-execute-script',
                severity: 'critical',
                file: filename,
                line,
                column,
                sink: 'executeScript({ code })',
                description: 'executeScript({ code: ... }) injects raw code strings into web pages (unsafe and banned in MV3).',
                remediation: 'Use chrome.scripting.executeScript with a static file or function reference.',
              }));
            }
          }
        }
      }
    },

    NewExpression(node) {
      if (node.callee.type === 'Identifier' && node.callee.name === 'Function') {
        risks.push(makeFinding({
          type: 'new-function',
          severity: 'critical',
          file: filename,
          line: node.loc?.start.line ?? 1,
          column: node.loc?.start.column ?? 0,
          sink: 'new Function()',
          description: 'new Function() compiles runtime strings into executable JavaScript.',
          remediation: 'Replace runtime code generation with static functions.',
        }));
      }
    },

    AssignmentExpression(node) {
      if (
        node.left.type === 'MemberExpression' &&
        !node.left.computed &&
        node.left.property.type === 'Identifier' &&
        DOM_HTML_PROP_SINKS.has(node.left.property.name)
      ) {
        if (isEmptyStringLiteral(node.right) || isStaticOnlyExpression(node.right)) return;
        risks.push(makeFinding({
          type: 'dom-xss-sink',
          severity: 'high',
          file: filename,
          line: node.loc?.start.line ?? 1,
          column: node.loc?.start.column ?? 0,
          sink: `.${node.left.property.name} =`,
          description: `Assigning dynamic HTML to .${node.left.property.name} can execute injected scripts if input is untrusted.`,
          remediation: 'Use .textContent or safe DOM node APIs instead of raw HTML assignment.',
        }));
      }
    },
  });

  return risks;
}

/**
 * Scan an HTML page for external remote scripts or inline script blocks.
 * @param {string} htmlSource
 * @param {string} filename
 * @returns {Array<object>}
 */
export function extractHtmlInjectionRisks(htmlSource, filename) {
  const risks = [];
  if (!htmlSource || typeof htmlSource !== 'string') return risks;

  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  const srcAttrRegex = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;

  let match;
  while ((match = scriptRegex.exec(htmlSource)) !== null) {
    const attrs = match[1] || '';
    const body = (match[2] || '').trim();
    const prefixLines = htmlSource.slice(0, match.index).split('\n').length;
    const srcMatch = srcAttrRegex.exec(attrs);

    if (srcMatch) {
      const rawSrc = (srcMatch[1] ?? srcMatch[2] ?? srcMatch[3] ?? '').trim();
      if (/^https?:\/\//i.test(rawSrc)) {
        risks.push(makeFinding({
          type: 'remote-script-html',
          severity: 'critical',
          file: filename,
          line: prefixLines,
          column: 0,
          sink: `<script src="${rawSrc}">`,
          description: `HTML loads remote JavaScript from ${rawSrc}, allowing external code updates outside the extension package.`,
          remediation: 'Bundle vetted scripts locally inside the extension package.',
        }));
      }
    } else if (body.length > 0) {
      risks.push(makeFinding({
        type: 'inline-script-html',
        severity: 'medium',
        file: filename,
        line: prefixLines,
        column: 0,
        sink: '<script>inline</script>',
        description: 'Inline <script> block found in extension HTML (violates standard extension CSP and weakens XSS isolation).',
        remediation: 'Move inline logic into a local external .js file referenced via <script src="...">.',
      }));
    }
  }

  return risks;
}
