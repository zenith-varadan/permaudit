/**
 * parse-source.js
 * Parses a JavaScript source string using Acorn with location tracking.
 * Never executes the source. Returns either a parsed AST or a parse-error record.
 */

import * as acorn from 'acorn';

const BASE_ACORN_OPTIONS = {
  ecmaVersion: 'latest',
  locations: true,   // enables loc: { start: {line, column}, end: ... } on every node
  ranges: false,
  allowHashBang: true,
};

/**
 * @param {string} source  Raw JavaScript source text.
 * @param {string} filename  Display name used in error records.
 * @returns {{ ast: object|null, error: object|null }}
 *   On success: { ast: <Acorn Program node>, error: null }
 *   On failure: { ast: null, error: { file, message, line, column } }
 */
export function parseSource(source, filename) {
  try {
    const ast = acorn.parse(source, { ...BASE_ACORN_OPTIONS, sourceType: 'module' });
    return { ast, error: null };
  } catch {
    try {
      const ast = acorn.parse(source, { ...BASE_ACORN_OPTIONS, sourceType: 'script' });
      return { ast, error: null };
    } catch (err) {
      return {
        ast: null,
        error: {
          file: filename,
          message: err.message,
          line: err.loc ? err.loc.line : null,
          column: err.loc ? err.loc.column : null,
        },
      };
    }
  }
}
