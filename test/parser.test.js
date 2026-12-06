/**
 * parser.test.js
 * Tests for parse-source.js
 * Verifies Acorn parses valid JS and reports errors for invalid JS with location info.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseSource } from '../src/parse-source.js';

test('parseSource: returns AST for valid JavaScript', () => {
  const source = 'var x = 1; browser.history.search({});';
  const { ast, error } = parseSource(source, 'test.js');
  assert.equal(error, null, 'error should be null for valid source');
  assert.ok(ast, 'ast should be defined');
  assert.equal(ast.type, 'Program', 'ast root should be Program');
});

test('parseSource: AST nodes have location info', () => {
  const source = 'browser.history.search({});';
  const { ast } = parseSource(source, 'test.js');
  // The Program node's body[0] should be an ExpressionStatement with loc
  const stmt = ast.body[0];
  assert.ok(stmt.loc, 'statement should have loc');
  assert.equal(stmt.loc.start.line, 1, 'first statement should be on line 1');
});

test('parseSource: returns error for invalid syntax', () => {
  const source = 'function broken( {';
  const { ast, error } = parseSource(source, 'broken.js');
  assert.equal(ast, null, 'ast should be null on parse failure');
  assert.ok(error, 'error should be defined');
  assert.equal(error.file, 'broken.js', 'error should include filename');
  assert.ok(typeof error.message === 'string', 'error should have a message string');
});

test('parseSource: error record includes line number when available', () => {
  const source = 'var x = ;\n';
  const { ast, error } = parseSource(source, 'bad.js');
  assert.equal(ast, null);
  assert.ok(error.line !== undefined, 'error should have a line field');
});

test('parseSource: empty string parses successfully', () => {
  const { ast, error } = parseSource('', 'empty.js');
  assert.equal(error, null);
  assert.ok(ast);
  assert.equal(ast.body.length, 0);
});
