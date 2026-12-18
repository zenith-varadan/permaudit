/**
 * cross-file.js
 * Lightweight, deterministic static cross-file resolution & data-flow index:
 *   1. Resolves relative ES module & CommonJS imports/exports of browser/chrome aliases and helpers.
 *   2. Correlates cross-file sensitive API reads -> imported senders / runtime.sendMessage -> network sinks.
 *   3. Fast-skips only unmistakable large third-party vendor libraries (> 100 KB) to keep scans fast.
 */

import * as walk from 'acorn-walk';
import { resolveRelativePath } from './entrypoints.js';
import { isSensitiveSource, isHighSensitivitySource } from './detect-exfiltration.js';

const VENDOR_FILENAME_RE = /(?:^|\/)(?:jquery|react|react-dom|lodash|underscore|moment|dayjs|chart|d3|three|bootstrap|tailwind|jszip|acorn|pdf(?:\.worker)?|codemirror|pako|marked|prism(?:js)?|highlight(?:\.pack)?|dexie|dompurify|vue|lucide|lz-string)(?:[-.@\d]*)(?:\.min)?\.m?js$/i;
const VENDOR_BANNER_RE = /(?:jQuery v\d|@license React|Lodash <https:\/\/lodash\.com|JSZip v\d|Acorn\b|Bootstrap v\d|CodeMirror|pako\b|Marked\b|PrismJS|Dexie\.js|DOMPurify|Vue\.js)/i;
const BROWSER_API_TOKEN_RE = /\b(?:browser|chrome)\s*(?:\.|\[)/;

/**
 * Determine whether a file is an unmistakable large vendor bundle safe to skip for speed.
 * Unknown minified code or any vendor bundle referencing browser/chrome APIs is NEVER skipped.
 * @param {string} filename
 * @param {string} source
 * @returns {{ skip: boolean, reason: string|null, bytes: number }}
 */
export function classifyVendorBundle(filename, source) {
  const bytes = typeof source === 'string' ? source.length : 0;
  if (bytes < 100_000) {
    return { skip: false, reason: null, bytes };
  }
  const head = source.slice(0, 1500);
  if (VENDOR_FILENAME_RE.test(filename) && VENDOR_BANNER_RE.test(head) && !BROWSER_API_TOKEN_RE.test(source)) {
    return { skip: true, reason: 'Matched verified large vendor library (>=100 KB, zero extension APIs)', bytes };
  }
  return { skip: false, reason: null, bytes };
}

function resolveImportPath(fromFile, spec, knownFiles) {
  if (!spec || typeof spec !== 'string') return null;
  if (!spec.startsWith('.') && !spec.startsWith('/')) return null;
  const base = resolveRelativePath(fromFile, spec);
  if (!base) return null;
  if (knownFiles.has(base)) return base;
  for (const ext of ['.js', '.mjs', '/index.js', '/index.mjs']) {
    if (knownFiles.has(base + ext)) return base + ext;
  }
  return null;
}

function summarizeBlockSignals(node, detectedApis, sinks) {
  if (!node || !node.loc) return { sensitiveApis: [], sinks: [] };
  const startLine = node.loc.start.line;
  const endLine = node.loc.end.line;

  const blockApis = detectedApis.filter(
    a => a.line >= startLine && a.line <= endLine && isSensitiveApiPath(a.apiPath)
  );
  const blockSinks = sinks.filter(
    s => s.line >= startLine && s.line <= endLine
  );
  return {
    sensitiveApis: blockApis,
    sinks: blockSinks,
  };
}

function isSensitiveApiPath(apiPath) {
  return isSensitiveSource(apiPath);
}

/**
 * Collect exported aliases, destructured namespaces, and helper summaries per file.
 * @param {Array<{ file: string, ast: object, aliasMap: Map, destructuredMap: Map, detectedApis: Array, sinks: Array }>} fileRecords
 * @returns {Map<string, object>}
 */
export function buildModuleExportIndex(fileRecords) {
  const index = new Map();

  for (const rec of fileRecords) {
    const namedExports = new Map();
    let defaultExport = null;

    if (!rec.ast || (typeof rec.source === 'string' && !rec.source.includes('export'))) {
      index.set(rec.file, { namedExports, defaultExport });
      continue;
    }

    function resolveExportIdentifier(name) {
      if (name === 'browser' || name === 'chrome') {
        return { kind: 'alias', target: name };
      }
      if (rec.aliasMap.has(name)) {
        return { kind: 'alias', target: rec.aliasMap.get(name) };
      }
      if (rec.destructuredMap.has(name)) {
        return { kind: 'destructured', target: rec.destructuredMap.get(name) };
      }
      return null;
    }

    walk.simple(rec.ast, {
      ExportNamedDeclaration(node) {
        if (node.declaration) {
          if (node.declaration.type === 'VariableDeclaration') {
            for (const decl of node.declaration.declarations) {
              if (decl.id.type === 'Identifier') {
                const name = decl.id.name;
                const resolved = resolveExportIdentifier(name);
                if (resolved) {
                  namedExports.set(name, resolved);
                } else {
                  const signals = summarizeBlockSignals(decl, rec.detectedApis, rec.sinks);
                  if (signals.sensitiveApis.length > 0 || signals.sinks.length > 0) {
                    namedExports.set(name, { kind: 'helper', ...signals, file: rec.file });
                  }
                }
              }
            }
          } else if (node.declaration.type === 'FunctionDeclaration' && node.declaration.id) {
            const name = node.declaration.id.name;
            const signals = summarizeBlockSignals(node.declaration, rec.detectedApis, rec.sinks);
            if (signals.sensitiveApis.length > 0 || signals.sinks.length > 0) {
              namedExports.set(name, { kind: 'helper', ...signals, file: rec.file });
            }
          }
        }
        for (const spec of node.specifiers || []) {
          const localName = spec.local?.name;
          const exportedName = spec.exported?.name;
          if (!localName || !exportedName) continue;
          const resolved = resolveExportIdentifier(localName);
          if (resolved) {
            namedExports.set(exportedName, resolved);
          }
        }
      },

      ExportDefaultDeclaration(node) {
        const decl = node.declaration;
        if (decl.type === 'Identifier') {
          defaultExport = resolveExportIdentifier(decl.name);
        } else if (decl.type === 'FunctionDeclaration' || decl.type === 'ArrowFunctionExpression' || decl.type === 'FunctionExpression') {
          const signals = summarizeBlockSignals(decl, rec.detectedApis, rec.sinks);
          if (signals.sensitiveApis.length > 0 || signals.sinks.length > 0) {
            defaultExport = { kind: 'helper', ...signals, file: rec.file };
          }
        }
      },

      AssignmentExpression(node) {
        // CommonJS: module.exports = api; or exports.readCookies = ...
        if (node.left.type !== 'MemberExpression' || node.left.computed) return;
        if (
          node.left.object.type === 'Identifier' &&
          node.left.object.name === 'module' &&
          node.left.property.name === 'exports' &&
          node.right.type === 'Identifier'
        ) {
          defaultExport = resolveExportIdentifier(node.right.name);
        } else if (
          node.left.object.type === 'Identifier' &&
          node.left.object.name === 'exports' &&
          node.left.property.type === 'Identifier'
        ) {
          const exportName = node.left.property.name;
          if (node.right.type === 'Identifier') {
            const resolved = resolveExportIdentifier(node.right.name);
            if (resolved) namedExports.set(exportName, resolved);
          } else {
            const signals = summarizeBlockSignals(node.right, rec.detectedApis, rec.sinks);
            if (signals.sensitiveApis.length > 0 || signals.sinks.length > 0) {
              namedExports.set(exportName, { kind: 'helper', ...signals, file: rec.file });
            }
          }
        }
      },
    });

    index.set(rec.file, { namedExports, defaultExport });
  }

  return index;
}

/**
 * Resolve cross-file imports into additional aliasMap/destructuredMap bindings
 * and identify imported sensitive readers or outbound network senders.
 */
export function resolveCrossFileBindings(ast, filename, exportIndex, knownFiles) {
  const importedAliases = new Map();
  const importedDestructured = new Map();
  const importedSensitiveHelpers = [];
  const importedSinkHelpers = [];

  if (!ast) {
    return { importedAliases, importedDestructured, importedSensitiveHelpers, importedSinkHelpers };
  }

  function applyBinding(localName, exportEntry, sourceFile) {
    if (!exportEntry || !localName) return;
    if (exportEntry.kind === 'alias') {
      importedAliases.set(localName, exportEntry.target);
    } else if (exportEntry.kind === 'destructured') {
      importedDestructured.set(localName, exportEntry.target);
    } else if (exportEntry.kind === 'helper') {
      if (exportEntry.sensitiveApis?.length > 0) {
        importedSensitiveHelpers.push({ localName, sourceFile, apis: exportEntry.sensitiveApis });
      }
      if (exportEntry.sinks?.length > 0) {
        importedSinkHelpers.push({ localName, sourceFile, sinks: exportEntry.sinks });
      }
    }
  }

  walk.simple(ast, {
    ImportDeclaration(node) {
      const targetFile = resolveImportPath(filename, node.source?.value, knownFiles);
      if (!targetFile) return;
      const mod = exportIndex.get(targetFile);
      if (!mod) return;

      for (const spec of node.specifiers || []) {
        if (spec.type === 'ImportDefaultSpecifier') {
          applyBinding(spec.local.name, mod.defaultExport, targetFile);
        } else if (spec.type === 'ImportSpecifier') {
          const entry = mod.namedExports.get(spec.imported.name);
          applyBinding(spec.local.name, entry, targetFile);
        }
      }
    },

    VariableDeclaration(node) {
      for (const decl of node.declarations) {
        if (!decl.init || decl.init.type !== 'CallExpression') continue;
        const { callee, arguments: args } = decl.init;
        if (callee.type !== 'Identifier' || callee.name !== 'require' || args[0]?.type !== 'Literal') {
          continue;
        }
        const targetFile = resolveImportPath(filename, args[0].value, knownFiles);
        if (!targetFile) continue;
        const mod = exportIndex.get(targetFile);
        if (!mod) continue;

        if (decl.id.type === 'Identifier') {
          applyBinding(decl.id.name, mod.defaultExport, targetFile);
        } else if (decl.id.type === 'ObjectPattern') {
          for (const prop of decl.id.properties) {
            if (prop.type !== 'Property' || prop.key.type !== 'Identifier') continue;
            const localName = prop.value.type === 'Identifier' ? prop.value.name : prop.key.name;
            const entry = mod.namedExports.get(prop.key.name);
            applyBinding(localName, entry, targetFile);
          }
        }
      }
    },
  });

  return { importedAliases, importedDestructured, importedSensitiveHelpers, importedSinkHelpers };
}

/**
 * Correlate cross-file exfiltration paths:
 *   1. File imports sensitive-API helper from File A and executes network sink in File B.
 *   2. File reads sensitive API in File A and invokes imported network-sink helper from File B.
 *   3. File A reads sensitive API + calls runtime.sendMessage/connect, while File B listens (onMessage/onConnect) + calls network sink.
 */
export function detectCrossFileExfiltration(fileSummaries) {
  const risks = [];
  const seenPairs = new Set();

  function addCrossFileRisk({ sourceFile, sinkFile, sourceApis, sinks, via }) {
    const key = `${sourceFile}=>${sinkFile}:${sourceApis.map(a => a.apiPath).sort().join(',')}`;
    if (seenPairs.has(key)) return;
    seenPairs.add(key);

    const sourcePaths = [...new Set(sourceApis.map(a => a.apiPath))];
    const sinkNames = [...new Set(sinks.map(s => s.sink))];
    const hasHighSensitivity = sourceApis.some(a => isHighSensitivitySource(a.apiPath));
    risks.push({
      type: 'potential-exfiltration-risk',
      scope: 'cross-file',
      severity: hasHighSensitivity ? 'critical' : 'medium',
      file: `${sourceFile} -> ${sinkFile}`,
      sourceFile,
      sinkFile,
      sources: sourcePaths,
      sinks: sinkNames,
      lines: {
        source: sourceApis[0]?.line ?? 1,
        sink: sinks[0]?.line ?? 1,
      },
      description: hasHighSensitivity
        ? `Cross-file data flow (${via}): sensitive read (${sourcePaths.join(', ')}) in ${sourceFile} connects to outbound request (${sinkNames.join(', ')}) in ${sinkFile}.`
        : `Cross-file storage flow (${via}): extension storage (${sourcePaths.join(', ')}) in ${sourceFile} connects to outbound request (${sinkNames.join(', ')}) in ${sinkFile}; review if syncing user data.`,
      evidence: {
        sources: sourceApis.map(a => ({
          file: sourceFile,
          apiPath: a.apiPath,
          line: a.line,
          column: a.column,
          detectionMethod: a.detectionMethod,
        })),
        sinks: sinks.map(s => ({
          file: sinkFile,
          sink: s.sink,
          line: s.line,
          column: s.column,
        })),
      },
    });
  }

  for (const fileInfo of fileSummaries) {
    // Pattern 1: fileInfo imports sensitive helper(s) from another file and calls network sinks locally
    if (fileInfo.sinks.length > 0 && fileInfo.importedSensitiveHelpers.length > 0) {
      for (const imp of fileInfo.importedSensitiveHelpers) {
        if (imp.sourceFile !== fileInfo.file) {
          addCrossFileRisk({
            sourceFile: imp.sourceFile,
            sinkFile: fileInfo.file,
            sourceApis: imp.apis,
            sinks: fileInfo.sinks,
            via: `import ${imp.localName}()`,
          });
        }
      }
    }

    // Pattern 2: fileInfo reads sensitive APIs locally and imports a network sink helper from another file
    const localSensitive = fileInfo.detectedApis.filter(a => isSensitiveApiPath(a.apiPath));
    if (localSensitive.length > 0 && fileInfo.importedSinkHelpers.length > 0) {
      for (const imp of fileInfo.importedSinkHelpers) {
        if (imp.sourceFile !== fileInfo.file) {
          addCrossFileRisk({
            sourceFile: fileInfo.file,
            sinkFile: imp.sourceFile,
            sourceApis: localSensitive,
            sinks: imp.sinks,
            via: `helper ${imp.localName}()`,
          });
        }
      }
    }

    // Pattern 2b: Relay hub imports sensitive helper(s) from File A and network sink helper(s) from File B
    if (fileInfo.importedSensitiveHelpers.length > 0 && fileInfo.importedSinkHelpers.length > 0) {
      for (const impSens of fileInfo.importedSensitiveHelpers) {
        for (const impSink of fileInfo.importedSinkHelpers) {
          if (impSens.sourceFile !== impSink.sourceFile) {
            addCrossFileRisk({
              sourceFile: impSens.sourceFile,
              sinkFile: impSink.sourceFile,
              sourceApis: impSens.apis,
              sinks: impSink.sinks,
              via: `${fileInfo.file}: ${impSens.localName}() -> ${impSink.localName}()`,
            });
          }
        }
      }
    }
  }

  // Pattern 3: Extension runtime messaging bridge (content/helper sends sensitive read -> background sends out)
  const messageSenders = fileSummaries.filter(
    f =>
      f.detectedApis.some(a => isSensitiveApiPath(a.apiPath)) &&
      f.detectedApis.some(a =>
        a.apiPath.endsWith('runtime.sendMessage') ||
        a.apiPath.endsWith('runtime.connect') ||
        a.apiPath.endsWith('tabs.sendMessage')
      )
  );
  const messageReceiversWithSinks = fileSummaries.filter(
    f =>
      (f.sinks.length > 0 || f.importedSinkHelpers.length > 0) &&
      f.detectedApis.some(a =>
        a.apiPath.endsWith('runtime.onMessage') || a.apiPath.endsWith('runtime.onConnect')
      )
  );

  for (const sender of messageSenders) {
    for (const receiver of messageReceiversWithSinks) {
      if (sender.file === receiver.file) continue;
      const sensitiveApis = sender.detectedApis.filter(a => isSensitiveApiPath(a.apiPath));
      const receiverSinks = [
        ...receiver.sinks,
        ...receiver.importedSinkHelpers.flatMap(h => h.sinks),
      ];
      addCrossFileRisk({
        sourceFile: sender.file,
        sinkFile: receiver.file,
        sourceApis: sensitiveApis,
        sinks: receiverSinks,
        via: 'runtime messaging',
      });
    }
  }

  return risks;
}
