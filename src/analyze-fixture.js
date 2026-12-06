/**
 * analyze-fixture.js
 * Orchestrates the full analysis pipeline for a single fixture directory.
 *
 * Pipeline:
 *   1. Load manifest.json → declaredPermissions, files list
 *   2. For each file: parse-source → AST or parse-error
 *   3. For each parsed AST: resolve-limited-aliases → aliasMap, destructuredMap
 *   4. For each parsed AST: extract-api-usage → detectedApis, unresolvedAccesses
 *   5. Aggregate across all files
 *   6. classify-findings → findings
 *   7. build-report → JSON report object
 */

import { readFileSync, readdirSync, statSync } from 'fs';
import { join, resolve, relative } from 'path';
import { parseSource } from './parse-source.js';
import { resolveAliases } from './resolve-limited-aliases.js';
import { extractApiUsage } from './extract-api-usage.js';
import { extractNetworkSinks, correlateExfiltration } from './detect-exfiltration.js';
import { splitManifestPermissions, extractHostEvidence, analyzeHostPermissions } from './host-analyzer.js';
import { discoverEntrypoints, normalizeExtPath } from './entrypoints.js';
import { classifyFindings } from './classify-findings.js';
import { buildReport } from './report-json.js';

function collectExtensionFiles(rootDir, currentDir = rootDir, acc = []) {
  for (const entry of readdirSync(currentDir)) {
    if (entry === 'node_modules' || entry === '.git') continue;
    const full = join(currentDir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      collectExtensionFiles(rootDir, full, acc);
    } else if (/\.(js|mjs|html|htm)$/i.test(entry)) {
      acc.push(normalizeExtPath(relative(rootDir, full)));
    }
  }
  return acc.sort();
}

/**
 * @param {string} fixtureDir  Absolute path to the fixture directory.
 * @returns {object}  The analysis report object.
 */
export function analyzeFixture(fixtureDir) {
  const fixtureAbsDir = resolve(fixtureDir);

  // Step 1: Load manifest
  const manifestPath = join(fixtureAbsDir, 'manifest.json');
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch (err) {
    throw new Error(`Failed to load manifest at ${manifestPath}: ${err.message}`);
  }

  const fixtureId = manifest.fixtureId || manifest.name || 'unknown';
  const { apiPermissions: declaredPermissions, hostPermissions } = splitManifestPermissions(manifest);

  let sourceFiles = manifest.files;
  let entryPoints = [];
  let unreferencedFiles = [];
  let reachableSet = null;

  if (!sourceFiles || sourceFiles.length === 0) {
    const allRelFiles = collectExtensionFiles(fixtureAbsDir);
    const fileContents = new Map();
    for (const rel of allRelFiles) {
      try {
        fileContents.set(rel, readFileSync(join(fixtureAbsDir, rel), 'utf8'));
      } catch {
        // Handled during parse loop
      }
    }
    const discovery = discoverEntrypoints(manifest, fileContents, parseSource);
    entryPoints = discovery.entryPoints;
    unreferencedFiles = discovery.unreferencedFiles;
    reachableSet = discovery.reachableFiles;
    sourceFiles = allRelFiles.filter(f => /\.(js|mjs)$/i.test(f));
  }

  // Steps 2-4: Process each source file
  const allDetectedApis = [];
  const allUnresolvedAccesses = [];
  const allParseErrors = [];
  const allExfiltrationRisks = [];
  const allHostUrls = [];
  let hasDynamicUrls = false;
  const mergedContextHints = {
    tabsSensitiveRead: false,
    webRequestBlocking: false,
    clipboardRead: false,
    clipboardWrite: false,
    geolocation: false,
  };

  for (const relPath of sourceFiles) {
    const absPath = join(fixtureAbsDir, relPath);
    let source;
    try {
      source = readFileSync(absPath, 'utf8');
    } catch (err) {
      allParseErrors.push({
        file: relPath,
        message: `Could not read file: ${err.message}`,
        line: null,
        column: null,
      });
      continue;
    }

    const { ast, error } = parseSource(source, relPath);

    if (error) {
      allParseErrors.push(error);
      continue; // Do not analyze a file that failed to parse
    }

    // Step 3: Alias & constant resolution pre-pass
    const { aliasMap, destructuredMap, constStringMap } = resolveAliases(ast);

    // Step 4: Extract API usage & contextual hints
    const { detectedApis, unresolvedAccesses, contextHints } = extractApiUsage(
      ast,
      relPath,
      aliasMap,
      destructuredMap,
      constStringMap
    );

    const isUnreferenced = reachableSet && !reachableSet.has(normalizeExtPath(relPath));
    for (const api of detectedApis) {
      if (isUnreferenced && api.confidence === 'high') {
        api.confidence = 'medium';
      }
    }

    if (contextHints) {
      for (const key of Object.keys(mergedContextHints)) {
        if (contextHints[key]) mergedContextHints[key] = true;
      }
    }

    // Step 4b: Extract network sinks & detect potential exfiltration risks
    const sinks = extractNetworkSinks(ast, relPath);
    const fileRisks = correlateExfiltration({
      filename: relPath,
      detectedApis,
      sinks,
    });

    // Step 4c: Extract host URL evidence
    const hostEv = extractHostEvidence(ast, relPath, constStringMap);
    allHostUrls.push(...hostEv.urls);
    if (hostEv.hasDynamicUrls) hasDynamicUrls = true;

    allDetectedApis.push(...detectedApis);
    allUnresolvedAccesses.push(...unresolvedAccesses);
    allExfiltrationRisks.push(...fileRisks);
  }

  // Step 5: Classify findings & analyze host permissions
  const { findings, enrichedApis } = classifyFindings(
    declaredPermissions,
    allDetectedApis,
    allUnresolvedAccesses,
    allParseErrors,
    mergedContextHints
  );

  const { findings: hostFindings, observedOrigins } = analyzeHostPermissions(hostPermissions, {
    urls: allHostUrls,
    hasDynamicUrls,
  });

  // Step 6: Determine analysis completeness
  const analysisCompleteness = allParseErrors.length === 0;

  // Step 7: Collect fixture-specific limitations from manifest (optional)
  const limitations = manifest.knownLimitations || [];

  // Step 8: Build report
  return buildReport({
    fixtureId,
    declaredPermissions,
    hostPermissions,
    hostFindings,
    observedOrigins,
    entryPoints,
    unreferencedFiles,
    enrichedApis,
    findings,
    exfiltrationRisks: allExfiltrationRisks,
    parseErrors: allParseErrors,
    unresolvedAccesses: allUnresolvedAccesses,
    analysisCompleteness,
    limitations,
  });
}
