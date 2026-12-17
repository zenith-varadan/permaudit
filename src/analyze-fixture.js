/**
 * analyze-fixture.js
 * Orchestrates the full PermAudit v1.2.0 static-analysis pipeline:
 *   1. Load manifest.json → declaredPermissions, hostPermissions, files list
 *   2. Fast-filter unmistakable large third-party vendor bundles (>100 KB)
 *   3. Pass 1: parse JS ASTs, extract intra-file aliases, API calls, sinks, host URLs, toxic injection sinks
 *   4. Pass 2: cross-file ES/CommonJS export/import resolution + cross-file exfiltration flow detection
 *   5. Scan HTML entry points for remote/inline injection risks
 *   6. Classify permissions, upgrade host attack surface findings, compute 0-100 Security Profile & Risk Score
 */

import { readFileSync, readdirSync, statSync } from 'fs';
import { join, resolve, relative } from 'path';
import { parseSource } from './parse-source.js';
import { resolveAliases } from './resolve-limited-aliases.js';
import { extractApiUsage } from './extract-api-usage.js';
import { extractNetworkSinks, correlateExfiltration } from './detect-exfiltration.js';
import { extractInjectionRisks, extractHtmlInjectionRisks } from './detect-injection.js';
import {
  classifyVendorBundle,
  buildModuleExportIndex,
  resolveCrossFileBindings,
  detectCrossFileExfiltration,
} from './cross-file.js';
import {
  splitManifestPermissions,
  extractHostEvidence,
  analyzeHostPermissions,
  analyzeManifestAttackSurface,
} from './host-analyzer.js';
import { discoverEntrypoints, normalizeExtPath } from './entrypoints.js';
import { classifyFindings } from './classify-findings.js';
import { computeSecurityProfile } from './risk-scorer.js';
import { buildReport } from './report-json.js';

const API_OR_CONTEXT_HINT_RE = /\b(?:browser|chrome|clipboard|geolocation|execCommand)\b|tab/i;
const SINK_HINT_RE = /\b(?:fetch|XMLHttpRequest|WebSocket|sendBeacon)\b/;
const HOST_HINT_RE = /\b(?:fetch|open|sendBeacon|WebSocket|EventSource|URL)\b/;
const INJECTION_HINT_RE = /\b(?:eval|Function|setTimeout|setInterval|innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|write|writeln|postMessage|executeScript)\b/;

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
 * Run PermAudit v1.2.0 static analysis in memory on an unpacked extension package or fixture.
 * Never executes extension code.
 *
 * @param {object} params
 * @param {object} params.manifest  Parsed manifest.json object
 * @param {Array<{ name: string, content: string }>} [params.files]
 * @param {Array<object>} [params.readErrors]
 * @param {string} [params.fixtureId]
 * @param {string|null} [params.packageFormat]
 * @param {object|null} [params.storeMeta]
 * @returns {object}  Deterministic analysis report object
 */
export function analyzeExtensionPackage({
  manifest,
  files = [],
  readErrors = [],
  fixtureId,
  packageFormat = null,
  storeMeta = null,
}) {
  if (!manifest || typeof manifest !== 'object') {
    throw new Error('Missing or invalid manifest.json object.');
  }

  const resolvedId = fixtureId || manifest.fixtureId || manifest.name || 'unknown';
  const { apiPermissions: declaredPermissions, hostPermissions } = splitManifestPermissions(manifest);

  const fileContents = new Map();
  const displayNames = new Map();
  for (const f of files) {
    if (!f || !f.name) continue;
    const norm = normalizeExtPath(f.name);
    fileContents.set(norm, typeof f.content === 'string' ? f.content : '');
    if (!displayNames.has(norm)) displayNames.set(norm, f.name);
  }

  let sourceFiles = manifest.files;
  let htmlFiles = [];
  let entryPoints = [];
  let unreferencedFiles = [];
  let reachableSet = null;
  let astCache = new Map();

  if (!sourceFiles || sourceFiles.length === 0) {
    const allRelFiles = Array.from(fileContents.keys()).sort();
    const discovery = discoverEntrypoints(manifest, fileContents, parseSource);
    entryPoints = discovery.entryPoints;
    unreferencedFiles = discovery.unreferencedFiles;
    reachableSet = discovery.reachableFiles;
    astCache = discovery.astCache || new Map();
    sourceFiles = allRelFiles.filter(f => /\.(js|mjs)$/i.test(f));
    htmlFiles = allRelFiles.filter(f => /\.(html|htm)$/i.test(f));
  }

  const allParseErrors = [...readErrors];
  const skippedVendorFiles = [];
  const allInjectionRisks = [];
  const allHostUrls = [];
  let hasDynamicUrls = false;

  // Scan HTML files for remote/inline injection vectors
  for (const htmlRel of htmlFiles) {
    const htmlSrc = fileContents.get(normalizeExtPath(htmlRel));
    if (typeof htmlSrc === 'string') {
      allInjectionRisks.push(...extractHtmlInjectionRisks(htmlSrc, displayNames.get(normalizeExtPath(htmlRel)) || htmlRel));
    }
  }

  // Pass 1: Parse JS files, fast-skip known large vendor bundles, collect intra-file records
  const parsedRecords = [];
  const knownFileSet = new Set(sourceFiles.map(normalizeExtPath));

  for (const relPath of sourceFiles) {
    const normPath = normalizeExtPath(relPath);
    if (!fileContents.has(normPath)) {
      allParseErrors.push({
        file: relPath,
        message: `Could not read file: File missing from package`,
        line: null,
        column: null,
      });
      continue;
    }

    const source = fileContents.get(normPath);
    const vendorCheck = classifyVendorBundle(relPath, source);
    if (vendorCheck.skip) {
      skippedVendorFiles.push({
        file: relPath,
        bytes: vendorCheck.bytes,
        reason: vendorCheck.reason,
      });
      continue;
    }

    // Reuse AST from entrypoint discovery when available to avoid double parsing
    const cachedParse = astCache.get(normPath);
    const { ast, error } = cachedParse || parseSource(source, relPath);
    if (error) {
      allParseErrors.push(error);
      continue;
    }

    const mightImportOrRequire = source.includes('import') || source.includes('require');
    const mayHaveApisOrHints = mightImportOrRequire || API_OR_CONTEXT_HINT_RE.test(source);
    const { aliasMap, destructuredMap, constStringMap } = mayHaveApisOrHints
      ? resolveAliases(ast)
      : { aliasMap: new Map(), destructuredMap: new Map(), constStringMap: new Map() };
    const usage = mayHaveApisOrHints
      ? extractApiUsage(ast, relPath, aliasMap, destructuredMap, constStringMap)
      : {
          detectedApis: [],
          unresolvedAccesses: [],
          contextHints: {
            tabsSensitiveRead: false,
            webRequestBlocking: false,
            clipboardRead: false,
            clipboardWrite: false,
            geolocation: false,
            storageUsed: false,
            activeTabUsed: false,
          },
        };
    const sinks = SINK_HINT_RE.test(source) ? extractNetworkSinks(ast, relPath) : [];
    const injectionRisks = INJECTION_HINT_RE.test(source) ? extractInjectionRisks(ast, relPath) : [];
    const hostEv = HOST_HINT_RE.test(source)
      ? extractHostEvidence(ast, relPath, constStringMap)
      : { urls: [], hasDynamicUrls: false };

    allInjectionRisks.push(...injectionRisks);
    allHostUrls.push(...hostEv.urls);
    if (hostEv.hasDynamicUrls) hasDynamicUrls = true;

    parsedRecords.push({
      file: normPath,
      displayFile: displayNames.get(normPath) || relPath,
      source,
      mightImportOrRequire,
      ast,
      aliasMap,
      destructuredMap,
      constStringMap,
      sinks,
      usage,
    });
  }

  // Pass 2: Cross-file export index & import resolution
  const exportIndex = buildModuleExportIndex(
    parsedRecords.map(r => ({
      file: r.file,
      source: r.source,
      ast: r.ast,
      aliasMap: r.aliasMap,
      destructuredMap: r.destructuredMap,
      detectedApis: r.usage.detectedApis,
      sinks: r.sinks,
    }))
  );

  const allDetectedApis = [];
  const allUnresolvedAccesses = [];
  const allExfiltrationRisks = [];
  const mergedContextHints = {
    tabsSensitiveRead: false,
    webRequestBlocking: false,
    clipboardRead: false,
    clipboardWrite: false,
    geolocation: false,
    storageUsed: false,
    activeTabUsed: false,
    declarativeNetRequestRules: Boolean(manifest.declarative_net_request?.rule_resources?.length),
  };
  const crossFileSummaries = [];

  for (const rec of parsedRecords) {
    const cross = rec.mightImportOrRequire
      ? resolveCrossFileBindings(rec.ast, rec.file, exportIndex, knownFileSet)
      : { importedAliases: new Map(), importedDestructured: new Map(), importedSensitiveHelpers: [], importedSinkHelpers: [] };
    let finalUsage = rec.usage;

    if (cross.importedAliases.size > 0 || cross.importedDestructured.size > 0) {
      const intraKeys = new Set(
        rec.usage.detectedApis.map(a => `${a.line}:${a.column}:${a.apiPath}`)
      );
      const mergedAlias = new Map([...cross.importedAliases, ...rec.aliasMap]);
      const mergedDestructured = new Map([...cross.importedDestructured, ...rec.destructuredMap]);
      finalUsage = extractApiUsage(rec.ast, rec.displayFile, mergedAlias, mergedDestructured, rec.constStringMap);

      for (const api of finalUsage.detectedApis) {
        const key = `${api.line}:${api.column}:${api.apiPath}`;
        if (!intraKeys.has(key)) {
          api.detectionMethod = 'cross-file-alias';
        }
      }
    }

    const isUnreferenced = reachableSet && !reachableSet.has(rec.file);
    for (const api of finalUsage.detectedApis) {
      if (isUnreferenced && api.confidence === 'high') {
        api.confidence = 'medium';
      }
    }

    if (finalUsage.contextHints) {
      for (const key of Object.keys(mergedContextHints)) {
        if (finalUsage.contextHints[key]) mergedContextHints[key] = true;
      }
    }

    const fileRisks = correlateExfiltration({
      filename: rec.displayFile,
      detectedApis: finalUsage.detectedApis,
      sinks: rec.sinks,
    });

    allDetectedApis.push(...finalUsage.detectedApis);
    allUnresolvedAccesses.push(...finalUsage.unresolvedAccesses);
    allExfiltrationRisks.push(...fileRisks);

    crossFileSummaries.push({
      file: rec.file,
      detectedApis: finalUsage.detectedApis,
      sinks: rec.sinks,
      importedSensitiveHelpers: cross.importedSensitiveHelpers,
      importedSinkHelpers: cross.importedSinkHelpers,
    });
  }

  // Correlate cross-file exfiltration paths
  const crossFileRisks = detectCrossFileExfiltration(crossFileSummaries);
  allExfiltrationRisks.push(...crossFileRisks);

  // Step 5: Classify findings & analyze host permissions + manifest attack surface
  const { findings, enrichedApis } = classifyFindings(
    declaredPermissions,
    allDetectedApis,
    allUnresolvedAccesses,
    allParseErrors,
    mergedContextHints
  );

  const { findings: hostScopeFindings, observedOrigins } = analyzeHostPermissions(hostPermissions, {
    urls: allHostUrls,
    hasDynamicUrls,
  });
  const manifestSurfaceFindings = analyzeManifestAttackSurface(manifest, hostPermissions);
  const hostFindings = [...hostScopeFindings, ...manifestSurfaceFindings];

  // Step 6: Compute 0-100 Security Profile & Risk Score
  const securityProfile = computeSecurityProfile({
    declaredPermissions,
    hostPermissions,
    findings,
    hostFindings,
    exfiltrationRisks: allExfiltrationRisks,
    injectionRisks: allInjectionRisks,
    parseErrors: allParseErrors,
    unresolvedAccesses: allUnresolvedAccesses,
  });

  const analysisCompleteness = allParseErrors.length === 0;
  const limitations = manifest.knownLimitations || [];

  return buildReport({
    fixtureId: resolvedId,
    declaredPermissions,
    hostPermissions,
    hostFindings,
    observedOrigins,
    entryPoints,
    unreferencedFiles,
    skippedVendorFiles,
    enrichedApis,
    findings,
    exfiltrationRisks: allExfiltrationRisks,
    injectionRisks: allInjectionRisks,
    securityProfile,
    packageFormat,
    storeMeta,
    parseErrors: allParseErrors,
    unresolvedAccesses: allUnresolvedAccesses,
    analysisCompleteness,
    limitations,
  });
}

/**
 * @param {string} fixtureDir  Absolute path to the fixture or unpacked extension directory.
 * @returns {object}  The deterministic analysis report object.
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

  const targetFiles =
    Array.isArray(manifest.files) && manifest.files.length > 0
      ? manifest.files
      : collectExtensionFiles(fixtureAbsDir);

  const files = [];
  const readErrors = [];

  for (const relPath of targetFiles) {
    const absPath = join(fixtureAbsDir, relPath);
    try {
      files.push({ name: relPath, content: readFileSync(absPath, 'utf8') });
    } catch (err) {
      readErrors.push({
        file: relPath,
        message: `Could not read file: ${err.message}`,
        line: null,
        column: null,
      });
    }
  }

  return analyzeExtensionPackage({
    manifest,
    files,
    readErrors,
    fixtureId: manifest.fixtureId || manifest.name || 'unknown',
  });
}
