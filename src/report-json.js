/**
 * report-json.js
 * Assembles the final deterministic JSON report per PRD §9.
 * Timestamps are excluded to ensure determinism across runs.
 */

const PROTOTYPE_VERSION = '1.2.0';

/**
 * @param {object} params
 * @returns {object}  The JSON-serializable report object.
 */
export function buildReport({
  fixtureId,
  declaredPermissions,
  hostPermissions = [],
  hostFindings = [],
  observedOrigins = [],
  entryPoints = [],
  unreferencedFiles = [],
  skippedVendorFiles = [],
  enrichedApis,
  findings,
  parseErrors,
  unresolvedAccesses,
  exfiltrationRisks = [],
  injectionRisks = [],
  securityProfile = null,
  packageFormat = null,
  storeMeta = null,
  analysisCompleteness,
  limitations,
}) {
  // Build detectedApis array from enrichedApis, including only the fields from §9
  const detectedApis = enrichedApis.map((api) => ({
    file: api.file,
    line: api.line,
    column: api.column,
    apiPath: api.apiPath,
    requiredPermission: api.requiredPermission !== undefined ? api.requiredPermission : null,
    detectionMethod: api.detectionMethod,
    confidence: api.confidence,
  }));

  const defaultLimitations = [
    ...limitations,
    'Results describe static evidence only and do not prove runtime behavior or actual necessity.',
    'Cross-file analysis covers static ES module/CommonJS imports and runtime messaging; computed dynamic imports remain flagged.',
  ];

  return {
    version: PROTOTYPE_VERSION,
    prototypeVersion: PROTOTYPE_VERSION,
    fixtureId,
    packageFormat,
    storeMeta,
    declaredPermissions: [...declaredPermissions].sort(),
    hostPermissions: [...hostPermissions].sort(),
    observedOrigins,
    hostFindings,
    entryPoints,
    unreferencedFiles,
    skippedVendorFiles,
    detectedApis,
    findings,
    exfiltrationRisks,
    injectionRisks,
    securityProfile,
    parseErrors,
    unresolvedAccesses,
    analysisCompleteness,
    limitations: defaultLimitations,
  };
}

/**
 * Serialize a report to a stable JSON string.
 * Arrays are already sorted/deterministic by the pipeline; this just formats output.
 */
export function serializeReport(report) {
  return JSON.stringify(report, null, 2);
}
