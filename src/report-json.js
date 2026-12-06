/**
 * report-json.js
 * Assembles the final deterministic JSON report per PRD §9.
 * Timestamps are excluded to ensure determinism across runs.
 */

const PROTOTYPE_VERSION = '0.1.0';

/**
 * @param {object} params
 * @param {string}   params.fixtureId
 * @param {string[]} params.declaredPermissions
 * @param {object[]} params.enrichedApis          All detected APIs with mapping info
 * @param {object[]} params.findings
 * @param {object[]} params.parseErrors
 * @param {object[]} params.unresolvedAccesses
 * @param {object[]} [params.exfiltrationRisks]   Potential exfiltration risks detected
 * @param {boolean}  params.analysisCompleteness  false if any parse error occurred
 * @param {string[]} params.limitations           Known caveats for this run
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
  enrichedApis,
  findings,
  parseErrors,
  unresolvedAccesses,
  exfiltrationRisks = [],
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

  return {
    prototypeVersion: PROTOTYPE_VERSION,
    fixtureId,
    declaredPermissions: [...declaredPermissions].sort(),
    hostPermissions: [...hostPermissions].sort(),
    observedOrigins,
    hostFindings,
    entryPoints,
    unreferencedFiles,
    detectedApis,
    findings,
    exfiltrationRisks,
    parseErrors,
    unresolvedAccesses,
    analysisCompleteness,
    limitations: [
      ...limitations,
      'Results describe static evidence only and do not prove runtime behavior or actual necessity.',
      'Cross-file alias resolution is not implemented.',
      'Exfiltration risk detection checks for intra-file co-occurrence of sensitive reads and network sinks.',
    ],
  };
}

/**
 * Serialize a report to a stable JSON string.
 * Arrays are already sorted/deterministic by the pipeline; this just formats output.
 */
export function serializeReport(report) {
  return JSON.stringify(report, null, 2);
}
