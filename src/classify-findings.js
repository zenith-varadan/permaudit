/**
 * classify-findings.js
 * Compares declared permissions with detected API requirements and produces
 * cautious finding labels per the PRD finding model (§9).
 *
 * Finding labels:
 *   supported-by-detected-usage    - declared permission has mapped API evidence
 *   detected-usage-not-declared    - mapped API requires a permission not in manifest
 *   potentially-unused             - declared permission has no detected evidence
 *                                   (ONLY when no parse errors or unresolved accesses
 *                                    prevent a reliable conclusion for that permission)
 *   uncertain                      - parse errors or unresolved accesses prevent conclusion
 *   unmapped-api                   - API detected but not covered by permission map
 *
 * Caution rules:
 *   - Never label a permission "definitely unused."
 *   - If any parse error exists, the overall completeness is reduced.
 *   - If unresolved accesses exist, permissions that could plausibly be referenced
 *     dynamically are labeled "uncertain" rather than "potentially-unused."
 */

import { lookupPermission } from './permission-map.js';

const INDETERMINATE_STATIC_PERMISSIONS = new Set(['unlimitedStorage', 'background']);

/**
 * @param {string[]}  declaredPermissions  From manifest.json (API permissions).
 * @param {object[]}  detectedApis         From extractApiUsage().
 * @param {object[]}  unresolvedAccesses   From extractApiUsage().
 * @param {object[]}  parseErrors          From parseSource() failures.
 * @param {object}    [contextHints]       Optional contextual flags from extractApiUsage().
 * @returns {{ findings: object[], enrichedApis: object[] }}
 */
export function classifyFindings(
  declaredPermissions,
  detectedApis,
  unresolvedAccesses,
  parseErrors,
  contextHints = null
) {
  const hasParseErrors = parseErrors.length > 0;
  const hasUnresolved = unresolvedAccesses.length > 0;

  // Enrich each detected API with permission mapping result
  const enrichedApis = detectedApis.map((api) => {
    const mapping = lookupPermission(api.apiPath);
    return {
      ...api,
      requiredPermission: mapping.requiredPermission,
      mapped: mapping.mapped,
      mappingRule: mapping.rule,
      mappingLimitation: mapping.limitation,
    };
  });

  // Collect unique permissions that have detected evidence
  const detectedPermissions = new Map(); // permission → [enrichedApi, ...]
  const unmappedApis = [];

  for (const api of enrichedApis) {
    if (!api.mapped) {
      unmappedApis.push(api);
      continue;
    }
    if (api.requiredPermission === null) {
      continue;
    }
    if (!detectedPermissions.has(api.requiredPermission)) {
      detectedPermissions.set(api.requiredPermission, []);
    }
    detectedPermissions.get(api.requiredPermission).push(api);
  }

  // Apply contextual evidence when contextHints is supplied
  const contextualSupported = new Map(); // permission -> reason string
  if (contextHints) {
    if (contextHints.tabsSensitiveRead) {
      contextualSupported.set(
        'tabs',
        "Contextual usage detected: code reads sensitive tab properties (url/title/favIconUrl) or captures visible tab."
      );
    }
    if (contextHints.webRequestBlocking) {
      contextualSupported.set(
        'webRequestBlocking',
        "Contextual usage detected: webRequest listener specifies 'blocking' in extraInfoSpec."
      );
    }
    if (contextHints.clipboardRead) {
      contextualSupported.set('clipboardRead', 'Contextual usage detected: clipboard read API or execCommand("paste").');
    }
    if (contextHints.clipboardWrite) {
      contextualSupported.set('clipboardWrite', 'Contextual usage detected: clipboard write API or execCommand("copy"/"cut").');
    }
    if (contextHints.geolocation) {
      contextualSupported.set('geolocation', 'Contextual usage detected: navigator.geolocation usage found.');
    }
    if (contextHints.storageUsed) {
      contextualSupported.set('storage', 'Contextual usage detected: browser.storage.* calls support declared storage permission.');
    }
    if (contextHints.activeTabUsed) {
      contextualSupported.set('activeTab', 'Contextual usage detected: active-tab scripting, capture, or query APIs align with activeTab permission.');
    }
    if (contextHints.declarativeNetRequestRules) {
      contextualSupported.set('declarativeNetRequest', 'Manifest declares static declarative_net_request rule_resources.');
      contextualSupported.set('declarativeNetRequestWithHostAccess', 'Manifest declares static declarative_net_request rule_resources.');
      contextualSupported.set('declarativeNetRequestFeedback', 'Manifest declares static declarative_net_request rule_resources.');
    }
  }

  const findings = [];

  // 1. For each declared permission: check for evidence
  for (const perm of declaredPermissions) {
    if (INDETERMINATE_STATIC_PERMISSIONS.has(perm)) {
      findings.push({
        permission: perm,
        label: 'info',
        description: `Permission '${perm}' controls runtime browser behavior and cannot be verified statically.`,
        evidence: [],
      });
    } else if (detectedPermissions.has(perm)) {
      findings.push({
        permission: perm,
        label: 'supported-by-detected-usage',
        description: `Declared permission '${perm}' has detected API usage evidence in the analyzed files.`,
        evidence: detectedPermissions.get(perm).map(evidenceSummary),
      });
    } else if (contextualSupported.has(perm)) {
      findings.push({
        permission: perm,
        label: 'supported-by-detected-usage',
        description: contextualSupported.get(perm),
        evidence: enrichedApis
          .filter(a => a.namespacePath?.endsWith(`.${perm}`) || a.namespacePath?.endsWith('.webRequest') || (perm === 'activeTab' && (a.namespacePath?.endsWith('.scripting') || a.namespacePath?.endsWith('.tabs'))))
          .slice(0, 5)
          .map(evidenceSummary),
      });
    } else if (hasParseErrors || hasUnresolved) {
      findings.push({
        permission: perm,
        label: 'uncertain',
        description:
          `Cannot reliably assess permission '${perm}': ` +
          (hasParseErrors ? 'parse error(s) limit analysis completeness; ' : '') +
          (hasUnresolved ? 'unresolved dynamic access(es) may reference this permission.' : ''),
        evidence: [],
      });
    } else {
      const extraTabsNote =
        perm === 'tabs' && enrichedApis.some(a => a.namespacePath?.endsWith('.tabs'))
          ? ' Basic browser.tabs calls (e.g. create/sendMessage/query without url/title) do not require the tabs permission.'
          : '';
      findings.push({
        permission: perm,
        label: 'potentially-unused',
        description:
          `No detected API usage for permission '${perm}' in the analyzed files. ` +
          `This does not prove the permission is unnecessary — only that no supporting ` +
          `reference was found in the supplied files.${extraTabsNote}`,
        evidence: [],
      });
    }
  }

  // 2. For each detected permission not in declared list
  for (const [perm, apis] of detectedPermissions) {
    if (!declaredPermissions.includes(perm)) {
      findings.push({
        permission: perm,
        label: 'detected-usage-not-declared',
        description:
          `API usage requiring permission '${perm}' was detected but '${perm}' is not in the declared permissions.`,
        evidence: apis.map(evidenceSummary),
      });
    }
  }

  // Contextual undeclared permissions (e.g. webRequestBlocking used without declaring it)
  // Note: storage, activeTab, and declarativeNetRequestWithHostAccess are only asserted when declared above.
  const ONLY_WHEN_DECLARED = new Set([
    'storage',
    'activeTab',
    'declarativeNetRequest',
    'declarativeNetRequestWithHostAccess',
    'declarativeNetRequestFeedback',
  ]);
  for (const [perm, reason] of contextualSupported) {
    if (ONLY_WHEN_DECLARED.has(perm)) continue;
    if (!declaredPermissions.includes(perm) && !detectedPermissions.has(perm)) {
      findings.push({
        permission: perm,
        label: 'detected-usage-not-declared',
        description: `${reason} Permission '${perm}' is not declared in the manifest.`,
        evidence: [],
      });
    }
  }

  // 3. Unmapped APIs
  for (const api of unmappedApis) {
    findings.push({
      permission: null,
      label: 'unmapped-api',
      description: `API path '${api.apiPath}' was detected but is not covered by the permission map.`,
      evidence: [evidenceSummary(api)],
    });
  }

  return { findings, enrichedApis };
}

function evidenceSummary(api) {
  return {
    file: api.file,
    line: api.line,
    column: api.column,
    apiPath: api.apiPath,
    detectionMethod: api.detectionMethod,
    confidence: api.confidence,
  };
}
