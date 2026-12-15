/**
 * risk-scorer.js
 * Computes a deterministic 0-100 Security Risk Score, letter/grade profile,
 * category breakdown, and plain-English highlights for a PermAudit report.
 */

const HIGH_RISK_APIS = new Set([
  'cookies',
  'history',
  'webRequest',
  'webRequestBlocking',
  'proxy',
  'management',
  'browsingData',
  'privacy',
  'nativeMessaging',
  'debugger',
]);

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

function gradeFromScore(score) {
  if (score === 0) return { grade: 'Safe', riskLabel: 'SAFE' };
  if (score < 25) return { grade: 'Low', riskLabel: 'LOW RISK' };
  if (score < 50) return { grade: 'Moderate', riskLabel: 'MODERATE RISK' };
  if (score < 75) return { grade: 'High', riskLabel: 'HIGH RISK' };
  return { grade: 'Critical', riskLabel: 'CRITICAL' };
}

function categoryStatus(points) {
  if (points === 0) return 'clean';
  if (points < 15) return 'low';
  if (points < 30) return 'moderate';
  return 'high';
}

/**
 * Compute securityProfile from aggregated static analysis findings.
 * @param {object} input
 * @returns {object}
 */
export function computeSecurityProfile({
  declaredPermissions = [],
  hostPermissions = [],
  findings = [],
  hostFindings = [],
  exfiltrationRisks = [],
  injectionRisks = [],
  parseErrors = [],
  unresolvedAccesses = [],
}) {
  const highlights = [];

  // 1. Permissions Risk (max contribution: 35)
  let permPoints = 0;
  const unused = findings.filter(f => f.label === 'potentially-unused');
  const undeclared = findings.filter(f => f.label === 'detected-usage-not-declared');
  const uncertain = findings.filter(f => f.label === 'uncertain');
  const highRiskDeclared = declaredPermissions.filter(p => HIGH_RISK_APIS.has(p));

  if (undeclared.length > 0) {
    permPoints += Math.min(25, undeclared.length * 15);
    highlights.push(`${undeclared.length} permission(s) used in code without manifest declaration`);
  }
  if (unused.length > 0) {
    permPoints += Math.min(18, unused.length * 8);
    highlights.push(`${unused.length} declared permission(s) have no matching code usage`);
  }
  if (uncertain.length > 0 || parseErrors.length > 0 || unresolvedAccesses.length > 0) {
    permPoints += Math.min(12, Math.max(1, uncertain.length) * 6);
    highlights.push('Dynamic lookups or parse errors leave some permission checks uncertain');
  }
  if (highRiskDeclared.length > 0 && unused.length === 0 && undeclared.length === 0) {
    permPoints += Math.min(10, highRiskDeclared.length * 3);
  }
  permPoints = clamp(permPoints, 0, 35);

  // 2. Host Access Risk (max contribution: 25)
  let hostPoints = 0;
  const broadHosts = hostFindings.filter(h => h.type === 'broad-host');
  const broadContentScripts = hostFindings.filter(h => h.type === 'broad-content-script');
  const broadExternal = hostFindings.filter(h => h.type === 'broad-externally-connectable' || h.type === 'broad-web-accessible');
  const wildcardDomains = hostFindings.filter(h => h.type === 'wildcard-domain');

  if (broadHosts.length > 0) {
    hostPoints += 15;
    highlights.push(`Broad host permission declared (${broadHosts.map(h => h.declared).join(', ')})`);
  }
  if (broadContentScripts.length > 0) {
    hostPoints += 12;
    highlights.push(`Content script injects into broad websites (${broadContentScripts[0].declared})`);
  }
  if (broadExternal.length > 0) {
    hostPoints += 8;
  }
  if (wildcardDomains.length > 0) {
    hostPoints += Math.min(10, wildcardDomains.length * 5);
  }
  if (hostPoints === 0 && hostPermissions.some(h => h === '<all_urls>' || h === '*://*/*')) {
    hostPoints += 15;
  }
  hostPoints = clamp(hostPoints, 0, 25);

  // 3. Exfiltration Risk (max contribution: 40)
  let exfilPoints = 0;
  const crossFileExfil = exfiltrationRisks.filter(r => r.scope === 'cross-file');
  const intraFileExfil = exfiltrationRisks.filter(r => r.scope !== 'cross-file');

  if (intraFileExfil.length > 0) {
    exfilPoints += Math.min(40, 35 + (intraFileExfil.length - 1) * 5);
    highlights.unshift(`Sensitive API reads co-occur with network requests in ${intraFileExfil.length} script(s)`);
  }
  if (crossFileExfil.length > 0) {
    exfilPoints += Math.min(40, 38 + (crossFileExfil.length - 1) * 2);
    highlights.unshift(`Cross-file data flow links sensitive API access to outbound network calls`);
  }
  exfilPoints = clamp(exfilPoints, 0, 40);

  // 4. Toxic Injection Risk (max contribution: 35)
  let injectionPoints = 0;
  const criticalInj = injectionRisks.filter(r => r.severity === 'critical');
  const highInj = injectionRisks.filter(r => r.severity === 'high');
  const mediumInj = injectionRisks.filter(r => r.severity === 'medium');

  if (criticalInj.length > 0) {
    injectionPoints += Math.min(35, criticalInj.length * 25);
    highlights.unshift(`${criticalInj.length} critical code/remote-script injection risk(s) detected (${criticalInj[0].sink})`);
  }
  if (highInj.length > 0) {
    injectionPoints += Math.min(20, highInj.length * 10);
    if (criticalInj.length === 0) {
      highlights.push(`${highInj.length} DOM/timer injection sink(s) detected (${highInj[0].sink})`);
    }
  }
  if (mediumInj.length > 0) {
    injectionPoints += Math.min(10, mediumInj.length * 4);
  }
  injectionPoints = clamp(injectionPoints, 0, 35);

  const totalScore = clamp(permPoints + hostPoints + exfilPoints + injectionPoints, 0, 100);
  const { grade, riskLabel } = gradeFromScore(totalScore);

  let summary = 'No permission bloat, injection sinks, or exfiltration indicators found.';
  if (totalScore >= 75) {
    summary = 'Critical risks detected: likely sensitive data exfiltration or dangerous code injection.';
  } else if (totalScore >= 50) {
    summary = 'High risk profile: review broad permissions, outbound network flows, and injection sinks carefully.';
  } else if (totalScore >= 25) {
    summary = 'Moderate risk profile: some over-privileged access, host scope, or unsafe patterns should be tightened.';
  } else if (totalScore > 0) {
    summary = 'Low risk profile: minor permission, host, or code hardening improvements recommended.';
  }

  return {
    score: totalScore,
    grade,
    riskLabel,
    summary,
    categories: {
      permissions: {
        score: clamp(Math.round((permPoints / 35) * 100), 0, 100),
        points: permPoints,
        maxPoints: 35,
        status: categoryStatus(permPoints),
      },
      hostAccess: {
        score: clamp(Math.round((hostPoints / 25) * 100), 0, 100),
        points: hostPoints,
        maxPoints: 25,
        status: categoryStatus(hostPoints),
      },
      exfiltration: {
        score: clamp(Math.round((exfilPoints / 40) * 100), 0, 100),
        points: exfilPoints,
        maxPoints: 40,
        status: categoryStatus(exfilPoints),
      },
      injection: {
        score: clamp(Math.round((injectionPoints / 35) * 100), 0, 100),
        points: injectionPoints,
        maxPoints: 35,
        status: categoryStatus(injectionPoints),
      },
    },
    highlights: [...new Set(highlights)].slice(0, 5),
  };
}
