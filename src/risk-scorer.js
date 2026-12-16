/**
 * risk-scorer.js
 * Computes a threat-aligned 0-100 Security Risk Score, human-readable grade,
 * clean category status chips, and plain-English highlights for a PermAudit report.
 */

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

function categoryStatus(pct) {
  if (pct === 0) return 'clean';
  if (pct < 30) return 'low';
  if (pct < 60) return 'moderate';
  if (pct < 85) return 'high';
  return 'critical';
}

/**
 * Compute securityProfile from aggregated static analysis findings.
 * @param {object} input
 * @returns {object}
 */
export function computeSecurityProfile({
  hostPermissions = [],
  findings = [],
  hostFindings = [],
  exfiltrationRisks = [],
  injectionRisks = [],
  parseErrors = [],
  unresolvedAccesses = [],
}) {
  const highlights = [];

  // 1. Permissions Hygiene (0-100 category severity, up to 45 total risk contribution)
  const unused = findings.filter(f => f.label === 'potentially-unused');
  const undeclared = findings.filter(f => f.label === 'detected-usage-not-declared');
  const uncertain = findings.filter(f => f.label === 'uncertain');
  let permPoints = 0;
  let permTag = 'Clean';

  if (undeclared.length > 0) {
    permPoints += clamp(25 + (undeclared.length - 1) * 15, 0, 45);
    permTag = `${undeclared.length} Undeclared`;
    highlights.push(`${undeclared.length} permission(s) used in code without manifest declaration`);
  }
  if (unused.length > 0) {
    permPoints += clamp(unused.length * 10, 0, 25);
    if (permTag === 'Clean') permTag = `${unused.length} Unused`;
    highlights.push(`${unused.length} declared permission(s) have no matching code usage`);
  }
  if (uncertain.length > 0 || parseErrors.length > 0 || unresolvedAccesses.length > 0) {
    permPoints += 15;
    if (permTag === 'Clean') permTag = 'Uncertain';
    highlights.push('Dynamic property access or parse errors leave some checks incomplete');
  }
  permPoints = clamp(permPoints, 0, 45);
  const permPct = clamp(Math.round((permPoints / 45) * 100), 0, 100);

  // 2. Host & Attack Surface Scope (up to 30 total risk contribution)
  const broadHosts = hostFindings.filter(h => h.type === 'broad-host');
  const broadCs = hostFindings.filter(h => h.type === 'broad-content-script');
  const broadExt = hostFindings.filter(h => h.type === 'broad-externally-connectable' || h.type === 'broad-web-accessible');
  const wildcards = hostFindings.filter(h => h.type === 'wildcard-domain');
  const broadCount = broadHosts.length + broadCs.length + broadExt.length + wildcards.length;

  let hostPoints = 0;
  let hostTag = 'Clean';
  if (broadCount > 0) {
    hostPoints = clamp(18 + (broadCount - 1) * 10, 0, 30);
    hostTag = broadCs.length > 0 || broadHosts.length > 0 ? 'All Sites' : 'Broad Wildcard';
    if (broadHosts.length > 0) {
      highlights.push(`Broad host permission declared (${broadHosts.map(h => h.declared).join(', ')})`);
    }
    if (broadCs.length > 0) {
      highlights.push(`Content script runs on broad match pattern (${broadCs[0].declared})`);
    }
  } else if (hostPermissions.some(h => h === '<all_urls>' || h === '*://*/*')) {
    hostPoints = 18;
    hostTag = 'All Sites';
  }
  const hostPct = clamp(Math.round((hostPoints / 30) * 100), 0, 100);

  // 3. Data Exfiltration Risk (up to 90 total risk contribution)
  const crossExfil = exfiltrationRisks.filter(r => r.scope === 'cross-file');
  const intraExfil = exfiltrationRisks.filter(r => r.scope !== 'cross-file');
  let exfilPoints = 0;
  let exfilTag = 'None';

  if (crossExfil.length > 0) {
    exfilPoints = clamp(75 + (crossExfil.length - 1) * 5, 0, 90);
    exfilTag = 'Cross-File Leak';
    highlights.unshift('Cross-file data flow links sensitive API reads to an outbound network sink');
  } else if (intraExfil.length > 0) {
    exfilPoints = clamp(65 + (intraExfil.length - 1) * 5, 0, 80);
    exfilTag = `${intraExfil.length} Leak Risk`;
    highlights.unshift(`Sensitive API access co-occurs with outbound network requests in ${intraExfil.length} script(s)`);
  }
  const exfilPct = clamp(Math.round((exfilPoints / 80) * 100), 0, 100);

  // 4. Toxic Code & HTML Injection Risk (up to 85 total risk contribution)
  const critInj = injectionRisks.filter(r => r.severity === 'critical');
  const highInj = injectionRisks.filter(r => r.severity === 'high');
  const medInj = injectionRisks.filter(r => r.severity === 'medium');
  let injPoints = 0;
  let injTag = 'None';

  if (critInj.length > 0) {
    injPoints += clamp(60 + (critInj.length - 1) * 10, 0, 85);
    injTag = `${critInj.length} Critical Sink`;
    highlights.unshift(`${critInj.length} critical code/remote-script injection risk(s) found (${critInj[0].sink})`);
  }
  if (highInj.length > 0) {
    injPoints += clamp(highInj.length * 22, 0, 45);
    if (injTag === 'None') injTag = `${highInj.length} XSS Sink`;
    if (critInj.length === 0) {
      highlights.push(`${highInj.length} DOM/timer injection sink(s) detected (${highInj[0].sink})`);
    }
  }
  if (medInj.length > 0) {
    injPoints += clamp(medInj.length * 8, 0, 20);
    if (injTag === 'None') injTag = `${medInj.length} Caution`;
  }
  injPoints = clamp(injPoints, 0, 85);
  const injPct = clamp(Math.round((injPoints / 85) * 100), 0, 100);

  const totalScore = clamp(permPoints + hostPoints + exfilPoints + injPoints, 0, 100);
  const { grade, riskLabel } = gradeFromScore(totalScore);

  let summary = 'Clean audit: no permission bloat, toxic injection sinks, or exfiltration indicators found.';
  if (totalScore >= 75) {
    summary = 'Critical risk: multiple severe issues such as sensitive data exfiltration and code injection detected.';
  } else if (totalScore >= 50) {
    summary = 'High risk: sensitive data leak patterns or dangerous code injection sinks detected.';
  } else if (totalScore >= 25) {
    summary = 'Moderate risk: undeclared permissions, broad site access, or DOM injection sinks should be tightened.';
  } else if (totalScore > 0) {
    summary = 'Low risk: minor unused permissions or hardening improvements recommended.';
  }

  return {
    score: totalScore,
    grade,
    riskLabel,
    summary,
    categories: {
      permissions: {
        score: permPct,
        points: permPoints,
        maxPoints: 45,
        status: categoryStatus(permPct),
        tag: permTag,
      },
      hostAccess: {
        score: hostPct,
        points: hostPoints,
        maxPoints: 30,
        status: categoryStatus(hostPct),
        tag: hostTag,
      },
      exfiltration: {
        score: exfilPct,
        points: exfilPoints,
        maxPoints: 80,
        status: categoryStatus(exfilPct),
        tag: exfilTag,
      },
      injection: {
        score: injPct,
        points: injPoints,
        maxPoints: 85,
        status: categoryStatus(injPct),
        tag: injTag,
      },
    },
    highlights: [...new Set(highlights)].slice(0, 5),
  };
}
