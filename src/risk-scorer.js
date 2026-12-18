/**
 * risk-scorer.js
 * Threat-driven 0-100 Security Risk Scorer for PermAudit.
 * Scores are strictly driven by real security threat severity (Critical, Mid-Critical, Risky)
 * rather than inflating scores from normal/supported API calls.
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
  'userScripts',
]);

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

function gradeFromScore(score) {
  if (score === 0) return { grade: 'Safe', riskLabel: 'SAFE' };
  if (score < 25) return { grade: 'Low', riskLabel: 'LOW RISK' };
  if (score < 50) return { grade: 'Risky', riskLabel: 'RISKY' };
  if (score < 75) return { grade: 'Mid-Critical', riskLabel: 'MID-CRITICAL' };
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
 * Compute threat-prioritized securityProfile from static analysis findings.
 * Normal supported API calls add 0 threat points.
 *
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
  const threats = []; // Prioritized threat items: critical -> mid-critical -> risky

  // 1. Permission Threat Hygiene (Normal supported APIs = 0 points)
  const unused = findings.filter(f => f.label === 'potentially-unused');
  const undeclared = findings.filter(f => f.label === 'detected-usage-not-declared');
  const uncertain = findings.filter(f => f.label === 'uncertain');
  let permPoints = 0;
  let permTag = 'Clean';

  if (undeclared.length > 0) {
    const highRiskUndec = undeclared.filter(u => HIGH_RISK_APIS.has(u.permission));
    const pts = highRiskUndec.length > 0
      ? clamp(35 + (undeclared.length - 1) * 15, 0, 55)
      : clamp(20 + (undeclared.length - 1) * 10, 0, 40);
    permPoints += pts;
    permTag = `${undeclared.length} Undeclared`;
    highlights.push(`${undeclared.length} permission(s) used in code without manifest declaration`);
    threats.push({
      level: highRiskUndec.length > 0 ? 'mid-critical' : 'risky',
      category: 'Permission',
      title: `Undeclared permission usage (${undeclared.map(u => u.permission).join(', ')})`,
      detail: undeclared[0].description,
    });
  }
  if (unused.length > 0) {
    // Minor advisory bloat only — never pushes a clean extension into High/Critical
    permPoints += clamp(unused.length * 4, 0, 12);
    if (permTag === 'Clean') permTag = `${unused.length} Unused`;
    highlights.push(`${unused.length} declared permission(s) appear unused (cleanup suggested)`);
  }
  if (uncertain.length > 0 || parseErrors.length > 0 || unresolvedAccesses.length > 0) {
    permPoints += 8;
    if (permTag === 'Clean') permTag = 'Uncertain';
    highlights.push('Dynamic property access or parse error prevented checking some calls');
  }
  permPoints = clamp(permPoints, 0, 55);
  const permPct = clamp(Math.round((permPoints / 55) * 100), 0, 100);

  // 2. Host & Attack Surface Threat Scope (up to 35 points)
  const broadHosts = hostFindings.filter(h => h.type === 'broad-host');
  const broadCs = hostFindings.filter(h => h.type === 'broad-content-script');
  const broadExt = hostFindings.filter(h => h.type === 'broad-externally-connectable' || h.type === 'broad-web-accessible');
  const wildcards = hostFindings.filter(h => h.type === 'wildcard-domain');
  const primaryBroad = broadHosts.length + broadCs.length;
  const secondaryBroad = broadExt.length + wildcards.length;

  let hostPoints = 0;
  let hostTag = 'Clean';
  if (primaryBroad > 0 || secondaryBroad > 0) {
    hostPoints = clamp(primaryBroad * 22 + secondaryBroad * 10, 0, 35);
    hostTag = primaryBroad > 0 ? 'All Sites' : 'Broad Wildcard';
    if (broadHosts.length > 0) {
      const msg = `Broad host access (${broadHosts.map(h => h.declared).join(', ')})`;
      highlights.push(msg);
      threats.push({ level: 'risky', category: 'Host Scope', title: msg, detail: broadHosts[0].description });
    }
    if (broadCs.length > 0) {
      const msg = `Content script runs across broad websites (${broadCs[0].declared})`;
      highlights.push(msg);
      threats.push({ level: 'risky', category: 'Host Scope', title: msg, detail: broadCs[0].description });
    }
    if (broadExt.length > 0) {
      threats.push({ level: 'risky', category: 'Surface', title: `Broad website messaging (${broadExt[0].declared})`, detail: broadExt[0].description });
    }
  } else if (hostPermissions.some(h => h === '<all_urls>' || h === '*://*/*')) {
    hostPoints = 22;
    hostTag = 'All Sites';
    threats.push({ level: 'risky', category: 'Host Scope', title: 'Extension requests access to all websites', detail: 'Broad wildcard host pattern declared.' });
  }
  const hostPct = clamp(Math.round((hostPoints / 35) * 100), 0, 100);

  // 3. Data Exfiltration Threat Level (up to 90 points; storage-only stays low/caution)
  const crossExfil = exfiltrationRisks.filter(r => r.scope === 'cross-file' && r.severity !== 'medium');
  const highExfil = exfiltrationRisks.filter(r => r.scope !== 'cross-file' && r.severity !== 'medium');
  const medExfil = exfiltrationRisks.filter(r => r.severity === 'medium');
  let exfilPoints = 0;
  let exfilTag = 'None';

  if (crossExfil.length > 0) {
    exfilPoints = clamp(75 + (crossExfil.length - 1) * 5, 0, 90);
    exfilTag = 'Cross-File Leak';
    highlights.unshift('Cross-file data flow links sensitive user data to an outbound network request');
    for (const r of crossExfil) {
      threats.unshift({
        level: 'critical',
        category: 'Data Leak',
        title: `Cross-file exfiltration risk (${r.file})`,
        detail: r.description,
      });
    }
  } else if (highExfil.length > 0) {
    exfilPoints = clamp(60 + (highExfil.length - 1) * 8, 0, 80);
    exfilTag = `${highExfil.length} Leak Threat`;
    highlights.unshift(`Sensitive user data access co-occurs with outbound network requests in ${highExfil.length} script(s)`);
    for (const r of highExfil) {
      threats.push({
        level: 'mid-critical',
        category: 'Data Leak',
        title: `Sensitive data & network sink (${r.file})`,
        detail: r.description,
      });
    }
  } else if (medExfil.length > 0) {
    // Storage + fetch alone is common for extension sync; treat as low caution rather than High threat
    exfilPoints = 15;
    exfilTag = 'Storage + Net';
    highlights.push('Extension storage access co-occurs with network requests (advisory)');
  }
  const exfilPct = clamp(Math.round((exfilPoints / 80) * 100), 0, 100);

  // 4. Toxic Code & Dynamic Injection Threat Level (static HTML templates already ignored)
  const critInj = injectionRisks.filter(r => r.severity === 'critical');
  const highInj = injectionRisks.filter(r => r.severity === 'high');
  const medInj = injectionRisks.filter(r => r.severity === 'medium');
  let injPoints = 0;
  let injTag = 'None';

  if (critInj.length > 0) {
    injPoints += clamp(75 + (critInj.length - 1) * 10, 0, 90);
    injTag = `${critInj.length} Critical Sink`;
    highlights.unshift(`${critInj.length} critical code/remote-script injection risk(s) (${critInj[0].sink})`);
    for (const inj of critInj) {
      threats.unshift({
        level: 'critical',
        category: 'Injection',
        title: `${inj.sink} (${inj.file} L${inj.line})`,
        detail: inj.description,
      });
    }
  }
  if (highInj.length > 0) {
    injPoints += clamp(26 + (highInj.length - 1) * 10, 0, 50);
    if (injTag === 'None') injTag = `${highInj.length} Dynamic XSS`;
    if (critInj.length === 0) {
      highlights.push(`${highInj.length} dynamic HTML/timer injection sink(s) detected (${highInj[0].sink})`);
    }
    for (const inj of highInj) {
      threats.push({
        level: 'risky',
        category: 'Injection',
        title: `Dynamic ${inj.sink} (${inj.file} L${inj.line})`,
        detail: inj.description,
      });
    }
  }
  if (medInj.length > 0) {
    injPoints += clamp(medInj.length * 4, 0, 10);
    if (injTag === 'None') injTag = `${medInj.length} Notice`;
  }
  injPoints = clamp(injPoints, 0, 90);
  const injPct = clamp(Math.round((injPoints / 90) * 100), 0, 100);

  const totalScore = clamp(permPoints + hostPoints + exfilPoints + injPoints, 0, 100);
  const { grade, riskLabel } = gradeFromScore(totalScore);

  const priorityOrder = { critical: 0, 'mid-critical': 1, risky: 2 };
  threats.sort((a, b) => (priorityOrder[a.level] ?? 9) - (priorityOrder[b.level] ?? 9));

  let summary = 'Safe: no critical, mid-critical, or risky threats found.';
  if (totalScore >= 75) {
    summary = 'Critical threat: active code execution, cross-file data leak, or remote script loading detected.';
  } else if (totalScore >= 50) {
    summary = 'Mid-critical threat: sensitive data leak channel or high-risk undeclared permission detected.';
  } else if (totalScore >= 25) {
    summary = 'Risky patterns found: broad site permissions or dynamic DOM injection sinks need review.';
  } else if (totalScore > 0) {
    summary = 'Low advisory score: minor permission cleanup or routine storage+network caution only.';
  }

  return {
    score: totalScore,
    grade,
    riskLabel,
    summary,
    prioritizedThreats: threats.slice(0, 12),
    categories: {
      permissions: {
        score: permPct,
        points: permPoints,
        maxPoints: 55,
        status: categoryStatus(permPct),
        tag: permTag,
      },
      hostAccess: {
        score: hostPct,
        points: hostPoints,
        maxPoints: 35,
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
        maxPoints: 90,
        status: categoryStatus(injPct),
        tag: injTag,
      },
    },
    highlights: [...new Set(highlights)].slice(0, 5),
  };
}
