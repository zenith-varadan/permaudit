/**
 * generate-html-report.js
 * Generates a clean, modern, print-ready HTML security audit report.
 * Works 100% offline with zero external requests or inline scripts.
 */

import { computeSecurityProfile } from './risk-scorer.js';

function scoreColorVar(score) {
  if (score >= 75) return 'var(--danger)';
  if (score >= 50) return '#fb923c';
  if (score >= 25) return 'var(--warning)';
  if (score > 0) return 'var(--info)';
  return 'var(--success)';
}

function statusColorVar(status) {
  if (status === 'critical' || status === 'high') return 'var(--danger)';
  if (status === 'moderate' || status === 'low') return 'var(--warning)';
  return 'var(--success)';
}

function severityBadgeClass(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'badge-danger';
  if (s === 'medium') return 'badge-warning';
  return 'badge-info';
}

const HIGH_RISK_OR_SENSITIVE_PERMS = new Set([
  'cookies', 'history', 'webRequest', 'webRequestBlocking', 'proxy',
  'management', 'browsingData', 'privacy', 'nativeMessaging', 'debugger',
  'userScripts', 'bookmarks', 'topSites', 'identity',
]);

function sortFindingsByThreat(findings) {
  const order = {
    'detected-usage-not-declared': 0,
    'potentially-unused': 1,
    uncertain: 2,
    'supported-by-detected-usage': 3,
    info: 4,
    'unmapped-api': 5,
  };
  return [...findings].sort((a, b) => (order[a.label] ?? 9) - (order[b.label] ?? 9));
}

function isRiskyApiCall(api, undeclaredSet) {
  if (!api) return false;
  if (api.requiredPermission && undeclaredSet.has(api.requiredPermission)) return true;
  if (api.requiredPermission && HIGH_RISK_OR_SENSITIVE_PERMS.has(api.requiredPermission)) return true;
  if (api.confidence && api.confidence !== 'high') return true;
  return false;
}

export function generateHtmlReport(report) {
  const profile =
    report.securityProfile ||
    computeSecurityProfile({
      hostPermissions: report.hostPermissions || [],
      findings: report.findings || [],
      hostFindings: report.hostFindings || [],
      exfiltrationRisks: report.exfiltrationRisks || [],
      injectionRisks: report.injectionRisks || [],
      parseErrors: report.parseErrors || [],
      unresolvedAccesses: report.unresolvedAccesses || [],
    });

  const exfiltrationRisks = (report.exfiltrationRisks || []).filter(r => r.severity !== 'medium');
  const storageNetCautions = (report.exfiltrationRisks || []).filter(r => r.severity === 'medium');
  const allInjectionRisks = report.injectionRisks || [];
  const injectionRisks = allInjectionRisks.filter(r => r.severity === 'critical' || r.severity === 'high');
  const minorInjectionCount = allInjectionRisks.length - injectionRisks.length;
  const hostFindings = report.hostFindings || [];
  const parseErrors = report.parseErrors || [];
  const unresolvedAccesses = report.unresolvedAccesses || [];
  const detectedApis = report.detectedApis || [];
  const findings = sortFindingsByThreat(report.findings || []);
  const skippedVendors = report.skippedVendorFiles || [];
  const undeclaredSet = new Set(findings.filter(f => f.label === 'detected-usage-not-declared').map(f => f.permission));
  const riskyApis = detectedApis.filter(a => isRiskyApiCall(a, undeclaredSet));
  const omittedNormalCount = Math.max(0, detectedApis.length - riskyApis.length);

  const hasExfiltration = exfiltrationRisks.length > 0;
  const hasCriticalInjection = injectionRisks.some(r => r.severity === 'critical');
  const hasInjection = injectionRisks.length > 0;
  const hasParseErrors = parseErrors.length > 0;
  const hasUnresolved = unresolvedAccesses.length > 0;

  let statusBadge = `<span class="badge badge-success">ALL PERMISSIONS SUPPORTED</span>`;
  let statusBannerClass = 'status-safe';

  if (hasExfiltration) {
    statusBadge = `<span class="badge badge-danger">CRITICAL: POTENTIAL DATA EXFILTRATION DETECTED</span>`;
    statusBannerClass = 'status-danger';
  } else if (hasCriticalInjection) {
    statusBadge = `<span class="badge badge-danger">CRITICAL: TOXIC CODE INJECTION RISK</span>`;
    statusBannerClass = 'status-danger';
  } else if (hasParseErrors || hasUnresolved) {
    statusBadge = `<span class="badge badge-warning">AUDIT INCOMPLETE / DYNAMIC UNRESOLVED</span>`;
    statusBannerClass = 'status-warning';
  } else {
    const hasUnused = findings.some(f => f.label === 'potentially-unused');
    const hasUndeclared = findings.some(f => f.label === 'detected-usage-not-declared');
    if (hasUndeclared) {
      statusBadge = `<span class="badge badge-danger">UNDECLARED PERMISSION USAGE</span>`;
      statusBannerClass = 'status-danger';
    } else if (hasInjection) {
      statusBadge = `<span class="badge badge-warning">CODE INJECTION SINKS DETECTED</span>`;
      statusBannerClass = 'status-warning';
    } else if (hasUnused) {
      statusBadge = `<span class="badge badge-warning">UNUSED PERMISSIONS DETECTED</span>`;
      statusBannerClass = 'status-warning';
    }
  }

  const scoreAccent = scoreColorVar(profile.score);
  const categories = profile.categories || {};
  const categoryCardsHtml = [
    { label: 'Permissions', data: categories.permissions },
    { label: 'Host Scope', data: categories.hostAccess },
    { label: 'Data Leak', data: categories.exfiltration },
    { label: 'Injection', data: categories.injection },
  ]
    .map(cat => {
      const tag = cat.data?.tag || 'Clean';
      const col = statusColorVar(cat.data?.status || 'clean');
      return `
        <div class="cat-chip">
          <div class="cat-chip-name">${escapeHtml(cat.label)}</div>
          <div class="cat-chip-val" style="color:${col};">${escapeHtml(tag)}</div>
        </div>`;
    })
    .join('');

  const highlightsHtml =
    profile.highlights && profile.highlights.length > 0
      ? `<ul class="highlights-list">${profile.highlights.map(h => `<li>${escapeHtml(h)}</li>`).join('')}</ul>`
      : '';

  const exfiltrationHtml = hasExfiltration
    ? `
      <section class="section">
        <div class="section-head">
          <h2>Data Exfiltration Risk Analysis</h2>
          <span class="badge badge-danger">${exfiltrationRisks.length} Alert(s)</span>
        </div>
        <div class="stack">
          ${exfiltrationRisks
            .map(
              risk => `
            <div class="alert-card alert-danger">
              <div class="alert-head">
                <strong>${risk.scope === 'cross-file' ? 'Cross-File Data Exfiltration Flow' : 'Potential Credential / Data Theft'}</strong>
                <span class="badge ${severityBadgeClass(risk.severity)}">SEVERITY: ${escapeHtml((risk.severity || 'high').toUpperCase())}</span>
              </div>
              <p>${escapeHtml(risk.description)}</p>
              <div class="meta-grid">
                <div><strong>Location:</strong> <code>${escapeHtml(risk.file)}</code></div>
                <div><strong>Sensitive Read:</strong> <code>${escapeHtml((risk.sources || []).join(', '))}</code> (Line ${risk.lines?.source ?? 1})</div>
                <div><strong>Outbound Sink:</strong> <code>${escapeHtml((risk.sinks || []).join(', '))}</code> (Line ${risk.lines?.sink ?? 1})</div>
              </div>
            </div>
          `
            )
            .join('')}
        </div>
      </section>
    `
    : '';

  const injectionHtml = hasInjection
    ? `
      <section class="section">
        <div class="section-head">
          <h2>Toxic Code &amp; HTML Injection Protection</h2>
          <span class="badge ${hasCriticalInjection ? 'badge-danger' : 'badge-warning'}">${injectionRisks.length} Finding(s)</span>
        </div>
        <div class="stack">
          ${injectionRisks
            .map(
              inj => `
            <div class="alert-card ${inj.severity === 'critical' ? 'alert-danger' : 'alert-warning'}">
              <div class="alert-head">
                <strong><code>${escapeHtml(inj.sink)}</code> &middot; ${escapeHtml(inj.file)} (Line ${inj.line})</strong>
                <span class="badge ${severityBadgeClass(inj.severity)}">${escapeHtml((inj.severity || 'high').toUpperCase())}</span>
              </div>
              <p>${escapeHtml(inj.description)}</p>
              ${inj.remediation ? `<p class="fix-tip"><strong>Recommended Fix:</strong> ${escapeHtml(inj.remediation)}</p>` : ''}
            </div>
          `
            )
            .join('')}
        </div>
      </section>
    `
    : '';

  const hostRows = hostFindings
    .map(
      h => `
      <tr>
        <td><span class="method-tag">${escapeHtml(h.type)}</span></td>
        <td><code>${escapeHtml(h.declared)}</code></td>
        <td>${escapeHtml(h.description)}</td>
        <td>${
          h.suggested && h.suggested.length > 0
            ? h.suggested.map(s => `<code>${escapeHtml(s)}</code>`).join(' ')
            : '<span class="muted-note">Manual review</span>'
        }</td>
      </tr>
    `
    )
    .join('');

  const hostSectionHtml =
    hostFindings.length > 0 || (report.hostPermissions && report.hostPermissions.length > 0)
      ? `
      <section class="section">
        <div class="section-head">
          <h2>Host &amp; Manifest Surface Analysis</h2>
          <span class="muted-note">Declared hosts: ${escapeHtml((report.hostPermissions || []).join(', ') || 'none')}</span>
        </div>
        <table>
          <thead>
            <tr>
              <th>Scope Type</th>
              <th>Declared Pattern</th>
              <th>Assessment</th>
              <th>Suggested Narrowing</th>
            </tr>
          </thead>
          <tbody>
            ${hostRows || '<tr><td colspan="4" class="empty-cell">No overly broad host or manifest surface patterns detected.</td></tr>'}
          </tbody>
        </table>
      </section>
    `
      : '';

  const findingsRows = findings
    .map(f => {
      let badgeClass = 'badge-success';
      if (f.label === 'potentially-unused' || f.label === 'uncertain') badgeClass = 'badge-warning';
      if (f.label === 'detected-usage-not-declared') badgeClass = 'badge-danger';
      if (f.label === 'unmapped-api') badgeClass = 'badge-info';

      return `
        <tr>
          <td><code>${escapeHtml(f.permission ?? 'n/a')}</code></td>
          <td><span class="badge ${badgeClass}">${escapeHtml(f.label)}</span></td>
          <td>${escapeHtml(f.description)}</td>
          <td>${f.evidence?.length || 0} location(s)</td>
        </tr>
      `;
    })
    .join('');

  const evidenceRows = riskyApis
    .map(
      api => `
      <tr>
        <td><code>${escapeHtml(api.file)}</code></td>
        <td>Line ${api.line}, Col ${api.column}</td>
        <td><code>${escapeHtml(api.apiPath)}</code></td>
        <td><code>${escapeHtml(api.requiredPermission ?? 'null')}</code></td>
        <td><span class="method-tag">${escapeHtml(api.detectionMethod)}</span></td>
        <td><span class="conf-tag conf-${escapeHtml(api.confidence)}">${escapeHtml(api.confidence)}</span></td>
      </tr>
    `
    )
    .join('');

  const omittedNotes = [];
  if (omittedNormalCount > 0) omittedNotes.push(`${omittedNormalCount} normal/routine API call(s) omitted for clarity`);
  if (storageNetCautions.length > 0) omittedNotes.push(`${storageNetCautions.length} routine storage+network notice(s)`);
  if (minorInjectionCount > 0) omittedNotes.push(`${minorInjectionCount} low-priority DOM/inline advisory notice(s)`);
  const vendorNotice =
    skippedVendors.length > 0 || omittedNotes.length > 0
      ? `<p class="muted-note" style="margin-top:0.65rem;">${[
          skippedVendors.length > 0 ? `Fast-path vendor skip: ${skippedVendors.length} verified library file(s)` : '',
          ...omittedNotes,
        ].filter(Boolean).map(escapeHtml).join(' &bull; ')}.</p>`
      : '';

  const versionStr = report.version || report.prototypeVersion || '1.2.0';
  const sourceBadgeHtml = report.storeMeta
    ? `<div><strong>Public Source:</strong> <code>${escapeHtml(report.storeMeta.store)} (${escapeHtml(report.storeMeta.id)})</code></div>`
    : report.packageFormat
      ? `<div><strong>Package:</strong> <code>.${escapeHtml(report.packageFormat)}</code></div>`
      : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PermAudit Security Report — ${escapeHtml(report.fixtureId)}</title>
  <style>
    :root {
      --bg: #0b0e14;
      --card-bg: #121722;
      --card-elev: #171d2b;
      --text: #f1f5f9;
      --text-muted: #94a3b8;
      --border: #263043;
      --danger: #ef4444;
      --danger-bg: rgba(239, 68, 68, 0.12);
      --warning: #f59e0b;
      --warning-bg: rgba(245, 158, 11, 0.12);
      --success: #10b981;
      --success-bg: rgba(16, 185, 129, 0.12);
      --info: #38bdf8;
      --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: radial-gradient(circle at top center, #141b29 0%, var(--bg) 60%);
      color: var(--text);
      font-family: var(--font);
      line-height: 1.55;
      padding: 2rem 1rem;
    }
    .container { max-width: 1060px; margin: 0 auto; }
    header {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-top: 3px solid #38bdf8;
      border-radius: 14px;
      padding: 1.4rem 1.75rem;
      margin-bottom: 1.15rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
    }
    .brand-title { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.02em; }
    .brand-sub { color: var(--text-muted); font-size: 0.88rem; margin-top: 0.2rem; }
    .target-meta { display: flex; flex-direction: column; align-items: flex-end; gap: 0.3rem; font-size: 0.86rem; }
    .status-banner {
      padding: 1rem 1.35rem;
      border-radius: 12px;
      margin-bottom: 1.15rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
    }
    .status-safe { background: var(--success-bg); border: 1px solid var(--success); }
    .status-warning { background: var(--warning-bg); border: 1px solid var(--warning); }
    .status-danger { background: var(--danger-bg); border: 1px solid var(--danger); }

    .profile-panel {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.35rem 1.5rem;
      margin-bottom: 1.15rem;
    }
    .profile-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 0.75rem;
    }
    .profile-title-wrap { display: flex; align-items: center; gap: 0.75rem; }
    .score-pill {
      display: inline-flex;
      align-items: baseline;
      gap: 0.3rem;
      padding: 0.3rem 0.85rem;
      border-radius: 999px;
      border: 1px solid ${scoreAccent};
      background: var(--card-elev);
    }
    .score-val { font-size: 1.35rem; font-weight: 800; color: ${scoreAccent}; line-height: 1; }
    .score-max { font-size: 0.75rem; color: var(--text-muted); }
    .meter-track { height: 9px; border-radius: 999px; background: #1e2636; overflow: hidden; margin-bottom: 0.75rem; }
    .meter-fill { height: 100%; border-radius: 999px; background: ${scoreAccent}; }
    .cat-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 0.75rem;
      margin-top: 0.9rem;
    }
    .cat-chip {
      background: var(--card-elev);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.65rem 0.8rem;
    }
    .cat-chip-name { font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
    .cat-chip-val { font-size: 0.96rem; font-weight: 700; margin-top: 0.15rem; }
    .highlights-list { padding-left: 1.2rem; margin-top: 0.85rem; font-size: 0.89rem; color: var(--text); }
    .highlights-list li { margin-bottom: 0.2rem; }
    .muted-note { color: var(--text-muted); font-size: 0.86rem; }

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 0.85rem;
      margin-bottom: 1.15rem;
    }
    .stat-card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 0.95rem;
      text-align: center;
    }
    .stat-num { font-size: 1.7rem; font-weight: 700; }
    .stat-label { font-size: 0.76rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; margin-top: 0.18rem; }

    .section {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.35rem;
      margin-bottom: 1.15rem;
      page-break-inside: avoid;
    }
    .section-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.9rem;
    }
    .section h2 { font-size: 1.1rem; font-weight: 600; }
    .stack { display: flex; flex-direction: column; gap: 0.75rem; }
    .alert-card {
      border-radius: 10px;
      padding: 1rem 1.15rem;
      border: 1px solid var(--border);
      border-left-width: 4px;
    }
    .alert-danger { background: var(--danger-bg); border-color: var(--danger); }
    .alert-warning { background: var(--warning-bg); border-color: var(--warning); }
    .alert-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.45rem; }
    .meta-grid { display: flex; flex-wrap: wrap; gap: 0.7rem 1.4rem; margin-top: 0.5rem; font-size: 0.86rem; }
    .fix-tip { margin-top: 0.45rem; font-size: 0.85rem; color: #cbd5e1; }

    table { width: 100%; border-collapse: collapse; text-align: left; font-size: 0.89rem; }
    th, td { padding: 0.65rem 0.85rem; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--text-muted); font-weight: 600; background: var(--card-elev); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
    .empty-cell { text-align: center; color: var(--text-muted); padding: 1.2rem; }

    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      background: rgba(15, 23, 42, 0.7);
      border: 1px solid rgba(148, 163, 184, 0.16);
      padding: 0.12rem 0.38rem;
      border-radius: 5px;
      font-size: 0.83em;
      color: #7dd3fc;
      word-break: break-word;
    }
    .badge {
      display: inline-block;
      padding: 0.24rem 0.65rem;
      border-radius: 9999px;
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .badge-success { background: var(--success-bg); color: var(--success); border: 1px solid var(--success); }
    .badge-warning { background: var(--warning-bg); color: var(--warning); border: 1px solid var(--warning); }
    .badge-danger { background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger); }
    .badge-info { background: rgba(56, 189, 248, 0.14); color: var(--info); border: 1px solid var(--info); }
    .conf-tag { font-size: 0.74rem; font-weight: 700; text-transform: uppercase; }
    .conf-high { color: var(--success); }
    .conf-medium { color: var(--warning); }
    .conf-low { color: var(--danger); }
    .method-tag { background: rgba(255,255,255,0.08); padding: 0.14rem 0.44rem; border-radius: 5px; font-size: 0.77rem; }

    @media (max-width: 760px) {
      .cat-grid, .stats-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .target-meta { align-items: flex-start; }
    }
    @media print {
      body { background: #ffffff; color: #0f172a; padding: 0; }
      header, .profile-panel, .cat-chip, .stat-card, .section { background: #ffffff; border-color: #cbd5e1; }
      th { background: #f1f5f9; color: #334155; }
      code { background: #f1f5f9; color: #0369a1; border-color: #cbd5e1; }
      .muted-note, .brand-sub, .stat-label { color: #475569; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="brand-title">PermAudit Security Report</div>
        <div class="brand-sub">Offline Static AST WebExtension Permission, Exfiltration &amp; Injection Inspector</div>
      </div>
      <div class="target-meta">
        <div><strong>Target:</strong> <code>${escapeHtml(report.fixtureId)}</code></div>
        ${sourceBadgeHtml}
        <div><strong>Declared APIs:</strong> <code>${escapeHtml((report.declaredPermissions || []).join(', ') || 'none')}</code></div>
        <div><strong>Version:</strong> <code>v${escapeHtml(versionStr)}</code></div>
      </div>
    </header>

    <div class="status-banner ${statusBannerClass}">
      <div>
        <strong>Security Verdict</strong>
        <div class="muted-note">${escapeHtml(profile.summary)}</div>
      </div>
      ${statusBadge}
    </div>

    <section class="profile-panel">
      <div class="profile-top">
        <div class="profile-title-wrap">
          <h2 style="font-size:1.08rem;">Security Profile Breakdown</h2>
          <span class="badge ${profile.score >= 75 ? 'badge-danger' : profile.score >= 25 ? 'badge-warning' : 'badge-success'}">${escapeHtml(profile.riskLabel)}</span>
        </div>
        <div class="score-pill">
          <span class="score-val">${profile.score}</span>
          <span class="score-max">/ 100 RISK (${escapeHtml(profile.grade)})</span>
        </div>
      </div>
      <div class="meter-track"><div class="meter-fill" style="width:${profile.score}%;"></div></div>
      <div class="cat-grid">${categoryCardsHtml}</div>
      ${highlightsHtml}
      ${vendorNotice}
    </section>

    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-num">${detectedApis.length}</div>
        <div class="stat-label">APIs Detected</div>
      </div>
      <div class="stat-card">
        <div class="stat-num">${findings.length}</div>
        <div class="stat-label">Permission Findings</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color: ${hasExfiltration ? 'var(--danger)' : 'var(--success)'};">${exfiltrationRisks.length}</div>
        <div class="stat-label">Exfiltration Risks</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color: ${hasInjection ? 'var(--warning)' : 'var(--success)'};">${injectionRisks.length}</div>
        <div class="stat-label">Injection Risks</div>
      </div>
    </div>

    ${exfiltrationHtml}
    ${injectionHtml}
    ${hostSectionHtml}

    <section class="section">
      <div class="section-head">
        <h2>Declared vs Detected Permission Findings</h2>
      </div>
      <table>
        <thead>
          <tr>
            <th>Permission</th>
            <th>Finding Label</th>
            <th>Explanation</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          ${findingsRows || '<tr><td colspan="4" class="empty-cell">No permission findings recorded.</td></tr>'}
        </tbody>
      </table>
    </section>

    <section class="section">
      <div class="section-head">
        <h2>Risky / Sensitive API Calls</h2>
        <span class="muted-note">${riskyApis.length} shown (${omittedNormalCount} normal calls hidden)</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>File</th>
            <th>Location</th>
            <th>API Member Path</th>
            <th>Mapped Permission</th>
            <th>Detection Method</th>
            <th>Confidence</th>
          </tr>
        </thead>
        <tbody>
          ${evidenceRows || `<tr><td colspan="6" class="empty-cell">${detectedApis.length > 0 ? `No risky API threats found (${detectedApis.length} routine API calls omitted).` : 'No WebExtension API calls detected.'}</td></tr>`}
        </tbody>
      </table>
    </section>

    <footer style="margin-top: 1.5rem; text-align: center; color: var(--text-muted); font-size: 0.84rem;">
      PermAudit v${escapeHtml(versionStr)} &bull; Safe Static AST Analysis &bull; Zero Code Execution &bull; Print-ready for PDF
    </footer>
  </div>
</body>
</html>`;
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
