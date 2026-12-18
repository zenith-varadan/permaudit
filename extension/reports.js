/**
 * extension/reports.js
 * Offline HTML and Executive Vector PDF 1.4 report generator for the PermAudit extension.
 * Zero external requests, zero inline scripts.
 */

(function (root) {
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN = 40;
  const CONTENT_W = PAGE_W - MARGIN * 2;
  const FOOTER_Y = 44;

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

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

  const HIGH_RISK_OR_SENSITIVE_PERMS = new Set([
    'cookies', 'history', 'webRequest', 'webRequestBlocking', 'proxy',
    'management', 'browsingData', 'privacy', 'nativeMessaging', 'debugger',
    'userScripts', 'bookmarks', 'topSites', 'identity',
  ]);

  function sortFindingsByThreat(findings = []) {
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

  function severityBadgeClass(sev) {
    const s = String(sev || '').toLowerCase();
    if (s === 'critical' || s === 'high') return 'badge-danger';
    if (s === 'medium') return 'badge-warning';
    return 'badge-info';
  }

  function generateHtml(report) {
    const profile = report.securityProfile || {
      score: 0,
      grade: 'Safe',
      riskLabel: 'SAFE',
      summary: 'Analysis summary unavailable.',
      prioritizedThreats: [],
      categories: {},
      highlights: [],
    };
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

    const hasExfil = exfiltrationRisks.length > 0;
    const hasCritInj = injectionRisks.some(r => r.severity === 'critical');
    const hasInj = injectionRisks.length > 0;

    let statusBadge = '<span class="badge badge-success">ALL PERMISSIONS SUPPORTED</span>';
    let statusBannerClass = 'status-safe';
    if (hasExfil) {
      statusBadge = '<span class="badge badge-danger">CRITICAL: POTENTIAL DATA EXFILTRATION DETECTED</span>';
      statusBannerClass = 'status-danger';
    } else if (hasCritInj) {
      statusBadge = '<span class="badge badge-danger">CRITICAL: TOXIC CODE INJECTION RISK</span>';
      statusBannerClass = 'status-danger';
    } else if (parseErrors.length > 0 || unresolvedAccesses.length > 0) {
      statusBadge = '<span class="badge badge-warning">AUDIT INCOMPLETE / DYNAMIC UNRESOLVED</span>';
      statusBannerClass = 'status-warning';
    } else if (findings.some(f => f.label === 'detected-usage-not-declared')) {
      statusBadge = '<span class="badge badge-danger">UNDECLARED PERMISSION USAGE</span>';
      statusBannerClass = 'status-danger';
    } else if (hasInj) {
      statusBadge = '<span class="badge badge-warning">CODE INJECTION SINKS DETECTED</span>';
      statusBannerClass = 'status-warning';
    } else if (findings.some(f => f.label === 'potentially-unused')) {
      statusBadge = '<span class="badge badge-warning">UNUSED PERMISSIONS DETECTED</span>';
      statusBannerClass = 'status-warning';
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
        return `<div class="cat-chip"><div class="cat-chip-name">${escapeHtml(cat.label)}</div><div class="cat-chip-val" style="color:${col};">${escapeHtml(tag)}</div></div>`;
      })
      .join('');

    const highlightsHtml =
      profile.highlights && profile.highlights.length > 0
        ? `<ul class="highlights-list">${profile.highlights.map(h => `<li>${escapeHtml(h)}</li>`).join('')}</ul>`
        : '';

    const exfiltrationHtml = hasExfil
      ? `<section class="section"><div class="section-head"><h2>Data Exfiltration Risk Analysis</h2><span class="badge badge-danger">${exfiltrationRisks.length} Alert(s)</span></div><div class="stack">${exfiltrationRisks
          .map(
            r => `<div class="alert-card alert-danger"><div class="alert-head"><strong>${r.scope === 'cross-file' ? 'Cross-File Data Exfiltration Flow' : 'Potential Credential / Data Theft'}</strong><span class="badge ${severityBadgeClass(r.severity)}">SEVERITY: ${escapeHtml((r.severity || 'high').toUpperCase())}</span></div><p>${escapeHtml(r.description)}</p><div class="meta-grid"><div><strong>Location:</strong> <code>${escapeHtml(r.file)}</code></div><div><strong>Sensitive Read:</strong> <code>${escapeHtml((r.sources || []).join(', '))}</code> (Line ${r.lines?.source ?? 1})</div><div><strong>Outbound Sink:</strong> <code>${escapeHtml((r.sinks || []).join(', '))}</code> (Line ${r.lines?.sink ?? 1})</div></div></div>`
          )
          .join('')}</div></section>`
      : '';

    const injectionHtml = hasInj
      ? `<section class="section"><div class="section-head"><h2>Toxic Code &amp; HTML Injection Protection</h2><span class="badge ${hasCritInj ? 'badge-danger' : 'badge-warning'}">${injectionRisks.length} Finding(s)</span></div><div class="stack">${injectionRisks
          .map(
            inj => `<div class="alert-card ${inj.severity === 'critical' ? 'alert-danger' : 'alert-warning'}"><div class="alert-head"><strong><code>${escapeHtml(inj.sink)}</code> &middot; ${escapeHtml(inj.file)} (Line ${inj.line})</strong><span class="badge ${severityBadgeClass(inj.severity)}">${escapeHtml((inj.severity || 'high').toUpperCase())}</span></div><p>${escapeHtml(inj.description)}</p>${inj.remediation ? `<p class="fix-tip"><strong>Recommended Fix:</strong> ${escapeHtml(inj.remediation)}</p>` : ''}</div>`
          )
          .join('')}</div></section>`
      : '';

    const hostRows = hostFindings
      .map(
        h => `<tr><td><span class="method-tag">${escapeHtml(h.type)}</span></td><td><code>${escapeHtml(h.declared)}</code></td><td>${escapeHtml(h.description)}</td><td>${h.suggested?.length ? h.suggested.map(s => `<code>${escapeHtml(s)}</code>`).join(' ') : '<span class="muted-note">Manual review</span>'}</td></tr>`
      )
      .join('');

    const hostSectionHtml =
      hostFindings.length > 0 || (report.hostPermissions && report.hostPermissions.length > 0)
        ? `<section class="section"><div class="section-head"><h2>Host &amp; Manifest Surface Analysis</h2><span class="muted-note">Declared hosts: ${escapeHtml((report.hostPermissions || []).join(', ') || 'none')}</span></div><table><thead><tr><th>Scope Type</th><th>Declared Pattern</th><th>Assessment</th><th>Suggested Narrowing</th></tr></thead><tbody>${hostRows || '<tr><td colspan="4" class="empty-cell">No overly broad host or manifest surface patterns detected.</td></tr>'}</tbody></table></section>`
        : '';

    const findingsRows = findings
      .map(f => {
        let badgeClass = 'badge-success';
        if (f.label === 'potentially-unused' || f.label === 'uncertain') badgeClass = 'badge-warning';
        if (f.label === 'detected-usage-not-declared') badgeClass = 'badge-danger';
        if (f.label === 'unmapped-api') badgeClass = 'badge-info';
        return `<tr><td><code>${escapeHtml(f.permission ?? 'n/a')}</code></td><td><span class="badge ${badgeClass}">${escapeHtml(f.label)}</span></td><td>${escapeHtml(f.description)}</td><td>${f.evidence?.length || 0} location(s)</td></tr>`;
      })
      .join('');

    const evidenceRows = riskyApis
      .map(
        a => `<tr><td><code>${escapeHtml(a.file)}</code></td><td>Line ${a.line}, Col ${a.column}</td><td><code>${escapeHtml(a.apiPath)}</code></td><td><code>${escapeHtml(a.requiredPermission ?? 'null')}</code></td><td><span class="method-tag">${escapeHtml(a.detectionMethod)}</span></td><td><span class="conf-tag conf-${escapeHtml(a.confidence)}">${escapeHtml(a.confidence)}</span></td></tr>`
      )
      .join('');

    const omittedNotes = [];
    if (omittedNormalCount > 0) omittedNotes.push(`${omittedNormalCount} normal/routine API call(s) omitted for clarity`);
    if (storageNetCautions.length > 0) omittedNotes.push(`${storageNetCautions.length} routine storage+network notice(s)`);
    if (minorInjectionCount > 0) omittedNotes.push(`${minorInjectionCount} low-priority DOM/inline advisory notice(s)`);
    const vendorNote =
      skippedVendors.length > 0 || omittedNotes.length > 0
        ? `<p class="muted-note" style="margin-top:0.65rem;">${[
            skippedVendors.length > 0 ? `Fast-path vendor skip: ${skippedVendors.length} verified library file(s)` : '',
            ...omittedNotes,
          ].filter(Boolean).map(escapeHtml).join(' &bull; ')}.</p>`
        : '';
    const versionStr = report.version || '1.2.0';
    const sourceBadgeHtml = report.storeMeta
      ? `<div><strong>Public Source:</strong> <code>${escapeHtml(report.storeMeta.store)} (${escapeHtml(report.storeMeta.id)})</code></div>`
      : report.packageFormat
        ? `<div><strong>Package:</strong> <code>.${escapeHtml(report.packageFormat)}</code></div>`
        : '';

    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>PermAudit Security Report — ${escapeHtml(report.fixtureId)}</title>
<style>
:root{--bg:#0b0e14;--card-bg:#121722;--card-elev:#171d2b;--text:#f1f5f9;--text-muted:#94a3b8;--border:#263043;--danger:#ef4444;--danger-bg:rgba(239,68,68,0.12);--warning:#f59e0b;--warning-bg:rgba(245,158,11,0.12);--success:#10b981;--success-bg:rgba(16,185,129,0.12);--info:#38bdf8;--font:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
*{box-sizing:border-box;margin:0;padding:0}
body{background:radial-gradient(circle at top center,#141b29 0%,var(--bg) 60%);color:var(--text);font-family:var(--font);line-height:1.55;padding:2rem 1rem}
.container{max-width:1060px;margin:0 auto}
header{background:var(--card-bg);border:1px solid var(--border);border-top:3px solid #38bdf8;border-radius:14px;padding:1.4rem 1.75rem;margin-bottom:1.15rem;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:1rem}
.brand-title{font-size:1.5rem;font-weight:700}.brand-sub{color:var(--text-muted);font-size:0.88rem;margin-top:0.2rem}
.target-meta{display:flex;flex-direction:column;align-items:flex-end;gap:0.3rem;font-size:0.86rem}
.status-banner{padding:1rem 1.35rem;border-radius:12px;margin-bottom:1.15rem;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem}
.status-safe{background:var(--success-bg);border:1px solid var(--success)}.status-warning{background:var(--warning-bg);border:1px solid var(--warning)}.status-danger{background:var(--danger-bg);border:1px solid var(--danger)}
.profile-panel{background:var(--card-bg);border:1px solid var(--border);border-radius:14px;padding:1.35rem 1.5rem;margin-bottom:1.15rem}
.profile-top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;margin-bottom:0.75rem}
.profile-title-wrap{display:flex;align-items:center;gap:0.75rem}
.score-pill{display:inline-flex;align-items:baseline;gap:0.3rem;padding:0.3rem 0.85rem;border-radius:999px;border:1px solid ${scoreAccent};background:var(--card-elev)}
.score-val{font-size:1.35rem;font-weight:800;color:${scoreAccent};line-height:1}.score-max{font-size:0.75rem;color:var(--text-muted)}
.meter-track{height:9px;border-radius:999px;background:#1e2636;overflow:hidden;margin-bottom:0.75rem}.meter-fill{height:100%;border-radius:999px;background:${scoreAccent}}
.cat-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0.75rem;margin-top:0.9rem}
.cat-chip{background:var(--card-elev);border:1px solid var(--border);border-radius:10px;padding:0.65rem 0.8rem}
.cat-chip-name{font-size:0.73rem;text-transform:uppercase;letter-spacing:0.04em;color:var(--text-muted)}.cat-chip-val{font-size:0.96rem;font-weight:700;margin-top:0.15rem}
.highlights-list{padding-left:1.2rem;margin-top:0.85rem;font-size:0.89rem}.highlights-list li{margin-bottom:0.2rem}.muted-note{color:var(--text-muted);font-size:0.86rem}
.stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0.85rem;margin-bottom:1.15rem}
.stat-card{background:var(--card-bg);border:1px solid var(--border);border-radius:12px;padding:0.95rem;text-align:center}
.stat-num{font-size:1.7rem;font-weight:700}.stat-label{font-size:0.76rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-top:0.18rem}
.section{background:var(--card-bg);border:1px solid var(--border);border-radius:14px;padding:1.35rem;margin-bottom:1.15rem;page-break-inside:avoid}
.section-head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.9rem}
.section h2{font-size:1.1rem;font-weight:600}.stack{display:flex;flex-direction:column;gap:0.75rem}
.alert-card{border-radius:10px;padding:1rem 1.15rem;border:1px solid var(--border);border-left-width:4px}.alert-danger{background:var(--danger-bg);border-color:var(--danger)}.alert-warning{background:var(--warning-bg);border-color:var(--warning)}
.alert-head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.45rem}
.meta-grid{display:flex;flex-wrap:wrap;gap:0.7rem 1.4rem;margin-top:0.5rem;font-size:0.86rem}.fix-tip{margin-top:0.45rem;font-size:0.85rem;color:#cbd5e1}
table{width:100%;border-collapse:collapse;text-align:left;font-size:0.89rem}th,td{padding:0.65rem 0.85rem;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--text-muted);font-weight:600;background:var(--card-elev);font-size:0.78rem;text-transform:uppercase}.empty-cell{text-align:center;color:var(--text-muted);padding:1.2rem}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;background:rgba(15,23,42,0.7);border:1px solid rgba(148,163,184,0.16);padding:0.12rem 0.38rem;border-radius:5px;font-size:0.83em;color:#7dd3fc;word-break:break-word}
.badge{display:inline-block;padding:0.24rem 0.65rem;border-radius:9999px;font-size:0.72rem;font-weight:700;text-transform:uppercase}
.badge-success{background:var(--success-bg);color:var(--success);border:1px solid var(--success)}.badge-warning{background:var(--warning-bg);color:var(--warning);border:1px solid var(--warning)}
.badge-danger{background:var(--danger-bg);color:var(--danger);border:1px solid var(--danger)}.badge-info{background:rgba(56,189,248,0.14);color:var(--info);border:1px solid var(--info)}
.conf-tag{font-size:0.74rem;font-weight:700;text-transform:uppercase}.conf-high{color:var(--success)}.conf-medium{color:var(--warning)}.conf-low{color:var(--danger)}
.method-tag{background:rgba(255,255,255,0.08);padding:0.14rem 0.44rem;border-radius:5px;font-size:0.77rem}
@media (max-width:760px){.cat-grid,.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.target-meta{align-items:flex-start}}
@media print{body{background:#fff;color:#0f172a;padding:0}header,.profile-panel,.cat-chip,.stat-card,.section{background:#fff;border-color:#cbd5e1}th{background:#f1f5f9;color:#334155}code{background:#f1f5f9;color:#0369a1;border-color:#cbd5e1}.muted-note,.brand-sub,.stat-label{color:#475569}}
</style></head>
<body><div class="container">
<header><div><div class="brand-title">PermAudit Security Report</div><div class="brand-sub">Offline Static AST WebExtension Permission, Exfiltration &amp; Injection Inspector</div></div>
<div class="target-meta"><div><strong>Target:</strong> <code>${escapeHtml(report.fixtureId)}</code></div>${sourceBadgeHtml}<div><strong>Declared APIs:</strong> <code>${escapeHtml((report.declaredPermissions || []).join(', ') || 'none')}</code></div><div><strong>Version:</strong> <code>v${escapeHtml(versionStr)}</code></div></div></header>
<div class="status-banner ${statusBannerClass}"><div><strong>Security Verdict</strong><div class="muted-note">${escapeHtml(profile.summary)}</div></div>${statusBadge}</div>
<section class="profile-panel"><div class="profile-top"><div class="profile-title-wrap"><h2 style="font-size:1.08rem;">Security Profile Breakdown</h2><span class="badge ${profile.score >= 75 ? 'badge-danger' : profile.score >= 25 ? 'badge-warning' : 'badge-success'}">${escapeHtml(profile.riskLabel)}</span></div><div class="score-pill"><span class="score-val">${profile.score}</span><span class="score-max">/ 100 RISK (${escapeHtml(profile.grade)})</span></div></div><div class="meter-track"><div class="meter-fill" style="width:${profile.score}%;"></div></div><div class="cat-grid">${categoryCardsHtml}</div>${highlightsHtml}${vendorNote}</section>
<div class="stats-grid"><div class="stat-card"><div class="stat-num" style="color:${scoreAccent};">${profile.score}/100</div><div class="stat-label">Threat Score</div></div><div class="stat-card"><div class="stat-num" style="color:${hasExfil ? 'var(--danger)' : 'var(--success)'};">${exfiltrationRisks.length}</div><div class="stat-label">Data Leak Threats</div></div><div class="stat-card"><div class="stat-num" style="color:${hasInj ? 'var(--warning)' : 'var(--success)'};">${injectionRisks.length}</div><div class="stat-label">Risky Injections</div></div><div class="stat-card"><div class="stat-num">${detectedApis.length}</div><div class="stat-label">APIs Scanned</div></div></div>
${exfiltrationHtml}${injectionHtml}${hostSectionHtml}
<section class="section"><div class="section-head"><h2>Permission Verification Decisions</h2><span class="muted-note">Prioritized by risk</span></div><table><thead><tr><th>Permission</th><th>Finding Label</th><th>Explanation</th><th>Evidence</th></tr></thead><tbody>${findingsRows || '<tr><td colspan="4" class="empty-cell">No permission findings recorded.</td></tr>'}</tbody></table></section>
<section class="section"><div class="section-head"><h2>Risky / Sensitive API Calls</h2><span class="muted-note">${riskyApis.length} shown${omittedNormalCount > 0 ? ` &bull; ${omittedNormalCount} normal calls hidden` : ''}</span></div><table><thead><tr><th>File</th><th>Location</th><th>API Member Path</th><th>Mapped Permission</th><th>Detection Method</th><th>Confidence</th></tr></thead><tbody>${evidenceRows || `<tr><td colspan="6" class="empty-cell">${detectedApis.length > 0 ? `No risky or undeclared API calls found (${omittedNormalCount} normal API calls omitted).` : 'No WebExtension API calls detected.'}</td></tr>`}</tbody></table></section>
<footer style="margin-top:1.5rem;text-align:center;color:var(--text-muted);font-size:0.84rem;">PermAudit v${escapeHtml(versionStr)} &bull; Safe Static AST Analysis &bull; Zero Code Execution &bull; Print-ready for PDF</footer>
</div></body></html>`;
  }

  function escPdf(str) {
    return String(str ?? '')
      .replace(/[^\x20-\x7E]/g, ' ')
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');
  }

  function wrapByWidth(text, maxWidthPt, fontSize = 9, isMono = false) {
    const avgCharW = fontSize * (isMono ? 0.6 : 0.49);
    const maxChars = Math.max(10, Math.floor(maxWidthPt / avgCharW));
    const words = String(text ?? '').split(/\s+/).filter(Boolean);
    const lines = [];
    let line = '';
    for (const w of words) {
      if (!line) {
        let rest = w;
        while (rest.length > maxChars) {
          lines.push(rest.slice(0, maxChars));
          rest = rest.slice(maxChars);
        }
        line = rest;
      } else if ((line + ' ' + w).length <= maxChars) {
        line += ' ' + w;
      } else {
        lines.push(line);
        let rest = w;
        while (rest.length > maxChars) {
          lines.push(rest.slice(0, maxChars));
          rest = rest.slice(maxChars);
        }
        line = rest;
      }
    }
    if (line) lines.push(line);
    return lines.length > 0 ? lines : [''];
  }

  function scoreTheme(score) {
    if (score >= 75) return { rgb: '0.86 0.15 0.22', tint: '0.99 0.93 0.94' };
    if (score >= 50) return { rgb: '0.92 0.35 0.05', tint: '1.00 0.95 0.91' };
    if (score >= 25) return { rgb: '0.85 0.47 0.02', tint: '1.00 0.97 0.90' };
    if (score > 0) return { rgb: '0.01 0.52 0.78', tint: '0.93 0.97 1.00' };
    return { rgb: '0.02 0.59 0.41', tint: '0.92 0.99 0.96' };
  }

  function statusRgb(status) {
    if (status === 'critical' || status === 'high') return '0.84 0.14 0.20';
    if (status === 'moderate' || status === 'low') return '0.82 0.46 0.02';
    return '0.02 0.58 0.40';
  }

  function generatePdf(report) {
    const profile = report.securityProfile || { score: 0, grade: 'Safe', riskLabel: 'SAFE', summary: 'Clean audit.', categories: {}, highlights: [] };
    const versionStr = report.version || '1.2.0';
    const pages = [];
    let cmds = [];
    let y = PAGE_H - MARGIN;

    function rect(x, bottomY, w, h, { fill, stroke, lineWidth = 0.75 } = {}) {
      if (fill && stroke) cmds.push(`${fill} rg ${stroke} RG ${lineWidth} w ${x.toFixed(1)} ${bottomY.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re B`);
      else if (fill) cmds.push(`${fill} rg ${x.toFixed(1)} ${bottomY.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f`);
      else if (stroke) cmds.push(`${stroke} RG ${lineWidth} w ${x.toFixed(1)} ${bottomY.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re S`);
    }
    function txt(str, x, baselineY, { font = 'F1', size = 9.5, color = '0.10 0.14 0.22' } = {}) {
      cmds.push(`BT /${font} ${size} Tf ${color} rg ${x.toFixed(1)} ${baselineY.toFixed(1)} Td (${escPdf(str)}) Tj ET`);
    }
    function newPage() {
      pages.push(cmds);
      cmds = [];
      y = PAGE_H - 42;
      txt(`PermAudit Security Report  |  Target: ${report.fixtureId}`, MARGIN, y, { font: 'F2', size: 9, color: '0.42 0.48 0.56' });
      cmds.push(`0.85 0.89 0.94 RG 0.75 w ${MARGIN} ${y - 6} m ${PAGE_W - MARGIN} ${y - 6} l S`);
      y -= 22;
    }
    function ensureSpace(needed) {
      if (y - needed < FOOTER_Y + 18) newPage();
    }
    function drawSectionTitle(title, badgeText = '') {
      ensureSpace(44);
      y -= 8;
      txt(title, MARGIN, y - 10, { font: 'F2', size: 11.5, color: '0.07 0.13 0.24' });
      if (badgeText) txt(badgeText, MARGIN + CONTENT_W - badgeText.length * 4.9, y - 10, { font: 'F2', size: 8.5, color: '0.40 0.47 0.56' });
      cmds.push(`0.82 0.86 0.92 RG 1 w ${MARGIN} ${y - 16} m ${MARGIN + CONTENT_W} ${y - 16} l S`);
      y -= 26;
    }
    function drawCallout({ title, badge, body, fix, isCritical }) {
      const borderRgb = isCritical ? '0.86 0.16 0.24' : '0.88 0.55 0.04';
      const fillRgb = isCritical ? '0.99 0.94 0.95' : '1.00 0.97 0.91';
      const bodyLines = wrapByWidth(body, CONTENT_W - 26, 9);
      const fixLines = fix ? wrapByWidth(`Fix: ${fix}`, CONTENT_W - 26, 8.5) : [];
      const boxH = 26 + bodyLines.length * 12 + (fixLines.length ? fixLines.length * 11 + 4 : 0) + 8;
      ensureSpace(boxH + 8);
      const bottomY = y - boxH;
      rect(MARGIN, bottomY, CONTENT_W, boxH, { fill: fillRgb, stroke: '0.86 0.88 0.92', lineWidth: 0.6 });
      rect(MARGIN, bottomY, 4, boxH, { fill: borderRgb });
      txt(title, MARGIN + 12, y - 15, { font: 'F2', size: 9.5, color: '0.08 0.11 0.18' });
      const badgeTextW = badge.length * 4.8;
      const badgeW = Math.max(48, badgeTextW + 14);
      const badgeX = MARGIN + CONTENT_W - badgeW - 10;
      rect(badgeX, y - 19, badgeW, 13, { fill: borderRgb });
      txt(badge, badgeX + (badgeW - badgeTextW) / 2, y - 15.5, { font: 'F2', size: 7.5, color: '1 1 1' });
      let cy = y - 30;
      for (const line of bodyLines) { txt(line, MARGIN + 12, cy, { font: 'F1', size: 9, color: '0.18 0.23 0.32' }); cy -= 12; }
      if (fixLines.length) {
        cy -= 2;
        for (const fl of fixLines) { txt(fl, MARGIN + 12, cy, { font: 'F1', size: 8.5, color: '0.32 0.38 0.48' }); cy -= 11; }
      }
      y = bottomY - 8;
    }
    function drawTable(columns, rows, emptyMsg) {
      const headerH = 22;
      const drawHeader = () => {
        rect(MARGIN, y - headerH, CONTENT_W, headerH, { fill: '0.12 0.17 0.26' });
        let cx = MARGIN + 8;
        for (const col of columns) { txt(col.label.toUpperCase(), cx, y - 14, { font: 'F2', size: 7.5, color: '0.94 0.96 0.99' }); cx += col.width; }
        y -= headerH;
      };
      ensureSpace(headerH + 26);
      drawHeader();
      if (!rows.length) {
        rect(MARGIN, y - 24, CONTENT_W, 24, { fill: '0.98 0.99 1.00', stroke: '0.86 0.89 0.93', lineWidth: 0.6 });
        txt(emptyMsg, MARGIN + 10, y - 15, { font: 'F1', size: 9, color: '0.40 0.46 0.55' });
        y -= 30;
        return;
      }
      rows.forEach((row, idx) => {
        const cellLines = columns.map((col, ci) => wrapByWidth(row[ci] ?? '', col.width - 14, col.mono ? 8 : 8.5, Boolean(col.mono)));
        const maxLines = Math.max(...cellLines.map(l => l.length));
        const rowH = Math.max(20, maxLines * 11 + 9);
        if (y - rowH < FOOTER_Y + 18) { newPage(); drawHeader(); }
        rect(MARGIN, y - rowH, CONTENT_W, rowH, { fill: idx % 2 === 1 ? '0.97 0.98 0.99' : '1.00 1.00 1.00', stroke: '0.86 0.89 0.93', lineWidth: 0.5 });
        let cx = MARGIN + 8;
        for (let ci = 0; ci < columns.length; ci++) {
          const col = columns[ci];
          let cy = y - 13;
          for (const line of cellLines[ci]) {
            txt(line, cx, cy, { font: col.mono ? 'F3' : col.bold ? 'F2' : 'F1', size: col.mono ? 8 : 8.5, color: '0.12 0.16 0.24' });
            cy -= 11;
          }
          cx += col.width;
        }
        y -= rowH;
      });
      y -= 8;
    }

    const headerH = 66;
    rect(MARGIN, y - headerH, CONTENT_W, headerH, { fill: '0.07 0.10 0.17' });
    rect(MARGIN, y - headerH, 5, headerH, { fill: '0.22 0.74 0.97' });
    txt('PermAudit Security Audit Report', MARGIN + 18, y - 24, { font: 'F2', size: 17, color: '0.97 0.98 1.00' });
    txt(`Version ${versionStr}  |  Offline Static AST Inspector  |  Zero Code Execution`, MARGIN + 18, y - 41, { font: 'F1', size: 8.8, color: '0.64 0.72 0.84' });
    const storeNote = report.storeMeta
      ? `  |  ${report.storeMeta.store}: ${report.storeMeta.id}`
      : report.packageFormat
        ? `  |  Package: .${report.packageFormat}`
        : '';
    txt(`Target: ${report.fixtureId}${storeNote}`, MARGIN + 18, y - 56, { font: 'F2', size: 9, color: '0.49 0.83 0.99' });
    y -= headerH + 14;

    const theme = scoreTheme(profile.score);
    const summaryLines = wrapByWidth(profile.summary, 390, 9);
    const profileCardH = Math.max(106, 76 + summaryLines.length * 12);
    const cardBottom = y - profileCardH;
    rect(MARGIN, cardBottom, CONTENT_W, profileCardH, { fill: '0.97 0.98 0.99', stroke: '0.82 0.86 0.91', lineWidth: 0.8 });
    rect(MARGIN + 12, y - 64, 96, 52, { fill: theme.tint, stroke: theme.rgb, lineWidth: 1.4 });
    txt(`${profile.score}`, MARGIN + 24, y - 34, { font: 'F2', size: 22, color: theme.rgb });
    txt('/ 100', MARGIN + 60, y - 33, { font: 'F1', size: 9, color: '0.38 0.44 0.54' });
    txt(profile.riskLabel, MARGIN + 22, y - 52, { font: 'F2', size: 8.2, color: theme.rgb });
    txt(`SECURITY PROFILE: ${profile.riskLabel} (${profile.score}/100, Grade ${profile.grade})`, MARGIN + 122, y - 22, { font: 'F2', size: 10, color: '0.07 0.12 0.22' });

    const trackX = MARGIN + 122;
    const trackW = CONTENT_W - 136;
    rect(trackX, y - 34, trackW, 6, { fill: '0.87 0.90 0.94' });
    if (profile.score > 0) rect(trackX, y - 34, Math.max(6, (trackW * profile.score) / 100), 6, { fill: theme.rgb });
    let sy = y - 48;
    for (const sl of summaryLines) { txt(sl, trackX, sy, { font: 'F1', size: 8.8, color: '0.28 0.34 0.44' }); sy -= 11.5; }

    const cats = profile.categories || {};
    const chipSpecs = [
      { name: 'PERMISSIONS', d: cats.permissions },
      { name: 'HOST SCOPE', d: cats.hostAccess },
      { name: 'DATA LEAK', d: cats.exfiltration },
      { name: 'INJECTION', d: cats.injection },
    ];
    const chipGap = 8;
    const chipW = (CONTENT_W - 24 - chipGap * 3) / 4;
    chipSpecs.forEach((c, i) => {
      const cx = MARGIN + 12 + i * (chipW + chipGap);
      const cy = cardBottom + 10;
      rect(cx, cy, chipW, 28, { fill: '1 1 1', stroke: '0.84 0.88 0.92', lineWidth: 0.6 });
      txt(c.name, cx + 8, cy + 18, { font: 'F2', size: 6.8, color: '0.45 0.51 0.60' });
      txt(c.d?.tag || 'Clean', cx + 8, cy + 6.5, { font: 'F2', size: 8.5, color: statusRgb(c.d?.status) });
    });
    y = cardBottom - 12;

    const exfils = (report.exfiltrationRisks || []).filter(r => r.severity !== 'medium');
    const injections = (report.injectionRisks || []).filter(r => r.severity === 'critical' || r.severity === 'high');
    const findings = sortFindingsByThreat(report.findings || []);
    const apis = report.detectedApis || [];
    const undeclaredSet = new Set(findings.filter(f => f.label === 'detected-usage-not-declared').map(f => f.permission));
    const riskyApis = apis.filter(a => isRiskyApiCall(a, undeclaredSet));
    const omittedCount = Math.max(0, apis.length - riskyApis.length);
    const kpis = [
      { label: 'THREAT SCORE', val: `${profile.score}/100`, col: theme.rgb },
      { label: 'DATA LEAK THREATS', val: String(exfils.length), col: exfils.length ? '0.84 0.14 0.20' : '0.02 0.58 0.40' },
      { label: 'RISKY INJECTIONS', val: String(injections.length), col: injections.length ? '0.82 0.46 0.02' : '0.02 0.58 0.40' },
      { label: 'APIS SCANNED', val: String(apis.length), col: '0.07 0.12 0.22' },
    ];
    kpis.forEach((k, i) => {
      const kx = MARGIN + i * (chipW + chipGap);
      rect(kx, y - 42, chipW, 42, { fill: '1 1 1', stroke: '0.84 0.88 0.92', lineWidth: 0.7 });
      txt(k.val, kx + 10, y - 22, { font: 'F2', size: 15, color: k.col });
      txt(k.label, kx + 10, y - 35, { font: 'F2', size: 6.8, color: '0.45 0.51 0.60' });
    });
    y -= 52;

    txt(`Declared Permissions: ${(report.declaredPermissions || []).join(', ') || 'none'}`, MARGIN, y - 6, { font: 'F1', size: 8.5, color: '0.30 0.36 0.46' });
    txt(`Declared Hosts: ${(report.hostPermissions || []).join(', ') || 'none'}`, MARGIN, y - 18, { font: 'F1', size: 8.5, color: '0.30 0.36 0.46' });
    y -= 28;

    if (exfils.length > 0) {
      drawSectionTitle('Data Exfiltration Alerts', `${exfils.length} Alert(s)`);
      exfils.forEach(r => drawCallout({
        title: `${r.scope === 'cross-file' ? 'Cross-File Data Flow' : 'Intra-File Data Exfiltration'} (${r.file})`,
        badge: String(r.severity || 'high').toUpperCase(),
        body: r.description,
        fix: `Source: ${(r.sources || []).join(', ')} (L${r.lines?.source ?? 1}) -> Sink: ${(r.sinks || []).join(', ')} (L${r.lines?.sink ?? 1})`,
        isCritical: true,
      }));
    }
    if (injections.length > 0) {
      drawSectionTitle('Toxic Code & HTML Injection Risks', `${injections.length} Finding(s)`);
      injections.forEach(inj => drawCallout({
        title: `${inj.sink} — ${inj.file} (Line ${inj.line})`,
        badge: String(inj.severity || 'high').toUpperCase(),
        body: inj.description,
        fix: inj.remediation,
        isCritical: inj.severity === 'critical',
      }));
    }

    const hostFindings = report.hostFindings || [];
    if (hostFindings.length > 0 || (report.hostPermissions || []).length > 0) {
      drawSectionTitle('Host & Manifest Surface Analysis', `${hostFindings.length} Pattern(s)`);
      drawTable(
        [{ label: 'Scope', width: 105, mono: true }, { label: 'Pattern', width: 125, mono: true }, { label: 'Assessment', width: 302 }],
        hostFindings.map(h => [h.type, h.declared, h.description]),
        'No overly broad host permissions or content-script patterns detected.'
      );
    }

    drawSectionTitle('Permission Verification Decisions', `${findings.length} Item(s)`);
    drawTable(
      [{ label: 'Permission', width: 84, mono: true, bold: true }, { label: 'Status', width: 156, mono: true }, { label: 'Explanation', width: 292 }],
      findings.map(f => [f.permission ?? 'n/a', f.label, f.description]),
      'No declared or detected permission findings recorded.'
    );

    drawSectionTitle('Risky & Sensitive API Calls', `${riskyApis.length} shown (${omittedCount} routine omitted)`);
    drawTable(
      [{ label: 'Location', width: 118, mono: true }, { label: 'API Path', width: 190, mono: true }, { label: 'Method', width: 114, mono: true }, { label: 'Confidence', width: 110, bold: true }],
      riskyApis.slice(0, 60).map(a => [`${a.file}:${a.line}`, a.apiPath, a.detectionMethod, a.confidence]),
      apis.length > 0 ? `No risky API threats found (${apis.length} routine API calls omitted).` : 'No WebExtension API calls detected in analyzed code.'
    );

    pages.push(cmds);
    const totalPages = pages.length;
    const pageStreams = pages.map((pageCmds, i) => {
      const out = [...pageCmds];
      out.push(`0.84 0.88 0.93 RG 0.75 w ${MARGIN} ${FOOTER_Y + 12} m ${PAGE_W - MARGIN} ${FOOTER_Y + 12} l S`);
      out.push(`BT /F1 8 Tf 0.45 0.51 0.60 rg ${MARGIN} ${FOOTER_Y} Td (${escPdf(`PermAudit v${versionStr} | Offline Static AST Analysis | Zero Code Execution`)}) Tj ET`);
      const pLabel = `Page ${i + 1} of ${totalPages}`;
      out.push(`BT /F2 8 Tf 0.45 0.51 0.60 rg ${(PAGE_W - MARGIN - pLabel.length * 4.5).toFixed(1)} ${FOOTER_Y} Td (${escPdf(pLabel)}) Tj ET`);
      return out.join('\n');
    });

    const objects = [];
    const pageObjIds = [];
    objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
    const pagesIdx = objects.length;
    objects.push('');
    objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
    objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');
    objects.push('5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n');

    let nextId = 6;
    for (const streamBody of pageStreams) {
      const pageId = nextId++;
      const contentId = nextId++;
      pageObjIds.push(pageId);
      const streamBytes = new TextEncoder().encode(streamBody);
      objects.push(`${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`);
      objects.push(`${contentId} 0 obj\n<< /Length ${streamBytes.length} >>\nstream\n${streamBody}\nendstream\nendobj\n`);
    }
    objects[pagesIdx] = `2 0 obj\n<< /Type /Pages /Kids [${pageObjIds.map(id => `${id} 0 R`).join(' ')}] /Count ${pageObjIds.length} >>\nendobj\n`;

    const encoder = new TextEncoder();
    const chunks = [encoder.encode('%PDF-1.4\n')];
    const offsets = [0];
    let byteOffset = chunks[0].length;
    for (const objStr of objects) {
      offsets.push(byteOffset);
      const b = encoder.encode(objStr);
      chunks.push(b);
      byteOffset += b.length;
    }
    const xrefStart = byteOffset;
    let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= objects.length; i++) xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    xref += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
    chunks.push(encoder.encode(xref));

    const totalLen = chunks.reduce((s, c) => s + c.length, 0);
    const pdf = new Uint8Array(totalLen);
    let pos = 0;
    for (const c of chunks) {
      pdf.set(c, pos);
      pos += c.length;
    }
    return pdf;
  }

  root.PermAuditReports = { generateHtml, generatePdf };
})(typeof window !== 'undefined' ? window : globalThis);
