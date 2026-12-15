/**
 * extension/reports.js
 * Offline HTML and PDF 1.4 report generator for the PermAudit browser extension.
 * Zero external requests, zero inline scripts.
 */

(function (root) {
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
    if (score >= 50) return '#f97316';
    if (score >= 25) return 'var(--warning)';
    if (score > 0) return 'var(--info)';
    return 'var(--success)';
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
      categories: {},
      highlights: [],
    };
    const exfiltrationRisks = report.exfiltrationRisks || [];
    const injectionRisks = report.injectionRisks || [];
    const hostFindings = report.hostFindings || [];
    const parseErrors = report.parseErrors || [];
    const unresolvedAccesses = report.unresolvedAccesses || [];
    const detectedApis = report.detectedApis || [];
    const findings = report.findings || [];
    const skippedVendors = report.skippedVendorFiles || [];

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
    const categoryBarsHtml = [
      { label: 'Permissions Hygiene', data: categories.permissions },
      { label: 'Host & Surface Scope', data: categories.hostAccess },
      { label: 'Data Leak Risk', data: categories.exfiltration },
      { label: 'Toxic Injection Risk', data: categories.injection },
    ]
      .map(cat => {
        const val = cat.data?.score ?? 0;
        const pts = cat.data?.points ?? 0;
        const maxPts = cat.data?.maxPoints ?? 25;
        return `
          <div class="cat-item">
            <div class="cat-head"><span>${escapeHtml(cat.label)}</span><strong>${pts}/${maxPts} pts</strong></div>
            <div class="bar-track"><div class="bar-fill" style="width:${val}%;background:${scoreColorVar(val)};"></div></div>
          </div>`;
      })
      .join('');

    const highlightsHtml =
      profile.highlights && profile.highlights.length > 0
        ? `<ul class="highlights-list">${profile.highlights.map(h => `<li>${escapeHtml(h)}</li>`).join('')}</ul>`
        : '<p class="muted-note">No over-privileged permissions, broad host exposures, or toxic sinks were flagged.</p>';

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

    const evidenceRows = detectedApis
      .map(
        a => `<tr><td><code>${escapeHtml(a.file)}</code></td><td>Line ${a.line}, Col ${a.column}</td><td><code>${escapeHtml(a.apiPath)}</code></td><td><code>${escapeHtml(a.requiredPermission ?? 'null')}</code></td><td><span class="method-tag">${escapeHtml(a.detectionMethod)}</span></td><td><span class="conf-tag conf-${escapeHtml(a.confidence)}">${escapeHtml(a.confidence)}</span></td></tr>`
      )
      .join('');

    const vendorNote =
      skippedVendors.length > 0
        ? `<p class="muted-note" style="margin-top:0.75rem;">Fast-path vendor skip: ${skippedVendors.length} large library file(s) skipped.</p>`
        : '';

    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>PermAudit Security Report — ${escapeHtml(report.fixtureId)}</title>
<style>
:root{--bg:#0b0e14;--card-bg:#121722;--card-elev:#171d2b;--text:#f1f5f9;--text-muted:#94a3b8;--border:#263043;--danger:#ef4444;--danger-bg:rgba(239,68,68,0.12);--warning:#f59e0b;--warning-bg:rgba(245,158,11,0.12);--success:#10b981;--success-bg:rgba(16,185,129,0.12);--info:#38bdf8;--font:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
*{box-sizing:border-box;margin:0;padding:0}
body{background:radial-gradient(circle at top center,#141b29 0%,var(--bg) 60%);color:var(--text);font-family:var(--font);line-height:1.55;padding:2rem 1rem}
.container{max-width:1080px;margin:0 auto}
header{background:var(--card-bg);border:1px solid var(--border);border-radius:14px;padding:1.5rem 1.75rem;margin-bottom:1.25rem;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:1rem}
.brand-title{font-size:1.55rem;font-weight:700}.brand-sub{color:var(--text-muted);font-size:0.9rem;margin-top:0.2rem}
.target-meta{display:flex;flex-direction:column;align-items:flex-end;gap:0.3rem;font-size:0.88rem}
.status-banner{padding:1.1rem 1.4rem;border-radius:12px;margin-bottom:1.25rem;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem}
.status-safe{background:var(--success-bg);border:1px solid var(--success)}.status-warning{background:var(--warning-bg);border:1px solid var(--warning)}.status-danger{background:var(--danger-bg);border:1px solid var(--danger)}
.profile-grid{display:grid;grid-template-columns:260px 1fr;gap:1.25rem;margin-bottom:1.25rem}
.score-card,.breakdown-card{background:var(--card-bg);border:1px solid var(--border);border-radius:14px;padding:1.4rem}
.score-card{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.score-ring{width:112px;height:112px;border-radius:50%;border:6px solid ${scoreAccent};background:var(--card-elev);display:flex;flex-direction:column;align-items:center;justify-content:center;margin-bottom:0.85rem}
.score-val{font-size:2.1rem;font-weight:800;line-height:1;color:${scoreAccent}}.score-max{font-size:0.75rem;color:var(--text-muted);margin-top:0.2rem}.score-grade{font-size:1rem;font-weight:700;color:${scoreAccent}}
.cat-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.9rem 1.25rem;margin-bottom:1rem}
.cat-head{display:flex;justify-content:space-between;font-size:0.85rem;margin-bottom:0.35rem}
.bar-track{height:8px;border-radius:999px;background:#1e2636;overflow:hidden}.bar-fill{height:100%;border-radius:999px}
.highlights-list{padding-left:1.2rem;font-size:0.9rem}.highlights-list li{margin-bottom:0.25rem}.muted-note{color:var(--text-muted);font-size:0.86rem}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:0.9rem;margin-bottom:1.25rem}
.stat-card{background:var(--card-bg);border:1px solid var(--border);border-radius:12px;padding:1rem;text-align:center}
.stat-num{font-size:1.75rem;font-weight:700}.stat-label{font-size:0.78rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-top:0.2rem}
.section{background:var(--card-bg);border:1px solid var(--border);border-radius:14px;padding:1.4rem;margin-bottom:1.25rem;page-break-inside:avoid}
.section-head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:1rem}
.section h2{font-size:1.15rem;font-weight:600}.stack{display:flex;flex-direction:column;gap:0.75rem}
.alert-card{border-radius:10px;padding:1rem 1.15rem;border:1px solid var(--border)}.alert-danger{background:var(--danger-bg);border-color:var(--danger)}.alert-warning{background:var(--warning-bg);border-color:var(--warning)}
.alert-head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.5rem}
.meta-grid{display:flex;flex-wrap:wrap;gap:0.75rem 1.5rem;margin-top:0.55rem;font-size:0.88rem}.fix-tip{margin-top:0.5rem;font-size:0.86rem;color:#cbd5e1}
table{width:100%;border-collapse:collapse;text-align:left;font-size:0.9rem}th,td{padding:0.65rem 0.85rem;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--text-muted);font-weight:600;background:var(--card-elev);font-size:0.8rem;text-transform:uppercase}.empty-cell{text-align:center;color:var(--text-muted);padding:1.25rem}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;background:rgba(15,23,42,0.7);border:1px solid rgba(148,163,184,0.16);padding:0.12rem 0.38rem;border-radius:5px;font-size:0.84em;color:#7dd3fc;word-break:break-word}
.badge{display:inline-block;padding:0.25rem 0.65rem;border-radius:9999px;font-size:0.73rem;font-weight:700;text-transform:uppercase}
.badge-success{background:var(--success-bg);color:var(--success);border:1px solid var(--success)}.badge-warning{background:var(--warning-bg);color:var(--warning);border:1px solid var(--warning)}
.badge-danger{background:var(--danger-bg);color:var(--danger);border:1px solid var(--danger)}.badge-info{background:rgba(56,189,248,0.14);color:var(--info);border:1px solid var(--info)}
.conf-tag{font-size:0.75rem;font-weight:700;text-transform:uppercase}.conf-high{color:var(--success)}.conf-medium{color:var(--warning)}.conf-low{color:var(--danger)}
.method-tag{background:rgba(255,255,255,0.08);padding:0.15rem 0.45rem;border-radius:5px;font-size:0.78rem}
@media (max-width:760px){.profile-grid,.cat-grid{grid-template-columns:1fr}.target-meta{align-items:flex-start}}
@media print{body{background:#fff;color:#0f172a;padding:0}header,.score-card,.breakdown-card,.stat-card,.section{background:#fff;border-color:#cbd5e1}th{background:#f1f5f9;color:#334155}code{background:#f1f5f9;color:#0369a1;border-color:#cbd5e1}.muted-note,.brand-sub,.stat-label{color:#475569}}
</style></head>
<body><div class="container">
<header><div><div class="brand-title">PermAudit Security Report</div><div class="brand-sub">Offline Static AST WebExtension Permission, Exfiltration &amp; Injection Inspector</div></div>
<div class="target-meta"><div><strong>Target:</strong> <code>${escapeHtml(report.fixtureId)}</code></div><div><strong>Declared APIs:</strong> <code>${escapeHtml((report.declaredPermissions || []).join(', ') || 'none')}</code></div></div></header>
<div class="status-banner ${statusBannerClass}"><div><strong>Security Verdict</strong><div class="muted-note">${escapeHtml(profile.summary)}</div></div>${statusBadge}</div>
<div class="profile-grid">
<div class="score-card"><div class="score-ring"><div class="score-val">${profile.score}</div><div class="score-max">/ 100 RISK</div></div><div class="score-grade">${escapeHtml(profile.riskLabel)}</div><div class="muted-note" style="margin-top:0.25rem;">Security Grade: <strong>${escapeHtml(profile.grade)}</strong></div></div>
<div class="breakdown-card"><h2 style="font-size:1.05rem;margin-bottom:0.85rem;">Security Profile Breakdown</h2><div class="cat-grid">${categoryBarsHtml}</div>${highlightsHtml}${vendorNote}</div>
</div>
<div class="stats-grid">
<div class="stat-card"><div class="stat-num">${detectedApis.length}</div><div class="stat-label">APIs Detected</div></div>
<div class="stat-card"><div class="stat-num">${findings.length}</div><div class="stat-label">Permission Findings</div></div>
<div class="stat-card"><div class="stat-num" style="color:${hasExfil ? 'var(--danger)' : 'var(--success)'};">${exfiltrationRisks.length}</div><div class="stat-label">Exfiltration Risks</div></div>
<div class="stat-card"><div class="stat-num" style="color:${hasInj ? 'var(--warning)' : 'var(--success)'};">${injectionRisks.length}</div><div class="stat-label">Injection Risks</div></div>
</div>
${exfiltrationHtml}${injectionHtml}${hostSectionHtml}
<section class="section"><div class="section-head"><h2>Declared vs Detected Permission Findings</h2></div><table><thead><tr><th>Permission</th><th>Finding Label</th><th>Explanation</th><th>Evidence</th></tr></thead><tbody>${findingsRows || '<tr><td colspan="4" class="empty-cell">No permission findings recorded.</td></tr>'}</tbody></table></section>
<section class="section"><div class="section-head"><h2>Source Code Evidence Locations</h2></div><table><thead><tr><th>File</th><th>Location</th><th>API Member Path</th><th>Mapped Permission</th><th>Detection Method</th><th>Confidence</th></tr></thead><tbody>${evidenceRows || '<tr><td colspan="6" class="empty-cell">No WebExtension API calls detected.</td></tr>'}</tbody></table></section>
<footer style="margin-top:1.5rem;text-align:center;color:var(--text-muted);font-size:0.84rem;">PermAudit v${escapeHtml(report.version || '1.1.0')} &bull; Safe Static AST Analysis &bull; Zero Code Execution &bull; Print-ready for PDF</footer>
</div></body></html>`;
  }

  function sanitizePdfText(str) {
    return String(str ?? '')
      .replace(/[^\x20-\x7E]/g, ' ')
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');
  }

  function wrapText(text, maxChars = 84) {
    const words = String(text ?? '').split(/\s+/).filter(Boolean);
    const lines = [];
    let current = '';
    for (const word of words) {
      if ((current + (current ? ' ' : '') + word).length > maxChars) {
        if (current) lines.push(current);
        current = word.length > maxChars ? word.slice(0, maxChars) : word;
      } else {
        current += (current ? ' ' : '') + word;
      }
    }
    if (current) lines.push(current);
    return lines.length > 0 ? lines : [''];
  }

  function generatePdf(report) {
    const profile = report.securityProfile || { score: 0, grade: 'Safe', riskLabel: 'SAFE', summary: 'Clean', categories: {}, highlights: [] };
    const pages = [];
    let cmds = [];
    let y = 740;

    function ensureSpace(needed = 24) {
      if (y - needed < 52) {
        pages.push(cmds.join('\n'));
        cmds = [];
        y = 750;
        addLine('PermAudit Security Report (cont.)', { font: 'F2', size: 10, color: '0.45 0.50 0.58' });
        y -= 6;
      }
    }
    function addLine(text, { font = 'F1', size = 10, x = 48, color = '0.10 0.14 0.22', gap = 14 } = {}) {
      ensureSpace(gap + 4);
      cmds.push(`BT /${font} ${size} Tf ${color} rg ${x} ${y} Td (${sanitizePdfText(text)}) Tj ET`);
      y -= gap;
    }
    function addSection(title) {
      ensureSpace(34);
      y -= 6;
      cmds.push(`0.86 0.90 0.95 RG 1 w 48 ${y + 10} m 564 ${y + 10} l S`);
      addLine(title, { font: 'F2', size: 12, color: '0.07 0.22 0.45', gap: 18 });
    }
    function addWrapped(prefix, body, indent = 48) {
      const wrapped = wrapText(`${prefix}${body}`, 84);
      for (let i = 0; i < wrapped.length; i++) {
        addLine(wrapped[i], { font: 'F1', size: 9.5, x: i === 0 ? indent : indent + 10, gap: 13 });
      }
    }

    cmds.push('0.07 0.09 0.15 rg 48 704 516 56 re f');
    cmds.push('BT /F2 17 Tf 0.96 0.98 1.00 rg 62 736 Td (PermAudit Security Audit Report) Tj ET');
    cmds.push(`BT /F1 9.5 Tf 0.68 0.76 0.88 rg 62 718 Td (${sanitizePdfText(`Version ${report.version || '1.1.0'} | Target: ${report.fixtureId} | Offline Static AST Analysis`)}) Tj ET`);
    y = 684;

    const scoreColor =
      profile.score >= 75 ? '0.80 0.15 0.18' :
      profile.score >= 50 ? '0.85 0.40 0.08' :
      profile.score >= 25 ? '0.78 0.50 0.05' :
      '0.06 0.52 0.34';
    addLine(`SECURITY PROFILE: ${profile.riskLabel} (${profile.score}/100)  [Grade: ${profile.grade}]`, { font: 'F2', size: 12, color: scoreColor, gap: 16 });
    addWrapped('Summary: ', profile.summary);
    const cats = profile.categories || {};
    addLine(`Category Points -> Permissions: ${cats.permissions?.points ?? 0}/35 | Hosts: ${cats.hostAccess?.points ?? 0}/25 | Data Leak: ${cats.exfiltration?.points ?? 0}/40 | Injection: ${cats.injection?.points ?? 0}/35`, { font: 'F3', size: 8.5, color: '0.25 0.30 0.40', gap: 15 });
    addWrapped('Declared API Permissions: ', (report.declaredPermissions || []).join(', ') || 'none');
    addWrapped('Declared Host Patterns: ', (report.hostPermissions || []).join(', ') || 'none');

    if (profile.highlights?.length) {
      addSection('Key Security Highlights');
      profile.highlights.forEach(h => addWrapped('- ', h));
    }

    const exfils = report.exfiltrationRisks || [];
    addSection(`Data Exfiltration Alerts (${exfils.length})`);
    if (!exfils.length) addLine('No intra-file or cross-file data exfiltration flows detected.', { color: '0.06 0.52 0.34' });
    else exfils.forEach(r => addWrapped(`[${String(r.severity || 'high').toUpperCase()}] ${r.file}: `, r.description));

    const injections = report.injectionRisks || [];
    addSection(`Toxic Code & HTML Injection Risks (${injections.length})`);
    if (!injections.length) addLine('No eval, Function(), dynamic executeScript, remote script, or DOM XSS sinks detected.', { color: '0.06 0.52 0.34' });
    else injections.forEach(inj => addWrapped(`[${String(inj.severity || 'high').toUpperCase()}] ${inj.file} L${inj.line} (${inj.sink}): `, inj.description));

    const hostFindings = report.hostFindings || [];
    addSection(`Host & Manifest Attack Surface (${hostFindings.length})`);
    if (!hostFindings.length) addLine('No overly broad host permissions or content script match patterns detected.');
    else hostFindings.forEach(h => addWrapped(`[${h.type}] ${h.declared}: `, h.description));

    const findings = report.findings || [];
    addSection(`Permission Verification Findings (${findings.length})`);
    if (!findings.length) addLine('No permission findings recorded.');
    else findings.forEach(f => addWrapped(`[${f.label}] ${f.permission ?? 'n/a'}: `, f.description));

    const apis = report.detectedApis || [];
    addSection(`Detected API Evidence (${apis.length} calls)`);
    if (!apis.length) addLine('No WebExtension API calls detected.');
    else {
      apis.slice(0, 60).forEach(api => addLine(`${api.file}:${api.line}  ${api.apiPath}  [${api.detectionMethod} / ${api.confidence}] -> perm:${api.requiredPermission ?? 'none'}`, { font: 'F3', size: 8.5, gap: 12 }));
      if (apis.length > 60) addLine(`... plus ${apis.length - 60} additional API call(s).`, { size: 9 });
    }

    pages.push(cmds.join('\n'));

    const objects = [];
    const pageObjIds = [];
    objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
    const pagesIdx = objects.length;
    objects.push('');
    objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
    objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');
    objects.push('5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n');

    let nextId = 6;
    for (const streamBody of pages) {
      const pageId = nextId++;
      const contentId = nextId++;
      pageObjIds.push(pageId);
      const streamBytes = new TextEncoder().encode(streamBody);
      objects.push(`${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`);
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
