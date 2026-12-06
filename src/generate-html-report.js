/**
 * generate-html-report.js
 * Generates a self-contained, visual HTML audit report for a PermAudit analysis.
 * Pure static HTML/CSS with zero external dependencies (works 100% offline).
 */

export function generateHtmlReport(report) {
  const hasExfiltration = (report.exfiltrationRisks?.length || 0) > 0;
  const hasParseErrors = (report.parseErrors?.length || 0) > 0;
  const hasUnresolved = (report.unresolvedAccesses?.length || 0) > 0;

  let statusBadge = `<span class="badge badge-success">✓ ALL PERMISSIONS SUPPORTED</span>`;
  let statusBannerClass = 'status-safe';

  if (hasExfiltration) {
    statusBadge = `<span class="badge badge-danger">🚨 CRITICAL: POTENTIAL DATA EXFILTRATION DETECTED</span>`;
    statusBannerClass = 'status-danger';
  } else if (hasParseErrors || hasUnresolved) {
    statusBadge = `<span class="badge badge-warning">⚠️ AUDIT INCOMPLETE / DYNAMIC UNRESOLVED</span>`;
    statusBannerClass = 'status-warning';
  } else {
    const hasUnused = report.findings.some(f => f.label === 'potentially-unused');
    const hasUndeclared = report.findings.some(f => f.label === 'detected-usage-not-declared');
    if (hasUndeclared) {
      statusBadge = `<span class="badge badge-danger">🚨 UNDECLARED PERMISSION USAGE</span>`;
      statusBannerClass = 'status-danger';
    } else if (hasUnused) {
      statusBadge = `<span class="badge badge-warning">⚠️ UNUSED PERMISSIONS DETECTED</span>`;
      statusBannerClass = 'status-warning';
    }
  }

  // Findings Rows
  const findingsRows = report.findings
    .map(f => {
      let badgeClass = 'badge-success';
      if (f.label === 'potentially-unused') badgeClass = 'badge-warning';
      if (f.label === 'detected-usage-not-declared') badgeClass = 'badge-danger';
      if (f.label === 'uncertain') badgeClass = 'badge-warning';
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

  // Exfiltration Alert Cards
  let exfiltrationHtml = '';
  if (hasExfiltration) {
    exfiltrationHtml = `
      <section class="section alert-section">
        <h2>🚨 Data Exfiltration Risk Analysis</h2>
        <div class="alert-box">
          ${report.exfiltrationRisks
            .map(
              risk => `
            <div class="risk-card">
              <div class="risk-header">
                <strong>Potential Credential / Data Theft</strong>
                <span class="badge badge-danger">SEVERITY: ${risk.severity.toUpperCase()}</span>
              </div>
              <p>${escapeHtml(risk.description)}</p>
              <div class="risk-meta">
                <div><strong>File:</strong> <code>${escapeHtml(risk.file)}</code></div>
                <div><strong>Sensitive API Read:</strong> <code>${escapeHtml(risk.sources.join(', '))}</code> (Line ${risk.lines.source})</div>
                <div><strong>Outbound Network Call:</strong> <code>${escapeHtml(risk.sinks.join(', '))}</code> (Line ${risk.lines.sink})</div>
              </div>
            </div>
          `
            )
            .join('')}
        </div>
      </section>
    `;
  }

  // Evidence Rows
  const evidenceRows = report.detectedApis
    .map(
      api => `
      <tr>
        <td><code>${escapeHtml(api.file)}</code></td>
        <td>Line ${api.line}, Col ${api.column}</td>
        <td><code>${escapeHtml(api.apiPath)}</code></td>
        <td><code>${escapeHtml(api.requiredPermission ?? 'null')}</code></td>
        <td><span class="method-tag">${escapeHtml(api.detectionMethod)}</span></td>
        <td><span class="conf-tag conf-${api.confidence}">${escapeHtml(api.confidence)}</span></td>
      </tr>
    `
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PermAudit Security Report — ${escapeHtml(report.fixtureId)}</title>
  <style>
    :root {
      --bg: #0f172a;
      --card-bg: #1e293b;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --border: #334155;
      --danger: #ef4444;
      --danger-bg: rgba(239, 68, 68, 0.15);
      --warning: #f59e0b;
      --warning-bg: rgba(245, 158, 11, 0.15);
      --success: #10b981;
      --success-bg: rgba(16, 185, 129, 0.15);
      --info: #3b82f6;
      --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: var(--font);
      line-height: 1.5;
      padding: 2rem 1rem;
    }
    .container {
      max-width: 1100px;
      margin: 0 auto;
    }
    header {
      margin-bottom: 2rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
    }
    h1 { font-size: 1.75rem; font-weight: 700; }
    .status-banner {
      padding: 1.25rem;
      border-radius: 8px;
      margin-bottom: 2rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .status-safe { background: var(--success-bg); border: 1px solid var(--success); }
    .status-warning { background: var(--warning-bg); border: 1px solid var(--warning); }
    .status-danger { background: var(--danger-bg); border: 1px solid var(--danger); }
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }
    .stat-card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.25rem;
      text-align: center;
    }
    .stat-num {
      font-size: 2rem;
      font-weight: 700;
      color: var(--text);
    }
    .stat-label {
      font-size: 0.85rem;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .section {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.5rem;
      margin-bottom: 2rem;
    }
    .section h2 {
      font-size: 1.25rem;
      margin-bottom: 1rem;
      color: var(--text);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
      font-size: 0.95rem;
    }
    th, td {
      padding: 0.75rem 1rem;
      border-bottom: 1px solid var(--border);
    }
    th {
      color: var(--text-muted);
      font-weight: 600;
      background: rgba(0,0,0,0.2);
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      background: rgba(0,0,0,0.3);
      padding: 0.2rem 0.4rem;
      border-radius: 4px;
      font-size: 0.85em;
      color: #38bdf8;
    }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.6rem;
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .badge-success { background: var(--success-bg); color: var(--success); border: 1px solid var(--success); }
    .badge-warning { background: var(--warning-bg); color: var(--warning); border: 1px solid var(--warning); }
    .badge-danger { background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger); }
    .badge-info { background: rgba(59, 130, 246, 0.15); color: var(--info); border: 1px solid var(--info); }
    .risk-card {
      background: rgba(239, 68, 68, 0.08);
      border: 1px solid var(--danger);
      border-radius: 6px;
      padding: 1.25rem;
    }
    .risk-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.75rem;
    }
    .risk-meta {
      margin-top: 0.75rem;
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      font-size: 0.9rem;
    }
    .conf-tag {
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
    }
    .conf-high { color: var(--success); }
    .conf-medium { color: var(--warning); }
    .conf-low { color: var(--danger); }
    .method-tag {
      background: rgba(255,255,255,0.08);
      padding: 0.15rem 0.4rem;
      border-radius: 4px;
      font-size: 0.8rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>🛡️ PermAudit — Extension Security Audit</h1>
        <p style="color: var(--text-muted); font-size: 0.9rem;">Static AST WebExtension Permission & Exfiltration Inspector</p>
      </div>
      <div>
        <strong>Target:</strong> <code>${escapeHtml(report.fixtureId)}</code> |
        <strong>Declared:</strong> <code>${escapeHtml(report.declaredPermissions.join(', ') || 'none')}</code>
      </div>
    </header>

    <div class="status-banner ${statusBannerClass}">
      <div>
        <h3 style="margin-bottom: 0.25rem;">Security Status Assessment</h3>
        <p style="color: var(--text-muted); font-size: 0.9rem;">Static AST analysis verified without code execution.</p>
      </div>
      ${statusBadge}
    </div>

    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-num">${report.detectedApis.length}</div>
        <div class="stat-label">APIs Detected</div>
      </div>
      <div class="stat-card">
        <div class="stat-num">${report.findings.length}</div>
        <div class="stat-label">Permission Findings</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color: ${hasExfiltration ? 'var(--danger)' : 'var(--success)'};">${report.exfiltrationRisks?.length || 0}</div>
        <div class="stat-label">Exfiltration Risks</div>
      </div>
      <div class="stat-card">
        <div class="stat-num">${report.unresolvedAccesses.length}</div>
        <div class="stat-label">Unresolved Dynamic</div>
      </div>
    </div>

    ${exfiltrationHtml}

    <section class="section">
      <h2>📋 Declared vs Detected Permission Findings</h2>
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
          ${findingsRows || '<tr><td colspan="4" style="text-align: center;">No permission findings recorded.</td></tr>'}
        </tbody>
      </table>
    </section>

    <section class="section">
      <h2>🔍 Source Code Evidence Locations</h2>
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
          ${evidenceRows || '<tr><td colspan="6" style="text-align: center;">No WebExtension API calls detected.</td></tr>'}
        </tbody>
      </table>
    </section>

    <footer style="margin-top: 2rem; text-align: center; color: var(--text-muted); font-size: 0.85rem;">
      PermAudit v${escapeHtml(report.prototypeVersion)} • Safe Static AST Evaluation • Acorn Engine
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
