/**
 * generate-pdf-report.js
 * Pure JavaScript zero-dependency PDF 1.4 generator for PermAudit security reports.
 * Produces a deterministic, multi-page, readable PDF byte buffer (Uint8Array) offline.
 */

import { computeSecurityProfile } from './risk-scorer.js';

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

function buildPageStreams(report) {
  const profile =
    report.securityProfile ||
    computeSecurityProfile({
      declaredPermissions: report.declaredPermissions || [],
      hostPermissions: report.hostPermissions || [],
      findings: report.findings || [],
      hostFindings: report.hostFindings || [],
      exfiltrationRisks: report.exfiltrationRisks || [],
      injectionRisks: report.injectionRisks || [],
      parseErrors: report.parseErrors || [],
      unresolvedAccesses: report.unresolvedAccesses || [],
    });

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

  function addWrapped(prefix, body, { indent = 48, maxChars = 84 } = {}) {
    const wrapped = wrapText(`${prefix}${body}`, maxChars);
    for (let i = 0; i < wrapped.length; i++) {
      addLine(wrapped[i], { font: 'F1', size: 9.5, x: i === 0 ? indent : indent + 10, gap: 13 });
    }
  }

  // Header Banner
  cmds.push('0.07 0.09 0.15 rg 48 704 516 56 re f');
  cmds.push('BT /F2 17 Tf 0.96 0.98 1.00 rg 62 736 Td (PermAudit Security Audit Report) Tj ET');
  const versionStr = report.version || report.prototypeVersion || '1.1.0';
  cmds.push(`BT /F1 9.5 Tf 0.68 0.76 0.88 rg 62 718 Td (${sanitizePdfText(`Version ${versionStr} | Target: ${report.fixtureId} | Offline Static AST Analysis`)}) Tj ET`);
  y = 684;

  // Risk Score Summary Box
  const scoreColor =
    profile.score >= 75 ? '0.80 0.15 0.18' :
    profile.score >= 50 ? '0.85 0.40 0.08' :
    profile.score >= 25 ? '0.78 0.50 0.05' :
    '0.06 0.52 0.34';

  addLine(`SECURITY PROFILE: ${profile.riskLabel} (${profile.score}/100)  [Grade: ${profile.grade}]`, {
    font: 'F2',
    size: 12,
    color: scoreColor,
    gap: 16,
  });
  addWrapped('Summary: ', profile.summary);

  const cats = profile.categories || {};
  addLine(
    `Category Points -> Permissions: ${cats.permissions?.points ?? 0}/35 | Hosts: ${cats.hostAccess?.points ?? 0}/25 | Data Leak: ${cats.exfiltration?.points ?? 0}/40 | Injection: ${cats.injection?.points ?? 0}/35`,
    { font: 'F3', size: 8.5, color: '0.25 0.30 0.40', gap: 15 }
  );
  addWrapped('Declared API Permissions: ', (report.declaredPermissions || []).join(', ') || 'none');
  addWrapped('Declared Host Patterns: ', (report.hostPermissions || []).join(', ') || 'none');

  if (profile.highlights?.length > 0) {
    addSection('Key Security Highlights');
    for (const h of profile.highlights) {
      addWrapped('- ', h);
    }
  }

  // Exfiltration Risks
  const exfils = report.exfiltrationRisks || [];
  addSection(`Data Exfiltration Alerts (${exfils.length})`);
  if (exfils.length === 0) {
    addLine('No intra-file or cross-file data exfiltration flows detected.', { color: '0.06 0.52 0.34' });
  } else {
    for (const r of exfils) {
      addWrapped(`[${String(r.severity || 'high').toUpperCase()}] ${r.file}: `, r.description);
    }
  }

  // Toxic Injection Risks
  const injections = report.injectionRisks || [];
  addSection(`Toxic Code & HTML Injection Risks (${injections.length})`);
  if (injections.length === 0) {
    addLine('No eval, Function(), dynamic executeScript, remote script, or DOM XSS sinks detected.', { color: '0.06 0.52 0.34' });
  } else {
    for (const inj of injections) {
      addWrapped(`[${String(inj.severity || 'high').toUpperCase()}] ${inj.file} L${inj.line} (${inj.sink}): `, inj.description);
    }
  }

  // Host & Surface Findings
  const hostFindings = report.hostFindings || [];
  addSection(`Host & Manifest Attack Surface (${hostFindings.length})`);
  if (hostFindings.length === 0) {
    addLine('No overly broad host permissions or content script match patterns detected.');
  } else {
    for (const h of hostFindings) {
      addWrapped(`[${h.type}] ${h.declared}: `, h.description);
    }
  }

  // Permission Findings
  const findings = report.findings || [];
  addSection(`Permission Verification Findings (${findings.length})`);
  if (findings.length === 0) {
    addLine('No permission findings recorded.');
  } else {
    for (const f of findings) {
      addWrapped(`[${f.label}] ${f.permission ?? 'n/a'}: `, f.description);
    }
  }

  // Evidence Summary
  const apis = report.detectedApis || [];
  addSection(`Detected API Evidence (${apis.length} calls)`);
  if (apis.length === 0) {
    addLine('No WebExtension API calls detected.');
  } else {
    for (const api of apis.slice(0, 60)) {
      addLine(
        `${api.file}:${api.line}  ${api.apiPath}  [${api.detectionMethod} / ${api.confidence}] -> perm:${api.requiredPermission ?? 'none'}`,
        { font: 'F3', size: 8.5, gap: 12 }
      );
    }
    if (apis.length > 60) {
      addLine(`... plus ${apis.length - 60} additional API call(s) (see JSON/HTML export for complete list).`, { size: 9 });
    }
  }

  pages.push(cmds.join('\n'));
  return pages;
}

/**
 * Generate a valid multi-page PDF 1.4 binary document from a PermAudit report.
 * @param {object} report
 * @returns {Uint8Array}
 */
export function generatePdfReport(report) {
  const pageStreams = buildPageStreams(report);
  const objects = [];

  // Object 1: Catalog, Object 2: Pages, Objects 3..5: Standard Type1 Fonts
  const fontObjStart = 3;
  const pageStart = 6;
  const pageObjIds = [];

  objects.push(`1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n`);
  const placeholderPagesIndex = objects.length;
  objects.push(''); // placeholder for 2 0 obj

  objects.push(`3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n`);
  objects.push(`4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n`);
  objects.push(`5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n`);

  let nextId = pageStart;
  for (const streamBody of pageStreams) {
    const pageId = nextId++;
    const contentId = nextId++;
    pageObjIds.push(pageId);

    const streamBytes = new TextEncoder().encode(streamBody);
    objects.push(
      `${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${fontObjStart} 0 R /F2 ${fontObjStart + 1} 0 R /F3 ${fontObjStart + 2} 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`
    );
    objects.push(
      `${contentId} 0 obj\n<< /Length ${streamBytes.length} >>\nstream\n${streamBody}\nendstream\nendobj\n`
    );
  }

  const kids = pageObjIds.map(id => `${id} 0 R`).join(' ');
  objects[placeholderPagesIndex] = `2 0 obj\n<< /Type /Pages /Kids [${kids}] /Count ${pageObjIds.length} >>\nendobj\n`;

  const encoder = new TextEncoder();
  const chunks = [encoder.encode('%PDF-1.4\n')];
  const offsets = [0];
  let byteOffset = chunks[0].length;

  for (const objStr of objects) {
    offsets.push(byteOffset);
    const bytes = encoder.encode(objStr);
    chunks.push(bytes);
    byteOffset += bytes.length;
  }

  const xrefStart = byteOffset;
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
  chunks.push(encoder.encode(xref));

  const totalLen = chunks.reduce((sum, c) => sum + c.length, 0);
  const pdf = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    pdf.set(c, pos);
    pos += c.length;
  }
  return pdf;
}
