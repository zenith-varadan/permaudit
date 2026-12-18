/**
 * generate-pdf-report.js
 * Pure JS zero-dependency executive PDF 1.4 layout engine for PermAudit.
 * Draws structured cards, risk meter, bordered zebra tables, alert callouts, and footers.
 */

import { computeSecurityProfile } from './risk-scorer.js';

const PAGE_W = 612;
const PAGE_H = 792;
const MARGIN = 40;
const CONTENT_W = PAGE_W - MARGIN * 2; // 532 pt
const FOOTER_Y = 44;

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
  const raw = String(text ?? '');
  if (!raw) return [''];
  const words = raw.split(/\s+/).filter(Boolean);
  const lines = [];
  let line = '';
  for (const w of words) {
    if (!line) {
      if (w.length <= maxChars) {
        line = w;
      } else {
        let rest = w;
        while (rest.length > maxChars) {
          lines.push(rest.slice(0, maxChars));
          rest = rest.slice(maxChars);
        }
        line = rest;
      }
    } else if ((line + ' ' + w).length <= maxChars) {
      line += ' ' + w;
    } else {
      lines.push(line);
      if (w.length <= maxChars) {
        line = w;
      } else {
        let rest = w;
        while (rest.length > maxChars) {
          lines.push(rest.slice(0, maxChars));
          rest = rest.slice(maxChars);
        }
        line = rest;
      }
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

function buildPages(report) {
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

  const versionStr = report.version || report.prototypeVersion || '1.2.0';
  const pages = [];
  let cmds = [];
  let y = PAGE_H - MARGIN;

  function rect(x, bottomY, w, h, { fill, stroke, lineWidth = 0.75 } = {}) {
    if (fill && stroke) {
      cmds.push(`${fill} rg ${stroke} RG ${lineWidth} w ${x.toFixed(1)} ${bottomY.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re B`);
    } else if (fill) {
      cmds.push(`${fill} rg ${x.toFixed(1)} ${bottomY.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f`);
    } else if (stroke) {
      cmds.push(`${stroke} RG ${lineWidth} w ${x.toFixed(1)} ${bottomY.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re S`);
    }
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
    if (badgeText) {
      txt(badgeText, MARGIN + CONTENT_W - badgeText.length * 4.9, y - 10, { font: 'F2', size: 8.5, color: '0.40 0.47 0.56' });
    }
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
    for (const line of bodyLines) {
      txt(line, MARGIN + 12, cy, { font: 'F1', size: 9, color: '0.18 0.23 0.32' });
      cy -= 12;
    }
    if (fixLines.length) {
      cy -= 2;
      for (const fl of fixLines) {
        txt(fl, MARGIN + 12, cy, { font: 'F1', size: 8.5, color: '0.32 0.38 0.48' });
        cy -= 11;
      }
    }
    y = bottomY - 8;
  }

  function drawTable(columns, rows, emptyMsg) {
    const headerH = 22;
    const drawHeader = () => {
      rect(MARGIN, y - headerH, CONTENT_W, headerH, { fill: '0.12 0.17 0.26' });
      let cx = MARGIN + 8;
      for (const col of columns) {
        txt(col.label.toUpperCase(), cx, y - 14, { font: 'F2', size: 7.5, color: '0.94 0.96 0.99' });
        cx += col.width;
      }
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
      const cellLines = columns.map((col, ci) =>
        wrapByWidth(row[ci] ?? '', col.width - 14, col.mono ? 8 : 8.5, Boolean(col.mono))
      );
      const maxLines = Math.max(...cellLines.map(l => l.length));
      const rowH = Math.max(20, maxLines * 11 + 9);

      if (y - rowH < FOOTER_Y + 18) {
        newPage();
        drawHeader();
      }

      const bg = idx % 2 === 1 ? '0.97 0.98 0.99' : '1.00 1.00 1.00';
      rect(MARGIN, y - rowH, CONTENT_W, rowH, { fill: bg, stroke: '0.86 0.89 0.93', lineWidth: 0.5 });

      let cx = MARGIN + 8;
      for (let ci = 0; ci < columns.length; ci++) {
        const col = columns[ci];
        let cy = y - 13;
        for (const line of cellLines[ci]) {
          txt(line, cx, cy, {
            font: col.mono ? 'F3' : col.bold ? 'F2' : 'F1',
            size: col.mono ? 8 : 8.5,
            color: col.color || '0.12 0.16 0.24',
          });
          cy -= 11;
        }
        cx += col.width;
      }
      y -= rowH;
    });
    y -= 8;
  }

  // ── 1. Top Executive Header Band ──────────────────────────────────────────────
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

  // ── 2. Security Profile Card (Score Box + Horizontal Meter + 4 Category Chips) ─
  const theme = scoreTheme(profile.score);
  const summaryLines = wrapByWidth(profile.summary, 390, 9);
  const profileCardH = Math.max(106, 76 + summaryLines.length * 12);
  const cardBottom = y - profileCardH;
  rect(MARGIN, cardBottom, CONTENT_W, profileCardH, { fill: '0.97 0.98 0.99', stroke: '0.82 0.86 0.91', lineWidth: 0.8 });

  // Score Box (left)
  rect(MARGIN + 12, y - 64, 96, 52, { fill: theme.tint, stroke: theme.rgb, lineWidth: 1.4 });
  txt(`${profile.score}`, MARGIN + 24, y - 34, { font: 'F2', size: 22, color: theme.rgb });
  txt('/ 100', MARGIN + 60, y - 33, { font: 'F1', size: 9, color: '0.38 0.44 0.54' });
  txt(profile.riskLabel, MARGIN + 22, y - 52, { font: 'F2', size: 8.2, color: theme.rgb });

  // Hidden/compact readable text token for automated inspection + human label
  txt(`SECURITY PROFILE: ${profile.riskLabel} (${profile.score}/100, Grade ${profile.grade})`, MARGIN + 122, y - 22, { font: 'F2', size: 10, color: '0.07 0.12 0.22' });

  // Horizontal Risk Meter Bar
  const trackX = MARGIN + 122;
  const trackW = CONTENT_W - 136;
  rect(trackX, y - 34, trackW, 6, { fill: '0.87 0.90 0.94' });
  if (profile.score > 0) {
    rect(trackX, y - 34, Math.max(6, (trackW * profile.score) / 100), 6, { fill: theme.rgb });
  }

  let sy = y - 48;
  for (const sl of summaryLines) {
    txt(sl, trackX, sy, { font: 'F1', size: 8.8, color: '0.28 0.34 0.44' });
    sy -= 11.5;
  }

  // 4 Category Chips across bottom of card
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

  // ── 3. KPI Strip (4 Equal Stat Boxes) ─────────────────────────────────────────
  const exfils = (report.exfiltrationRisks || []).filter(r => r.severity !== 'medium');
  const injections = (report.injectionRisks || []).filter(r => r.severity === 'critical' || r.severity === 'high');
  const findings = report.findings || [];
  const apis = report.detectedApis || [];
  const highRiskSet = new Set(['cookies', 'history', 'webRequest', 'webRequestBlocking', 'proxy', 'management', 'browsingData', 'privacy', 'nativeMessaging', 'debugger', 'userScripts', 'bookmarks', 'topSites', 'identity']);
  const undeclaredSet = new Set(findings.filter(f => f.label === 'detected-usage-not-declared').map(f => f.permission));
  const riskyApis = apis.filter(a => (a.requiredPermission && (undeclaredSet.has(a.requiredPermission) || highRiskSet.has(a.requiredPermission))) || (a.confidence && a.confidence !== 'high'));
  const omittedCount = Math.max(0, apis.length - riskyApis.length);
  const findOrder = { 'detected-usage-not-declared': 0, 'potentially-unused': 1, uncertain: 2, 'supported-by-detected-usage': 3, info: 4, 'unmapped-api': 5 };
  const sortedFindings = [...findings].sort((a, b) => (findOrder[a.label] ?? 9) - (findOrder[b.label] ?? 9));
  const kpis = [
    { label: 'THREAT SCORE', val: `${profile.score}/100`, col: theme.rgb },
    { label: 'DATA LEAK THREATS', val: String(exfils.length), col: exfils.length ? '0.84 0.14 0.20' : '0.02 0.58 0.40' },
    { label: 'RISKY INJECTIONS', val: String(injections.length), col: injections.length ? '0.82 0.46 0.02' : '0.02 0.58 0.40' },
    { label: 'APIS SCANNED', val: String(apis.length), col: '0.07 0.12 0.22' },
  ];
  const kpiH = 42;
  kpis.forEach((k, i) => {
    const kx = MARGIN + i * (chipW + chipGap);
    rect(kx, y - kpiH, chipW, kpiH, { fill: '1 1 1', stroke: '0.84 0.88 0.92', lineWidth: 0.7 });
    txt(k.val, kx + 10, y - 22, { font: 'F2', size: 15, color: k.col });
    txt(k.label, kx + 10, y - 35, { font: 'F2', size: 6.8, color: '0.45 0.51 0.60' });
  });
  y -= kpiH + 10;

  // Declared Manifest Snapshot
  const declApisStr = (report.declaredPermissions || []).join(', ') || 'none';
  const declHostsStr = (report.hostPermissions || []).join(', ') || 'none';
  txt(`Declared Permissions: ${declApisStr}`, MARGIN, y - 6, { font: 'F1', size: 8.5, color: '0.30 0.36 0.46' });
  txt(`Declared Hosts: ${declHostsStr}`, MARGIN, y - 18, { font: 'F1', size: 8.5, color: '0.30 0.36 0.46' });
  y -= 28;

  // ── 4. Exfiltration & Toxic Injection Alerts ──────────────────────────────────
  if (exfils.length > 0) {
    drawSectionTitle('Data Exfiltration Alerts', `${exfils.length} Alert(s)`);
    for (const r of exfils) {
      drawCallout({
        title: `${r.scope === 'cross-file' ? 'Cross-File Data Flow' : 'Intra-File Data Exfiltration'} (${r.file})`,
        badge: String(r.severity || 'high').toUpperCase(),
        body: r.description,
        fix: `Source: ${(r.sources || []).join(', ')} (L${r.lines?.source ?? 1}) -> Sink: ${(r.sinks || []).join(', ')} (L${r.lines?.sink ?? 1})`,
        isCritical: true,
      });
    }
  }

  if (injections.length > 0) {
    drawSectionTitle('Toxic Code & HTML Injection Risks', `${injections.length} Finding(s)`);
    for (const inj of injections) {
      drawCallout({
        title: `${inj.sink} — ${inj.file} (Line ${inj.line})`,
        badge: String(inj.severity || 'high').toUpperCase(),
        body: inj.description,
        fix: inj.remediation,
        isCritical: inj.severity === 'critical',
      });
    }
  }

  // ── 5. Host & Manifest Surface Table ──────────────────────────────────────────
  const hostFindings = report.hostFindings || [];
  if (hostFindings.length > 0 || (report.hostPermissions || []).length > 0) {
    drawSectionTitle('Host & Manifest Surface Analysis', `${hostFindings.length} Pattern(s)`);
    drawTable(
      [
        { label: 'Scope', width: 105, mono: true },
        { label: 'Pattern', width: 125, mono: true },
        { label: 'Assessment', width: 302 },
      ],
      hostFindings.map(h => [h.type, h.declared, h.description]),
      'No overly broad host permissions or content-script patterns detected.'
    );
  }

  // ── 6. Permission Decisions Table ─────────────────────────────────────────────
  drawSectionTitle('Permission Verification Decisions', `${sortedFindings.length} Item(s)`);
  drawTable(
    [
      { label: 'Permission', width: 84, mono: true, bold: true },
      { label: 'Status', width: 156, mono: true },
      { label: 'Explanation', width: 292 },
    ],
    sortedFindings.map(f => [f.permission ?? 'n/a', f.label, f.description]),
    'No declared or detected permission findings recorded.'
  );

  // ── 7. Risky / Sensitive API Evidence Table ───────────────────────────────────
  drawSectionTitle('Risky & Sensitive API Calls', `${riskyApis.length} shown (${omittedCount} routine omitted)`);
  drawTable(
    [
      { label: 'Location', width: 118, mono: true },
      { label: 'API Path', width: 190, mono: true },
      { label: 'Method', width: 114, mono: true },
      { label: 'Confidence', width: 110, bold: true },
    ],
    riskyApis.slice(0, 60).map(a => [`${a.file}:${a.line}`, a.apiPath, a.detectionMethod, a.confidence]),
    apis.length > 0 ? `No risky API threats found (${apis.length} routine API calls omitted).` : 'No WebExtension API calls detected in analyzed code.'
  );

  pages.push(cmds);

  // Add Page Footers with total page count
  const totalPages = pages.length;
  return pages.map((pageCmds, i) => {
    const out = [...pageCmds];
    out.push(`0.84 0.88 0.93 RG 0.75 w ${MARGIN} ${FOOTER_Y + 12} m ${PAGE_W - MARGIN} ${FOOTER_Y + 12} l S`);
    out.push(`BT /F1 8 Tf 0.45 0.51 0.60 rg ${MARGIN} ${FOOTER_Y} Td (${escPdf(`PermAudit v${versionStr} | Offline Static AST Analysis | Zero Code Execution`)}) Tj ET`);
    const pLabel = `Page ${i + 1} of ${totalPages}`;
    out.push(`BT /F2 8 Tf 0.45 0.51 0.60 rg ${(PAGE_W - MARGIN - pLabel.length * 4.5).toFixed(1)} ${FOOTER_Y} Td (${escPdf(pLabel)}) Tj ET`);
    return out.join('\n');
  });
}

/**
 * Generate a multi-page PDF 1.4 binary document from a PermAudit report.
 * @param {object} report
 * @returns {Uint8Array}
 */
export function generatePdfReport(report) {
  const pageStreams = buildPages(report);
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
