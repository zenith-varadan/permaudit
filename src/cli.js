/**
 * cli.js
 * Command-line entry point for PermAudit v1.2.0.
 * Usage:
 *   node src/cli.js <directory | file.xpi | file.crx | file.zip> [--html] [--pdf]
 *   node src/cli.js --store <AMO-URL/slug | CWS-URL/ID | direct-package-URL> [--html] [--pdf]
 *
 * Prints a JSON report and a concise text summary.
 * Never executes extension source code.
 */

import { analyzeFixture, analyzeExtensionPackage } from './analyze-fixture.js';
import { unpackArchive } from './unpack.js';
import { fetchPublicExtension } from './store-fetch.js';
import { serializeReport } from './report-json.js';
import { generateHtmlReport } from './generate-html-report.js';
import { generatePdfReport } from './generate-pdf-report.js';
import { resolve } from 'path';
import { readFileSync, statSync, writeFileSync } from 'fs';

const args = process.argv.slice(2);
const wantsHtml = args.includes('--html');
const wantsPdf = args.includes('--pdf');

let storeTarget = null;
const positional = [];

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '--html' || arg === '--pdf') continue;
  if (arg === '--store') {
    storeTarget = args[i + 1] || null;
    i += 1;
    continue;
  }
  if (arg.startsWith('--store=')) {
    storeTarget = arg.slice('--store='.length);
    continue;
  }
  if (!arg.startsWith('--')) {
    positional.push(arg);
  }
}

const targetPath = positional[0];

if (!storeTarget && !targetPath) {
  console.error('Usage:');
  console.error('  node src/cli.js <directory | file.xpi | file.crx | file.zip> [--html] [--pdf]');
  console.error('  node src/cli.js --store <AMO-URL/slug | CWS-URL/ID | direct-URL> [--html] [--pdf]');
  process.exit(1);
}

let report;
const timing = {};
try {
  if (storeTarget) {
    console.error(`[Public Store] Fetching ${storeTarget} ...`);
    const fetched = await fetchPublicExtension(storeTarget);
    timing.fetchMs = fetched.timing?.fetchMs;
    const unpackStart = performance.now();
    const unpacked = await unpackArchive(fetched.buffer);
    timing.unpackMs = Math.round(performance.now() - unpackStart);
    const analyzeStart = performance.now();
    const storeDisplayName =
      fetched.storeMeta.name && fetched.storeMeta.name !== fetched.storeMeta.id
        ? fetched.storeMeta.name
        : null;
    report = analyzeExtensionPackage({
      manifest: unpacked.manifest,
      files: unpacked.files,
      fixtureId: storeDisplayName || unpacked.manifest.name || fetched.storeMeta.id,
      packageFormat: unpacked.stats.packageFormat,
      storeMeta: {
        ...fetched.storeMeta,
        name: storeDisplayName || unpacked.manifest.name || fetched.storeMeta.name,
      },
    });
    timing.analysisMs = Math.round(performance.now() - analyzeStart);
  } else {
    const absTarget = resolve(targetPath);
    const st = statSync(absTarget);
    if (st.isFile()) {
      const unpackStart = performance.now();
      const buf = readFileSync(absTarget);
      const unpacked = await unpackArchive(buf);
      timing.unpackMs = Math.round(performance.now() - unpackStart);
      const analyzeStart = performance.now();
      report = analyzeExtensionPackage({
        manifest: unpacked.manifest,
        files: unpacked.files,
        fixtureId: unpacked.manifest.name || targetPath,
        packageFormat: unpacked.stats.packageFormat,
      });
      timing.analysisMs = Math.round(performance.now() - analyzeStart);
    } else {
      const analyzeStart = performance.now();
      report = analyzeFixture(absTarget);
      timing.analysisMs = Math.round(performance.now() - analyzeStart);
    }
  }
} catch (err) {
  console.error(`Analysis failed: ${err.message}`);
  process.exit(1);
}

// Write visual HTML report if requested
if (wantsHtml) {
  const htmlPath = resolve('audit-report.html');
  const htmlContent = generateHtmlReport(report);
  writeFileSync(htmlPath, htmlContent, 'utf8');
  console.error(`[HTML Report Generated] file://${htmlPath.replace(/\\/g, '/')}`);
}

// Write PDF report if requested
if (wantsPdf) {
  const pdfPath = resolve('audit-report.pdf');
  const pdfBytes = generatePdfReport(report);
  writeFileSync(pdfPath, pdfBytes);
  console.error(`[PDF Report Generated] file://${pdfPath.replace(/\\/g, '/')}`);
}

// Print JSON report
console.log(serializeReport(report));

// Print concise text summary
console.error('');
console.error('=== PermAudit Summary ===');
console.error(`Target:             ${report.fixtureId}`);
if (report.storeMeta) {
  console.error(`Public Store:       ${report.storeMeta.store} (${report.storeMeta.id})`);
}
if (report.packageFormat) {
  console.error(`Package Format:     ${report.packageFormat.toUpperCase()}`);
}
if (report.securityProfile) {
  console.error(`Security Profile:   ${report.securityProfile.riskLabel} (${report.securityProfile.score}/100, Grade ${report.securityProfile.grade})`);
}
console.error(`Declared perms:     ${report.declaredPermissions.join(', ') || '(none)'}`);
console.error(`Detected APIs:      ${report.detectedApis.length}`);
console.error(`Findings:           ${report.findings.length}`);
console.error(`Exfiltration risks: ${report.exfiltrationRisks?.length || 0}`);
console.error(`Injection risks:    ${report.injectionRisks?.length || 0}`);
console.error(`Parse errors:       ${report.parseErrors.length}`);
console.error(`Unresolved accesses:${report.unresolvedAccesses.length}`);
console.error(`Analysis complete:  ${report.analysisCompleteness}`);
const timingParts = [];
if (timing.fetchMs !== undefined) timingParts.push(`fetch ${timing.fetchMs}ms`);
if (timing.unpackMs !== undefined) timingParts.push(`unpack ${timing.unpackMs}ms`);
if (timing.analysisMs !== undefined) timingParts.push(`analysis ${timing.analysisMs}ms`);
if (timingParts.length > 0) console.error(`Timing:             ${timingParts.join(', ')}`);
console.error('');
console.error('Findings:');
for (const f of report.findings) {
  console.error(`  [${f.label}] ${f.permission ?? 'n/a'}`);
}
if (report.exfiltrationRisks?.length > 0) {
  console.error('');
  console.error('Exfiltration Alerts:');
  for (const risk of report.exfiltrationRisks) {
    console.error(`  [${risk.severity.toUpperCase()}] ${risk.description} (source L${risk.lines.source}, sink L${risk.lines.sink})`);
  }
}
if (report.injectionRisks?.length > 0) {
  console.error('');
  console.error('Toxic Injection Alerts:');
  for (const inj of report.injectionRisks) {
    console.error(`  [${inj.severity.toUpperCase()}] ${inj.file} L${inj.line} ${inj.sink}: ${inj.description}`);
  }
}
