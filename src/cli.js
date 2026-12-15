/**
 * cli.js
 * Command-line entry point for the PermAudit prototype.
 * Usage: node src/cli.js <fixture-directory>
 *
 * Prints a JSON report and a concise text summary (PR-14).
 * Never executes fixture source code.
 */

import { analyzeFixture } from './analyze-fixture.js';
import { serializeReport } from './report-json.js';
import { generateHtmlReport } from './generate-html-report.js';
import { generatePdfReport } from './generate-pdf-report.js';
import { resolve } from 'path';
import { writeFileSync } from 'fs';

const args = process.argv.slice(2);
const fixtureDir = args.find(a => !a.startsWith('--'));
const wantsHtml = args.includes('--html');
const wantsPdf = args.includes('--pdf');

if (!fixtureDir) {
  console.error('Usage: node src/cli.js <fixture-directory> [--html] [--pdf]');
  process.exit(1);
}

const absDir = resolve(fixtureDir);

let report;
try {
  report = analyzeFixture(absDir);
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
