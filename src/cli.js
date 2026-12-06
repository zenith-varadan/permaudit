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
import { resolve, join } from 'path';
import { writeFileSync } from 'fs';

const args = process.argv.slice(2);
const fixtureDir = args.find(a => !a.startsWith('--'));
const wantsHtml = args.includes('--html');

if (!fixtureDir) {
  console.error('Usage: node src/cli.js <fixture-directory> [--html]');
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

// Print JSON report
console.log(serializeReport(report));

// Print concise text summary (PR-14)
console.error('');
console.error('=== PermAudit Prototype Summary ===');
console.error(`Fixture:            ${report.fixtureId}`);
console.error(`Declared perms:     ${report.declaredPermissions.join(', ') || '(none)'}`);
console.error(`Detected APIs:      ${report.detectedApis.length}`);
console.error(`Findings:           ${report.findings.length}`);
console.error(`Exfiltration risks: ${report.exfiltrationRisks?.length || 0}`);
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
  console.error('Security Alerts:');
  for (const risk of report.exfiltrationRisks) {
    console.error(`  [${risk.severity.toUpperCase()}] ${risk.description} (source L${risk.lines.source}, sink L${risk.lines.sink})`);
  }
}
