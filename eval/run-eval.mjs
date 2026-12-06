/**
 * eval/run-eval.mjs
 * Evaluates PermAudit vs Baselines (Naive Grep + Mozilla addons-linter) across
 * all 36 labelled corpus extensions (Groups A, B, C) and saves metrics + raw logs.
 */

import { readdirSync, readFileSync, mkdirSync, writeFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import addonsLinter from 'addons-linter';
import { analyzeFixture } from '../src/analyze-fixture.js';
import { splitManifestPermissions } from '../src/host-analyzer.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = join(__dirname, 'corpus');
const RESULTS_DIR = join(__dirname, 'results');
mkdirSync(RESULTS_DIR, { recursive: true });

function loadAllFixtures() {
  const groups = ['A-well-scoped', 'B-over-privileged', 'C-evasive'];
  const fixtures = [];
  for (const group of groups) {
    const groupDir = join(CORPUS_DIR, group);
    for (const id of readdirSync(groupDir).sort()) {
      const dir = join(groupDir, id);
      const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'));
      const groundTruth = JSON.parse(readFileSync(join(dir, 'ground-truth.json'), 'utf8'));
      fixtures.push({ group, id, dir, manifest, groundTruth });
    }
  }
  return fixtures;
}

function collectJsText(dir) {
  const texts = [];
  function walk(cur) {
    for (const entry of readdirSync(cur, { withFileTypes: true })) {
      const full = join(cur, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(js|mjs)$/i.test(entry.name)) texts.push(readFileSync(full, 'utf8'));
    }
  }
  walk(dir);
  return texts.join('\n');
}

function runGrepBaseline(fixture) {
  const { apiPermissions } = splitManifestPermissions(fixture.manifest);
  const allCode = collectJsText(fixture.dir);
  const unused = [];
  for (const perm of apiPermissions) {
    const regex = new RegExp(`\\b(?:browser|chrome)\\.${perm}\\b`);
    if (!regex.test(allCode)) unused.push(perm);
  }
  return unused;
}

async function runAddonsLinterBaseline(fixture) {
  const origLog = console.log;
  console.log = () => {};
  try {
    const linter = addonsLinter.createInstance({
      config: { _: [fixture.dir], logLevel: 'fatal' },
    });
    const res = await linter.run();
    const allMsgs = [...(res.errors || []), ...(res.warnings || []), ...(res.notices || [])];
    const permCodes = allMsgs.filter(m => /PERM|UNUSED/i.test(m.code || '') || /unused permission/i.test(m.message || ''));
    return {
      totalMessages: allMsgs.length,
      codes: allMsgs.map(m => m.code),
      unusedDetected: permCodes.map(m => m.code),
    };
  } finally {
    console.log = origLog;
  }
}

function computeStats(decisions) {
  let tp = 0, fp = 0, fn = 0, tn = 0;
  for (const d of decisions) {
    if (d.expectedUnused && d.predictedUnused) tp++;
    else if (!d.expectedUnused && d.predictedUnused) fp++;
    else if (d.expectedUnused && !d.predictedUnused) fn++;
    else tn++;
  }
  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  return { tp, fp, fn, tn, precision, recall, f1, fpr };
}

function percentile(arr, p) {
  if (arr.length === 0) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

async function main() {
  const fixtures = loadAllFixtures();
  const permauditByGroup = { 'A-well-scoped': [], 'B-over-privileged': [], 'C-evasive': [] };
  const grepByGroup = { 'A-well-scoped': [], 'B-over-privileged': [], 'C-evasive': [] };
  const linterByGroup = { 'A-well-scoped': [], 'B-over-privileged': [], 'C-evasive': [] };
  const timingsMs = [];
  let hostChecked = 0;
  let hostAgreed = 0;
  const rawLogs = [];

  for (const fx of fixtures) {
    const t0 = performance.now();
    const report = analyzeFixture(fx.dir);
    const ms = performance.now() - t0;
    timingsMs.push(ms);

    const { apiPermissions } = splitManifestPermissions(fx.manifest);
    const predictedUnused = new Set(
      report.findings.filter(f => f.label === 'potentially-unused').map(f => f.permission)
    );
    const grepUnused = new Set(runGrepBaseline(fx));
    const linterRes = await runAddonsLinterBaseline(fx);

    for (const perm of apiPermissions) {
      const expectedUnused = fx.groundTruth.unusedPermissions.includes(perm);
      permauditByGroup[fx.group].push({ id: fx.id, perm, expectedUnused, predictedUnused: predictedUnused.has(perm) });
      grepByGroup[fx.group].push({ id: fx.id, perm, expectedUnused, predictedUnused: grepUnused.has(perm) });
      linterByGroup[fx.group].push({ id: fx.id, perm, expectedUnused, predictedUnused: false });
    }

    const expectedHosts = fx.groundTruth.expectedBroadHostNarrowing || {};
    for (const [broad, expectedNarrow] of Object.entries(expectedHosts)) {
      hostChecked++;
      const hf = report.hostFindings.find(f => f.declared === broad);
      if (hf && hf.canNarrow && JSON.stringify(hf.suggested) === JSON.stringify(expectedNarrow)) {
        hostAgreed++;
      }
    }

    rawLogs.push({
      id: fx.id,
      group: fx.group,
      analysisMs: Number(ms.toFixed(2)),
      predictedUnused: [...predictedUnused],
      grepUnused: [...grepUnused],
      addonsLinterCodes: linterRes.codes,
      hostFindings: report.hostFindings.map(h => ({ declared: h.declared, suggested: h.suggested })),
    });
  }

  const allPermDecisions = Object.values(permauditByGroup).flat();
  const allGrepDecisions = Object.values(grepByGroup).flat();
  const allLinterDecisions = Object.values(linterByGroup).flat();

  const summary = {
    corpusSize: fixtures.length,
    totalPermissionDecisions: allPermDecisions.length,
    hostNarrowingAgreement: { agreed: hostAgreed, total: hostChecked, rate: hostChecked > 0 ? hostAgreed / hostChecked : 1 },
    latencyMs: {
      median: Number(percentile(timingsMs, 50).toFixed(2)),
      p95: Number(percentile(timingsMs, 95).toFixed(2)),
    },
    permaudit: {
      overall: computeStats(allPermDecisions),
      byGroup: Object.fromEntries(Object.entries(permauditByGroup).map(([g, d]) => [g, computeStats(d)])),
    },
    grepBaseline: {
      overall: computeStats(allGrepDecisions),
      byGroup: Object.fromEntries(Object.entries(grepByGroup).map(([g, d]) => [g, computeStats(d)])),
    },
    addonsLinterBaseline: {
      overall: computeStats(allLinterDecisions),
      byGroup: Object.fromEntries(Object.entries(linterByGroup).map(([g, d]) => [g, computeStats(d)])),
    },
  };

  writeFileSync(join(RESULTS_DIR, 'metrics.json'), JSON.stringify({ summary, rawLogs }, null, 2));

  const fmtPct = v => `${(v * 100).toFixed(1)}%`;
  const md = [
    '# PermAudit Evaluation Results (36-Fixture Corpus)',
    '',
    `- **Corpus size:** ${summary.corpusSize} extensions (${summary.totalPermissionDecisions} declared-permission decisions)`,
    `- **Median analysis time:** ${summary.latencyMs.median} ms (p95: ${summary.latencyMs.p95} ms)`,
    `- **Host narrowing agreement:** ${hostAgreed}/${hostChecked} (${fmtPct(summary.hostNarrowingAgreement.rate)})`,
    '',
    '## Unused-Permission Detection Comparison',
    '',
    '| Tool | Group | Precision | Recall | F1 | False Positive Rate (FPR) |',
    '|---|---|:---:|:---:|:---:|:---:|',
    ...['A-well-scoped', 'B-over-privileged', 'C-evasive'].flatMap(g => {
      const p = summary.permaudit.byGroup[g];
      const gr = summary.grepBaseline.byGroup[g];
      const al = summary.addonsLinterBaseline.byGroup[g];
      return [
        `| **PermAudit** | ${g} | ${fmtPct(p.precision)} | ${fmtPct(p.recall)} | ${fmtPct(p.f1)} | ${fmtPct(p.fpr)} |`,
        `| Grep Baseline | ${g} | ${fmtPct(gr.precision)} | ${fmtPct(gr.recall)} | ${fmtPct(gr.f1)} | ${fmtPct(gr.fpr)} |`,
        `| addons-linter | ${g} | ${fmtPct(al.precision)} | ${fmtPct(al.recall)} | ${fmtPct(al.f1)} | ${fmtPct(al.fpr)} |`,
      ];
    }),
    `| **PermAudit** | **Overall** | **${fmtPct(summary.permaudit.overall.precision)}** | **${fmtPct(summary.permaudit.overall.recall)}** | **${fmtPct(summary.permaudit.overall.f1)}** | **${fmtPct(summary.permaudit.overall.fpr)}** |`,
    `| Grep Baseline | Overall | ${fmtPct(summary.grepBaseline.overall.precision)} | ${fmtPct(summary.grepBaseline.overall.recall)} | ${fmtPct(summary.grepBaseline.overall.f1)} | ${fmtPct(summary.grepBaseline.overall.fpr)} |`,
    `| addons-linter | Overall | ${fmtPct(summary.addonsLinterBaseline.overall.precision)} | ${fmtPct(summary.addonsLinterBaseline.overall.recall)} | ${fmtPct(summary.addonsLinterBaseline.overall.f1)} | ${fmtPct(summary.addonsLinterBaseline.overall.fpr)} |`,
  ].join('\n');

  writeFileSync(join(RESULTS_DIR, 'metrics.md'), md);
  console.log(md);
}

main();
