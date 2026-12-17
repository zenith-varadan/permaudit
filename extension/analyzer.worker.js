/**
 * extension/analyzer.worker.js
 * Dedicated Web Worker for non-blocking archive unpacking and AST static analysis.
 */

/* global importScripts, PermAudit */

importScripts('libs/acorn.js', 'libs/walk.js', 'libs/jszip.min.js', 'engine.js');

self.addEventListener('message', async (event) => {
  const { id, type, manifest, files, buffer, filename, storeMeta = null } = event.data || {};
  const start = performance.now();

  try {
    let report;
    let unpackStats = null;

    if (type === 'audit-archive') {
      const unpacked = await PermAudit.unpackArchive(buffer);
      unpackStats = unpacked.stats;
      const storeDisplayName = storeMeta && storeMeta.name && storeMeta.name !== storeMeta.id ? storeMeta.name : null;
      const resolvedMeta = storeMeta ? { ...storeMeta, name: storeDisplayName || unpacked.manifest.name || storeMeta.name } : null;
      const targetManifest = {
        ...unpacked.manifest,
        fixtureId: storeDisplayName || unpacked.manifest.name || (storeMeta && storeMeta.id) || filename || 'archive.xpi',
      };
      report = PermAudit.runPermAudit({
        manifest: targetManifest,
        files: unpacked.files,
        packageFormat: unpacked.stats?.packageFormat || null,
        storeMeta: resolvedMeta,
      });
    } else if (type === 'audit-files') {
      report = PermAudit.runPermAudit({ manifest, files });
    } else {
      throw new Error(`Unknown worker message type: ${type}`);
    }

    const analysisMs = Math.round(performance.now() - start);
    self.postMessage({
      id,
      ok: true,
      report: { ...report, analysisMs, unpackStats },
    });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err && err.message ? err.message : String(err),
    });
  }
});
