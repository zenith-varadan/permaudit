/**
 * unpack.js
 * Safe in-memory .xpi / .zip archive unpacker with resource limits (PRD FR-3):
 *   - Max 20,000 entries
 *   - Max 100 MB total uncompressed size
 *   - Max 10 MB per JavaScript file
 *   - Rejects archives without a valid manifest.json
 */

import JSZip from 'jszip';

export const UNPACK_LIMITS = {
  MAX_ENTRIES: 20_000,
  MAX_TOTAL_BYTES: 100 * 1024 * 1024, // 100 MB
  MAX_FILE_BYTES: 10 * 1024 * 1024,   // 10 MB per JS file
};

/**
 * Normalize archive path (strip leading ./ or / and normalize slashes).
 */
function cleanPath(name) {
  return String(name || '').replace(/\\/g, '/').replace(/^\/+/, '');
}

/**
 * Unpack an .xpi or .zip buffer in memory and return { manifest, files, stats }.
 * Throws a descriptive error if resource limits are exceeded or manifest.json is missing/invalid.
 *
 * @param {ArrayBuffer|Uint8Array|Buffer} data
 * @param {object} [limits]
 */
export async function unpackArchive(data, limits = UNPACK_LIMITS) {
  const zip = await JSZip.loadAsync(data);
  const allEntries = Object.values(zip.files);

  if (allEntries.length > limits.MAX_ENTRIES) {
    throw new Error(
      `Archive exceeds maximum entry limit (${allEntries.length} > ${limits.MAX_ENTRIES}). Analysis aborted for safety.`
    );
  }

  let manifestEntry = null;
  let totalBytes = 0;
  const targetEntries = [];

  for (const entry of allEntries) {
    if (entry.dir) continue;
    const relPath = cleanPath(entry.name);
    const lower = relPath.toLowerCase();

    if (lower.includes('node_modules/') || lower.includes('.git/')) continue;

    // Track uncompressed size safely where metadata exists, and enforce during read
    const metaSize = entry._data?.uncompressedSize;
    if (typeof metaSize === 'number' && metaSize > 0) {
      totalBytes += metaSize;
      if (totalBytes > limits.MAX_TOTAL_BYTES) {
        throw new Error(
          `Archive exceeds maximum uncompressed size limit (${Math.round(limits.MAX_TOTAL_BYTES / (1024 * 1024))} MB).`
        );
      }
      if (/\.(js|mjs)$/i.test(lower) && metaSize > limits.MAX_FILE_BYTES) {
        throw new Error(
          `File '${relPath}' exceeds maximum per-file limit (${Math.round(limits.MAX_FILE_BYTES / (1024 * 1024))} MB).`
        );
      }
    }

    if (lower === 'manifest.json') {
      manifestEntry = entry;
    } else if (/\.(js|mjs|html|htm)$/i.test(lower)) {
      targetEntries.push({ entry, relPath });
    }
  }

  if (!manifestEntry) {
    throw new Error('Missing manifest.json at archive root. Not a valid WebExtension package.');
  }

  const manifestText = await manifestEntry.async('string');
  let manifest;
  try {
    manifest = JSON.parse(manifestText);
  } catch (err) {
    throw new Error(`Invalid manifest.json: ${err.message}`);
  }

  let actualTotalBytes = Buffer.byteLength(manifestText, 'utf8');
  const files = [];

  for (const { entry, relPath } of targetEntries) {
    const content = await entry.async('string');
    const byteLen = Buffer.byteLength(content, 'utf8');
    actualTotalBytes += byteLen;

    if (actualTotalBytes > limits.MAX_TOTAL_BYTES) {
      throw new Error(
        `Archive exceeds maximum uncompressed size limit (${Math.round(limits.MAX_TOTAL_BYTES / (1024 * 1024))} MB).`
      );
    }
    if (/\.(js|mjs)$/i.test(relPath) && byteLen > limits.MAX_FILE_BYTES) {
      throw new Error(
        `File '${relPath}' exceeds maximum per-file limit (${Math.round(limits.MAX_FILE_BYTES / (1024 * 1024))} MB).`
      );
    }
    files.push({ name: relPath, content });
  }

  return {
    manifest,
    files,
    stats: {
      totalEntries: allEntries.length,
      extractedFiles: files.length,
      uncompressedBytes: actualTotalBytes,
    },
  };
}
