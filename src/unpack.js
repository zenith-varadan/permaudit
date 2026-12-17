/**
 * unpack.js
 * Safe in-memory .xpi / .zip / .crx archive unpacker with resource limits:
 *   - Supports standard ZIP/XPI and Chrome CRX2/CRX3 binary packages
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

function cleanPath(name) {
  return String(name || '').replace(/\\/g, '/').replace(/^\/+/, '');
}

/**
 * Extract the inner ZIP byte view from a .zip/.xpi or Chrome CRX2/CRX3 buffer.
 * @param {ArrayBuffer|Uint8Array|Buffer} data
 * @returns {{ zipBytes: Uint8Array, format: 'zip'|'crx2'|'crx3' }}
 */
export function unwrapArchiveBytes(data) {
  const bytes =
    data instanceof Uint8Array
      ? data
      : data instanceof ArrayBuffer
        ? new Uint8Array(data)
        : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);

  if (bytes.byteLength < 4) {
    throw new Error('Archive is empty or too small to be a valid extension package.');
  }

  // Check for Chrome CRX magic header "Cr24" (0x43 0x72 0x32 0x34)
  if (bytes[0] === 0x43 && bytes[1] === 0x72 && bytes[2] === 0x32 && bytes[3] === 0x34) {
    if (bytes.byteLength < 16) {
      throw new Error('Truncated CRX package header.');
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const version = view.getUint32(4, true);
    let zipOffset = 0;
    let format = 'crx3';

    if (version === 2) {
      const pubKeyLen = view.getUint32(8, true);
      const sigLen = view.getUint32(12, true);
      zipOffset = 16 + pubKeyLen + sigLen;
      format = 'crx2';
    } else if (version === 3) {
      const headerLen = view.getUint32(8, true);
      zipOffset = 12 + headerLen;
      format = 'crx3';
    } else {
      throw new Error(`Unsupported CRX format version (${version}). Expected CRX2 or CRX3.`);
    }

    if (zipOffset >= bytes.byteLength - 4 || bytes[zipOffset] !== 0x50 || bytes[zipOffset + 1] !== 0x4b) {
      throw new Error('Invalid CRX archive: ZIP payload signature missing after CRX header.');
    }

    return { zipBytes: bytes.subarray(zipOffset), format };
  }

  return { zipBytes: bytes, format: 'zip' };
}

/**
 * Unpack an .xpi, .crx, or .zip buffer in memory and return { manifest, files, stats }.
 * Throws a descriptive error if resource limits are exceeded or manifest.json is missing/invalid.
 *
 * @param {ArrayBuffer|Uint8Array|Buffer} data
 * @param {object} [limits]
 */
export async function unpackArchive(data, limits = UNPACK_LIMITS) {
  const { zipBytes, format } = unwrapArchiveBytes(data);
  const zip = await JSZip.loadAsync(zipBytes);
  const allEntries = Object.values(zip.files);

  if (allEntries.length > limits.MAX_ENTRIES) {
    throw new Error(
      `Archive exceeds maximum entry limit (${allEntries.length} > ${limits.MAX_ENTRIES}). Analysis aborted for safety.`
    );
  }

  let manifestEntry = null;
  let totalBytes = 0;
  const targetEntries = [];
  const localeEntries = new Map();

  for (const entry of allEntries) {
    if (entry.dir) continue;
    const relPath = cleanPath(entry.name);
    const lower = relPath.toLowerCase();

    if (lower.includes('node_modules/') || lower.includes('.git/')) continue;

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
    } else if (/^_locales\/([^/]+)\/messages\.json$/.test(lower)) {
      const locMatch = lower.match(/^_locales\/([^/]+)\/messages\.json$/);
      if (locMatch) localeEntries.set(locMatch[1], entry);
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

  // Resolve __MSG_key__ localized extension name if present
  if (typeof manifest.name === 'string' && /^__MSG_([A-Za-z0-9_@]+)__$/.test(manifest.name.trim())) {
    const msgKey = manifest.name.trim().slice(6, -2).toLowerCase();
    const defLoc = String(manifest.default_locale || 'en').toLowerCase().replace('-', '_');
    const localeEntry =
      localeEntries.get(defLoc) ||
      localeEntries.get(defLoc.split('_')[0]) ||
      localeEntries.get('en') ||
      localeEntries.get('en_us') ||
      localeEntries.values().next().value;
    if (localeEntry) {
      try {
        const msgs = JSON.parse(await localeEntry.async('string'));
        for (const [k, v] of Object.entries(msgs || {})) {
          if (k.toLowerCase() === msgKey && typeof v?.message === 'string' && v.message.trim()) {
            manifest.name = v.message.trim();
            break;
          }
        }
      } catch {
        // Keep original manifest.name on malformed messages.json
      }
    }
  }

  let actualTotalBytes = Buffer.byteLength(manifestText, 'utf8');
  const files = [];
  const BATCH_SIZE = 16;

  for (let i = 0; i < targetEntries.length; i += BATCH_SIZE) {
    const batch = targetEntries.slice(i, i + BATCH_SIZE);
    const decodedBatch = await Promise.all(
      batch.map(async ({ entry, relPath }) => ({
        relPath,
        content: await entry.async('string'),
      }))
    );

    for (const { relPath, content } of decodedBatch) {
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
  }

  return {
    manifest,
    files,
    stats: {
      packageFormat: format,
      totalEntries: allEntries.length,
      extractedFiles: files.length,
      uncompressedBytes: actualTotalBytes,
    },
  };
}
