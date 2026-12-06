/**
 * scripts/package.mjs
 * Packages the extension/ directory into dist/permaudit-<version>.zip and .xpi,
 * and self-verifies the packed archive via PermAudit's unpackArchive().
 */

import { readdirSync, readFileSync, mkdirSync, writeFileSync } from 'fs';
import { join, relative, dirname } from 'path';
import { fileURLToPath } from 'url';
import JSZip from 'jszip';
import { unpackArchive } from '../src/unpack.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const EXT_DIR = join(ROOT, 'extension');
const DIST_DIR = join(ROOT, 'dist');

function collectFiles(dir, acc = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(full, acc);
    } else {
      acc.push(full);
    }
  }
  return acc.sort();
}

async function main() {
  const manifest = JSON.parse(readFileSync(join(EXT_DIR, 'manifest.json'), 'utf8'));
  const version = manifest.version || '0.1.0';
  const baseName = `permaudit-${version}`;

  const zip = new JSZip();
  const files = collectFiles(EXT_DIR);

  for (const fullPath of files) {
    const rel = relative(EXT_DIR, fullPath).replace(/\\/g, '/');
    zip.file(rel, readFileSync(fullPath));
  }

  const buffer = await zip.generateAsync({
    type: 'nodebuffer',
    compression: 'DEFLATE',
    compressionOptions: { level: 9 },
  });

  mkdirSync(DIST_DIR, { recursive: true });
  const zipPath = join(DIST_DIR, `${baseName}.zip`);
  const xpiPath = join(DIST_DIR, `${baseName}.xpi`);

  writeFileSync(zipPath, buffer);
  writeFileSync(xpiPath, buffer);

  // Self-verify the packed archive
  const unpacked = await unpackArchive(buffer);
  console.log(`Packed ${files.length} files (${buffer.length} bytes)`);
  console.log(`- ${zipPath}`);
  console.log(`- ${xpiPath}`);
  console.log(`Self-check passed: unpacked ${unpacked.files.length} code/HTML files, manifest v${unpacked.manifest.manifest_version}`);
}

main().catch((err) => {
  console.error('Packaging failed:', err);
  process.exit(1);
});
