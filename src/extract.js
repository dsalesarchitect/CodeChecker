// Safe archive extraction (zip / tar / tar.gz) with zip-slip, symlink and zip-bomb protection.
import fs from 'node:fs';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import yauzl from 'yauzl';
import * as tar from 'tar';
import { config } from './config.js';

export function archiveKind(fileName, headBuf) {
  const n = fileName.toLowerCase();
  if (headBuf && headBuf.length >= 4 && headBuf[0] === 0x50 && headBuf[1] === 0x4b && (headBuf[2] === 3 || headBuf[2] === 5)) {
    // .zip, .jar, .apk, .nupkg, .vsix, .whl, .xpi, .crx-less zips, office docs
    return 'zip';
  }
  if (/\.(tar\.gz|tgz|tar)$/.test(n)) return 'tar';
  if (headBuf && headBuf.length >= 2 && headBuf[0] === 0x1f && headBuf[1] === 0x8b && /\.(gz|tgz)$/.test(n)) return 'tar';
  return null;
}

function isInside(base, target) {
  const rel = path.relative(base, target);
  return rel && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Extract zip. Returns { files, encrypted:[names], warnings:[...], totalBytes }
 */
export function extractZip(zipPath, outDir, budget = { bytes: 0, files: 0 }) {
  return new Promise((resolve, reject) => {
    const result = { files: 0, encrypted: [], warnings: [], totalBytes: 0, comment: '' };
    yauzl.open(zipPath, { lazyEntries: true, decodeStrings: true, validateEntrySizes: true, autoClose: true }, (err, zip) => {
      if (err) return reject(new Error(`Cannot open zip: ${err.message}`));
      result.comment = zip.comment || '';
      zip.on('error', (e) => {
        result.warnings.push(`Zip error: ${e.message}`);
        resolve(result);
      });
      zip.on('end', () => resolve(result));
      zip.on('entry', async (entry) => {
        try {
          const name = entry.fileName;
          if (/\/$/.test(name)) { zip.readEntry(); return; }
          // Unix symlink: (externalFileAttributes >> 16) & 0o170000 === 0o120000
          const mode = (entry.externalFileAttributes >>> 16) & 0o170000;
          if (mode === 0o120000) {
            result.warnings.push(`Symlink skipped: ${name}`);
            zip.readEntry();
            return;
          }
          if (entry.isEncrypted()) {
            result.encrypted.push(name);
            zip.readEntry();
            return;
          }
          const dest = path.resolve(outDir, name);
          if (!isInside(path.resolve(outDir), dest)) {
            result.warnings.push(`Path traversal entry blocked: ${name}`);
            zip.readEntry();
            return;
          }
          budget.files += 1;
          budget.bytes += entry.uncompressedSize;
          if (budget.files > config.maxFiles) { result.warnings.push(`File limit (${config.maxFiles}) reached; remaining entries skipped.`); zip.close(); return resolve(result); }
          if (budget.bytes > config.maxExtractBytes) { result.warnings.push('Extraction size limit reached (possible zip bomb); remaining entries skipped.'); zip.close(); return resolve(result); }
          if (entry.compressedSize > 0 && entry.uncompressedSize / entry.compressedSize > 1000 && entry.uncompressedSize > 50 * 1048576) {
            result.warnings.push(`Suspicious compression ratio (zip bomb?) skipped: ${name}`);
            zip.readEntry();
            return;
          }
          await fs.promises.mkdir(path.dirname(dest), { recursive: true });
          zip.openReadStream(entry, async (e2, rs) => {
            if (e2) { result.warnings.push(`Cannot read ${name}: ${e2.message}`); zip.readEntry(); return; }
            try {
              await pipeline(rs, fs.createWriteStream(dest));
              result.files += 1;
              result.totalBytes += entry.uncompressedSize;
            } catch (e3) {
              result.warnings.push(`Failed to extract ${name}: ${e3.message}`);
            }
            zip.readEntry();
          });
        } catch (e) {
          result.warnings.push(`Entry error: ${e.message}`);
          zip.readEntry();
        }
      });
      zip.readEntry();
    });
  });
}

export async function extractTar(tarPath, outDir, budget = { bytes: 0, files: 0 }) {
  const result = { files: 0, encrypted: [], warnings: [], totalBytes: 0 };
  await fs.promises.mkdir(outDir, { recursive: true });
  let stop = false;
  await tar.x({
    file: tarPath,
    cwd: outDir,
    strict: false,
    preservePaths: false, // strips absolute paths and refuses '..'
    filter: (p, entry) => {
      if (stop) return false;
      if (entry.type === 'SymbolicLink' || entry.type === 'Link') { result.warnings.push(`Link skipped: ${p}`); return false; }
      if (entry.type !== 'File' && entry.type !== 'OldFile' && entry.type !== 'Directory') return false;
      if (entry.type === 'File' || entry.type === 'OldFile') {
        budget.files += 1;
        budget.bytes += entry.size || 0;
        if (budget.files > config.maxFiles || budget.bytes > config.maxExtractBytes) {
          result.warnings.push('Extraction limit reached; remaining entries skipped.');
          stop = true;
          return false;
        }
        result.files += 1;
        result.totalBytes += entry.size || 0;
      }
      return true;
    },
    onwarn: (code, msg) => result.warnings.push(`tar: ${msg}`),
  });
  return result;
}

/** Extract archive, then recursively extract nested archives (depth-limited). */
export async function extractRecursive(archivePath, outDir, { depth = 0, maxDepth = 2, budget = { bytes: 0, files: 0 } } = {}) {
  const fd = await fs.promises.open(archivePath, 'r');
  const head = Buffer.alloc(8);
  await fd.read(head, 0, 8, 0);
  await fd.close();
  const kind = archiveKind(archivePath, head);
  if (!kind) return null;
  const res = kind === 'zip' ? await extractZip(archivePath, outDir, budget) : await extractTar(archivePath, outDir, budget);
  res.kind = kind;
  res.nested = [];
  if (depth < maxDepth) {
    for (const f of await walk(outDir)) {
      const lower = f.toLowerCase();
      if (/\.(zip|tar\.gz|tgz|tar|jar|nupkg|vsix|whl|apk|xpi)$/.test(lower)) {
        const sub = f + '__extracted';
        try {
          const r = await extractRecursive(f, sub, { depth: depth + 1, maxDepth, budget });
          if (r) {
            res.nested.push({ archive: path.relative(outDir, f), ...r });
            res.encrypted.push(...r.encrypted.map((e) => `${path.relative(outDir, f)} → ${e}`));
          }
        } catch (e) {
          res.warnings.push(`Nested archive ${path.basename(f)}: ${e.message}`);
        }
      }
    }
  }
  return res;
}

export async function walk(dir, out = []) {
  let entries;
  try { entries = await fs.promises.readdir(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (p.endsWith('__extracted')) continue; // nested archives are handled separately
      await walk(p, out);
    } else if (e.isFile()) out.push(p);
  }
  return out;
}

/** Walk including nested extraction folders. */
export async function walkAll(dir, out = []) {
  let entries;
  try { entries = await fs.promises.readdir(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) await walkAll(p, out);
    else if (e.isFile()) out.push(p);
  }
  return out;
}

// Exported for tests
export const _internal = { isInside, Transform };
