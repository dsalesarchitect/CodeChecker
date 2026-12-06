// Runtime configuration. Values come from environment variables or settings.json (UI-editable).
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SETTINGS_FILE = path.join(ROOT, 'settings.json');

function loadFile() {
  try { return JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8')); } catch { return {}; }
}

const file = loadFile();

export const config = {
  root: ROOT,
  port: Number(process.env.PORT || file.port || 7788),
  githubToken: process.env.GITHUB_TOKEN || file.githubToken || '',
  virusTotalKey: process.env.VT_API_KEY || file.virusTotalKey || '',
  maxDownloadBytes: Number(file.maxDownloadMb || 500) * 1048576,
  maxExtractBytes: Number(file.maxExtractMb || 2000) * 1048576,
  maxFiles: Number(file.maxFiles || 50000),
  maxTextFileBytes: 3 * 1048576,
  workDir: path.join(os.tmpdir(), 'codechecker'),
  keepFiles: Boolean(file.keepFiles),
};

export function publicSettings() {
  return {
    githubToken: config.githubToken ? '••••' + config.githubToken.slice(-4) : '',
    virusTotalKey: config.virusTotalKey ? '••••' + config.virusTotalKey.slice(-4) : '',
    maxDownloadMb: config.maxDownloadBytes / 1048576,
    maxExtractMb: config.maxExtractBytes / 1048576,
    keepFiles: config.keepFiles,
    platform: process.platform,
  };
}

export function saveSettings(update) {
  const cur = loadFile();
  for (const k of ['githubToken', 'virusTotalKey']) {
    if (typeof update[k] === 'string' && !update[k].startsWith('••••')) cur[k] = update[k].trim();
  }
  if (update.maxDownloadMb) cur.maxDownloadMb = Math.max(1, Math.min(4096, Number(update.maxDownloadMb)));
  if (update.maxExtractMb) cur.maxExtractMb = Math.max(10, Math.min(20000, Number(update.maxExtractMb)));
  if (typeof update.keepFiles === 'boolean') cur.keepFiles = update.keepFiles;
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(cur, null, 2));
  config.githubToken = process.env.GITHUB_TOKEN || cur.githubToken || '';
  config.virusTotalKey = process.env.VT_API_KEY || cur.virusTotalKey || '';
  config.maxDownloadBytes = Number(cur.maxDownloadMb || 500) * 1048576;
  config.maxExtractBytes = Number(cur.maxExtractMb || 2000) * 1048576;
  config.keepFiles = Boolean(cur.keepFiles);
  return publicSettings();
}
