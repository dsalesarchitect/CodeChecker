#!/usr/bin/env node
// CodeChecker local web server (binds to 127.0.0.1 only).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { config, publicSettings, saveSettings } from './src/config.js';
import { parseRepoRef, getRepoInfo, listReleases } from './src/github.js';
import { startScan, jobs } from './src/scanner.js';

const PUBLIC = path.join(config.root, 'public');
const REPORTS = path.join(config.root, 'reports');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.ico': 'image/x-icon' };

function send(res, status, body, type = 'application/json') {
  const data = type === 'application/json' ? JSON.stringify(body) : body;
  res.writeHead(status, {
    'Content-Type': type,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' https://avatars.githubusercontent.com data:; style-src 'self'; script-src 'self'; connect-src 'self'",
  });
  res.end(data);
}

async function readBody(req) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > 1e6) throw new Error('Body too large');
    chunks.push(c);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
}

const server = http.createServer(async (req, res) => {
  try {
    // DNS-rebinding / CSRF protection: only accept our own host and same-origin JSON posts
    const host = (req.headers.host || '').toLowerCase();
    if (!/^(?:127\.0\.0\.1|localhost)(?::\d+)?$/.test(host)) return send(res, 403, { error: 'Forbidden host' });
    if (req.method === 'POST') {
      const origin = req.headers.origin;
      if (origin && !/^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/.test(origin)) return send(res, 403, { error: 'Forbidden origin' });
      if (req.url !== '/api/upload' && !String(req.headers['content-type'] || '').includes('application/json')) return send(res, 415, { error: 'JSON required' });
    }

    const url = new URL(req.url, 'http://localhost');
    const p = url.pathname;

    if (p === '/api/settings' && req.method === 'GET') return send(res, 200, publicSettings());
    if (p === '/api/settings' && req.method === 'POST') return send(res, 200, saveSettings(await readBody(req)));

    if (p === '/api/repo' && req.method === 'GET') {
      const ref = parseRepoRef(url.searchParams.get('repo'));
      const [repo, releases] = await Promise.all([getRepoInfo(ref.owner, ref.repo), listReleases(ref.owner, ref.repo)]);
      return send(res, 200, { ref, repo, releases });
    }

    if (p === '/api/upload' && req.method === 'POST') {
      const rawName = decodeURIComponent(String(req.headers['x-filename'] || 'uploaded-file'));
      const safeName = path.basename(rawName).replace(/[\\/:*?"<>|]/g, '_') || 'uploaded-file';
      const dir = path.join(config.workDir, 'uploads', `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
      await fs.promises.mkdir(dir, { recursive: true });
      const dest = path.join(dir, safeName);
      let size = 0;
      const ws = fs.createWriteStream(dest);
      for await (const chunk of req) {
        size += chunk.length;
        if (size > config.maxDownloadBytes) {
          ws.destroy();
          await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
          return send(res, 413, { error: `File exceeds ${(config.maxDownloadBytes / 1048576).toFixed(0)} MB limit.` });
        }
        ws.write(chunk);
      }
      await new Promise((resolve, reject) => { ws.on('finish', resolve); ws.on('error', reject); ws.end(); });
      const job = startScan({ mode: 'local', path: dest, cleanupDir: dir });
      return send(res, 202, { id: job.id });
    }

    if (p === '/api/scan' && req.method === 'POST') {
      const body = await readBody(req);
      if (!['source', 'release', 'local'].includes(body.mode)) return send(res, 400, { error: 'mode must be source, release or local' });
      const job = startScan(body);
      return send(res, 202, { id: job.id });
    }

    const m = p.match(/^\/api\/scan\/([a-f0-9]{12})$/);
    if (m && req.method === 'GET') {
      const job = jobs.get(m[1]);
      if (!job) return send(res, 404, { error: 'Unknown job' });
      const since = Number(url.searchParams.get('since') || 0);
      return send(res, 200, { id: job.id, status: job.status, percent: job.percent, error: job.error, progress: job.progress.slice(since), progressTotal: job.progress.length, report: job.status === 'done' ? job.report : null });
    }

    if (p === '/api/reports' && req.method === 'GET') {
      const files = (await fs.promises.readdir(REPORTS).catch(() => [])).filter((f) => f.endsWith('.json')).sort().reverse().slice(0, 100);
      const list = [];
      for (const f of files) {
        try {
          const r = JSON.parse(await fs.promises.readFile(path.join(REPORTS, f), 'utf8'));
          list.push({ file: f, finishedAt: r.finishedAt, kind: r.kind, level: r.level, verdict: r.verdict, score: r.score, label: r.repo?.fullName ? `${r.repo.fullName}${r.release ? ' @ ' + r.release.tag : r.ref ? ' @ ' + r.ref : ''}` : r.path });
        } catch { /* skip */ }
      }
      return send(res, 200, list);
    }
    const rm = p.match(/^\/api\/reports\/([\w.-]+\.json)$/);
    if (rm && req.method === 'GET') {
      const file = path.join(REPORTS, rm[1]);
      return send(res, 200, JSON.parse(await fs.promises.readFile(file, 'utf8')));
    }

    if (req.method === 'GET') {
      const rel = p === '/' ? 'index.html' : p.slice(1);
      const file = path.resolve(PUBLIC, rel);
      if (!file.startsWith(PUBLIC + path.sep)) return send(res, 403, 'Forbidden', 'text/plain');
      const data = await fs.promises.readFile(file).catch(() => null);
      if (!data) return send(res, 404, 'Not found', 'text/plain');
      return send(res, 200, data, MIME[path.extname(file)] || 'application/octet-stream');
    }
    send(res, 404, { error: 'Not found' });
  } catch (e) {
    send(res, 400, { error: e.message });
  }
});

function openBrowser(url) {
  if (!process.argv.includes('--open')) return;
  if (process.platform === 'win32') spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
  else if (process.platform === 'darwin') spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
  else spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
}

server.on('error', async (err) => {
  if (err.code !== 'EADDRINUSE') throw err;
  const existingUrl = `http://127.0.0.1:${config.port}`;
  try {
    const r = await fetch(`${existingUrl}/api/settings`);
    if (r.ok) {
      console.log(`\n  CodeChecker is already running at ${existingUrl}\n`);
      openBrowser(existingUrl);
      process.exit(0);
    }
  } catch { /* another app is using this port */ }
  console.log(`\n  Port ${config.port} is busy; choosing an available port…`);
  server.listen(0, '127.0.0.1');
});

server.listen(config.port, '127.0.0.1', () => {
  const port = server.address().port;
  const url = `http://127.0.0.1:${port}`;
  console.log(`\n  CodeChecker running at ${url}\n`);
  console.log(`  GitHub token: ${config.githubToken ? 'configured' : 'not set (60 API requests/hour)'}`);
  console.log(`  VirusTotal:   ${config.virusTotalKey ? 'configured' : 'not set (optional)'}\n`);
  openBrowser(url);
});
