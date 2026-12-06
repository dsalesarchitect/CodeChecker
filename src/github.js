// GitHub API helpers: parse repo references, list releases, download archives/assets.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { config } from './config.js';

const API = 'https://api.github.com';

function headers(extra = {}) {
  const h = {
    'User-Agent': 'CodeChecker-Security-Scanner',
    'Accept': 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    ...extra,
  };
  if (config.githubToken) h.Authorization = `Bearer ${config.githubToken}`;
  return h;
}

/**
 * Accepts: owner/repo, https://github.com/owner/repo, .../tree/<ref>,
 * .../releases/tag/<tag>, .../releases/download/<tag>/<file>, git@github.com:owner/repo.git
 */
export function parseRepoRef(input) {
  if (!input || typeof input !== 'string') throw new Error('Please enter a GitHub repository.');
  let s = input.trim().replace(/\.git$/, '').replace(/\/+$/, '');
  const ssh = s.match(/^git@github\.com:([^/]+)\/([^/]+)$/i);
  if (ssh) return { owner: ssh[1], repo: ssh[2] };
  const short = s.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (short) return { owner: short[1], repo: short[2] };
  let u;
  try { u = new URL(s.startsWith('http') ? s : `https://${s}`); } catch { throw new Error(`Not a valid GitHub reference: ${input}`); }
  if (!/^(www\.)?github\.com$/i.test(u.hostname)) throw new Error('Only github.com repositories are supported.');
  const parts = u.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  if (parts.length < 2) throw new Error('URL must include owner and repository name.');
  const out = { owner: parts[0], repo: parts[1].replace(/\.git$/, '') };
  if (parts[2] === 'tree' && parts[3]) out.ref = parts.slice(3).join('/');
  if (parts[2] === 'releases' && parts[3] === 'tag' && parts[4]) out.tag = parts.slice(4).join('/');
  if (parts[2] === 'releases' && parts[3] === 'download' && parts[4] && parts[5]) {
    out.tag = parts[4];
    out.assetName = parts.slice(5).join('/');
  }
  return out;
}

async function ghJson(urlPath) {
  const res = await fetch(`${API}${urlPath}`, { headers: headers() });
  if (res.status === 404) return null;
  if (res.status === 403 || res.status === 429) {
    const remaining = res.headers.get('x-ratelimit-remaining');
    if (remaining === '0') {
      const err = new Error('GitHub API rate limit reached. Add a GitHub token in Settings (free) to raise the limit.');
      err.rateLimited = true;
      throw err;
    }
  }
  if (!res.ok) throw new Error(`GitHub API error ${res.status} for ${urlPath}`);
  return res.json();
}

export async function getRepoInfo(owner, repo) {
  let r;
  try {
    r = await ghJson(`/repos/${owner}/${repo}`);
  } catch (e) {
    if (!e.rateLimited) throw e;
    // Fallback when unauthenticated API quota (60/hr) is exhausted: verify repo page exists
    const page = await fetch(`https://github.com/${owner}/${repo}`, { redirect: 'follow' });
    if (page.status === 404) throw new Error(`Repository ${owner}/${repo} not found (or it is private).`);
    if (!page.ok) throw e;
    return {
      fullName: `${owner}/${repo}`,
      description: 'GitHub API rate limit reached — loaded in fallback mode (source scan still works; add a free GitHub token in Settings for full metadata & releases).',
      htmlUrl: `https://github.com/${owner}/${repo}`,
      defaultBranch: 'HEAD',
      stars: 0,
      forks: 0,
      openIssues: 0,
      createdAt: new Date().toISOString(),
      pushedAt: new Date().toISOString(),
      archived: false,
      fork: false,
      license: null,
      owner: { login: owner, type: 'User', avatar: '' },
      sizeKb: 0,
      rateLimited: true,
    };
  }
  if (!r) throw new Error(`Repository ${owner}/${repo} not found (or it is private).`);
  return {
    fullName: r.full_name,
    description: r.description,
    htmlUrl: r.html_url,
    defaultBranch: r.default_branch,
    stars: r.stargazers_count,
    forks: r.forks_count,
    openIssues: r.open_issues_count,
    createdAt: r.created_at,
    pushedAt: r.pushed_at,
    archived: r.archived,
    fork: r.fork,
    license: r.license?.spdx_id || null,
    owner: { login: r.owner?.login, type: r.owner?.type, avatar: r.owner?.avatar_url },
    sizeKb: r.size,
  };
}

export async function listReleases(owner, repo) {
  let list;
  try {
    list = (await ghJson(`/repos/${owner}/${repo}/releases?per_page=30`)) || [];
  } catch (e) {
    if (e.rateLimited) return [];
    throw e;
  }
  return list.map((r) => ({
    id: r.id,
    tag: r.tag_name,
    name: r.name || r.tag_name,
    prerelease: r.prerelease,
    draft: r.draft,
    publishedAt: r.published_at,
    author: r.author?.login,
    body: (r.body || '').slice(0, 4000),
    zipballUrl: r.zipball_url,
    assets: (r.assets || []).map((a) => ({
      id: a.id,
      name: a.name,
      size: a.size,
      contentType: a.content_type,
      downloadCount: a.download_count,
      url: a.url,
      browserUrl: a.browser_download_url,
      digest: a.digest || null, // GitHub publishes "sha256:<hex>" for release assets
      uploader: a.uploader?.login,
      createdAt: a.created_at,
      updatedAt: a.updated_at,
    })),
  }));
}

/** Build-provenance attestations (GitHub Artifact Attestations) for a sha256 digest. */
export async function getAttestations(owner, repo, sha256) {
  try {
    const r = await ghJson(`/repos/${owner}/${repo}/attestations/sha256:${sha256}`);
    const list = r?.attestations || [];
    return list.map((a) => {
      let predicateType = null;
      try {
        const env = a.bundle?.dsseEnvelope;
        if (env?.payload) predicateType = JSON.parse(Buffer.from(env.payload, 'base64').toString('utf8')).predicateType;
      } catch { /* ignore */ }
      return { repositoryId: a.repository_id, predicateType };
    });
  } catch {
    return [];
  }
}

/** Streams a URL to disk while hashing; enforces max size. */
export async function downloadTo(url, destFile, { accept, onProgress } = {}) {
  const res = await fetch(url, { headers: headers(accept ? { Accept: accept } : {}), redirect: 'follow' });
  if (!res.ok) throw new Error(`Download failed (${res.status}) for ${url}`);
  const total = Number(res.headers.get('content-length')) || 0;
  if (total && total > config.maxDownloadBytes) {
    throw new Error(`File is ${(total / 1048576).toFixed(1)} MB, above the ${(config.maxDownloadBytes / 1048576).toFixed(0)} MB limit (see Settings).`);
  }
  await fs.promises.mkdir(path.dirname(destFile), { recursive: true });
  const hash = crypto.createHash('sha256');
  let received = 0;
  const body = Readable.fromWeb(res.body);
  body.on('data', (chunk) => {
    received += chunk.length;
    hash.update(chunk);
    if (received > config.maxDownloadBytes) body.destroy(new Error('Download exceeded size limit.'));
    onProgress?.(received, total);
  });
  await pipeline(body, fs.createWriteStream(destFile));
  return { bytes: received, sha256: hash.digest('hex') };
}

export function sourceArchiveUrl(owner, repo, ref, useWebFallback = false) {
  // Direct github.com archive URL does not consume the 60/hr REST API quota
  if (useWebFallback || ref === 'HEAD') {
    return `https://github.com/${owner}/${repo}/archive/${encodeURIComponent(ref)}.zip`;
  }
  // zipball works for branches, tags and commit SHAs
  return `${API}/repos/${owner}/${repo}/zipball/${encodeURIComponent(ref)}`;
}
