// Scan orchestration: jobs, progress, GitHub source/release workflows, verdict.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { config } from './config.js';
import { parseRepoRef, getRepoInfo, listReleases, downloadTo, sourceArchiveUrl, getAttestations } from './github.js';
import { extractRecursive, walkAll } from './extract.js';
import { scanSourceTree, sniffMagic } from './sourceScanner.js';
import { analyzeBinary } from './binary.js';
import { TEXT_RULES, SEVERITY_WEIGHT, SEVERITY_ORDER, CATEGORIES } from './rules.js';

const MAX_DEEP_BINARIES = 20;
const MAX_VT_LOOKUPS = 6;
export const jobs = new Map();

function newJob(target) {
  const id = crypto.randomBytes(6).toString('hex');
  const job = { id, target, status: 'running', progress: [], percent: 0, startedAt: new Date().toISOString(), report: null, error: null };
  jobs.set(id, job);
  // prune old jobs
  if (jobs.size > 50) jobs.delete(jobs.keys().next().value);
  return job;
}

function log(job, msg, percent) {
  job.progress.push({ t: Date.now(), msg });
  if (typeof percent === 'number') job.percent = Math.max(job.percent, Math.min(100, Math.round(percent)));
}

export function computeVerdict(findings) {
  const summary = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0]));
  let score = 0;
  const seen = new Map();
  for (const f of findings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
    // diminishing returns for the same rule repeating
    const n = (seen.get(f.ruleId) || 0) + 1;
    seen.set(f.ruleId, n);
    score += (SEVERITY_WEIGHT[f.severity] || 0) / n;
  }
  score = Math.round(Math.min(100, score));
  let verdict, level;
  if (summary.critical > 0 || score >= 70) { verdict = 'Not safe to install — Do NOT run'; level = 'danger'; }
  else if (summary.high > 0 || score >= 30) { verdict = 'Not recommended to install — Review warnings'; level = 'warn'; }
  else if (summary.medium > 0 || score >= 8) { verdict = 'Use caution — Review findings before installing'; level = 'review'; }
  else { verdict = 'Likely safe to install — No threats found'; level = 'clean'; }
  return { score, verdict, level, summary };
}

function buildAdvice(verdictObj, binaries = []) {
  const { level } = verdictObj;
  if (level === 'danger') return 'Critical or multiple high-risk threats were detected. Do NOT install or run this software.';
  if (level === 'warn') return 'High-risk patterns were found. Do not install unless you reviewed every warning below and trust the author.';
  if (level === 'review') return 'Some unusual patterns were found. Check the findings below before deciding whether to install.';
  const hasBins = binaries.length > 0;
  const allSigned = hasBins && binaries.every((b) => b.signature?.status === 'Valid');
  const anyUnsigned = hasBins && binaries.some((b) => b.signature?.checked && b.signature.status === 'NotSigned');
  if (allSigned) return 'No malicious patterns were detected and the digital signature is valid. Safe to install if you trust the publisher.';
  if (anyUnsigned) return 'No malicious patterns were detected, though the installer is not digitally signed (common for open-source apps). Safe to install if downloaded from the official repo.';
  return 'No malicious patterns, backdoors, or leaked secrets were detected in this scan.';
}

function repoContextFindings(repo, hasExecutables) {
  if (repo.rateLimited) return [];
  const out = [];
  const ageDays = (Date.now() - new Date(repo.createdAt).getTime()) / 86400000;
  if (ageDays < 30) out.push({ ruleId: 'repo-new', category: 'repo', severity: hasExecutables ? 'medium' : 'low', title: `Repository is only ${Math.max(0, Math.floor(ageDays))} days old`, desc: 'Malware repos are typically new, created in bulk and deleted quickly.' });
  if (repo.stars < 5 && hasExecutables) out.push({ ruleId: 'repo-unpopular', category: 'repo', severity: 'low', title: `Very few stars (${repo.stars}) for a project shipping executables`, desc: 'Little community vetting. Note: stars can also be faked.' });
  if (repo.archived) out.push({ ruleId: 'repo-archived', category: 'repo', severity: 'info', title: 'Repository is archived', desc: 'No longer maintained; security fixes are unlikely.' });
  if (repo.fork) out.push({ ruleId: 'repo-fork', category: 'repo', severity: 'low', title: 'Repository is a fork', desc: 'Malicious forks clone popular projects and add backdoors. Compare with the upstream project.' });
  if (!repo.license) out.push({ ruleId: 'repo-no-license', category: 'repo', severity: 'info', title: 'No license detected', desc: 'Not a security issue by itself.' });
  return out;
}

function docRulesOn(text, file) {
  const out = [];
  for (const r of TEXT_RULES) {
    if (r.scope !== 'docs' && r.scope !== 'all') continue;
    const all = [...text.matchAll(new RegExp(r.re.source, r.re.flags.replace('g', '') + 'g'))];
    if (all.length < (r.minMatches || 1)) continue;
    out.push({ ruleId: r.id, title: r.title, severity: r.severity, category: r.category, file, snippet: all[0][0].slice(0, 200), desc: r.desc });
  }
  return out;
}

async function scanBinaries(job, absList, rootDir, displayRoot, findings, binaryReports, vtBudget, pctFrom, pctTo) {
  const list = absList.slice(0, MAX_DEEP_BINARIES);
  if (absList.length > list.length) log(job, `Found ${absList.length} binaries; analyzing the first ${list.length} in depth.`);
  for (let i = 0; i < list.length; i++) {
    const abs = list[i];
    const rel = path.join(displayRoot || '', path.relative(rootDir, abs)).replace(/\\/g, '/');
    log(job, `Analyzing binary ${rel}`, pctFrom + ((pctTo - pctFrom) * i) / Math.max(1, list.length));
    const useVT = vtBudget.n < MAX_VT_LOOKUPS && Boolean(config.virusTotalKey);
    if (useVT) vtBudget.n++;
    try {
      const r = await analyzeBinary(abs, { displayName: rel, virusTotal: useVT });
      binaryReports.push(r.info);
      findings.push(...r.findings);
    } catch (e) {
      log(job, `Binary analysis failed for ${rel}: ${e.message}`);
    }
  }
}

async function scanExtractedTree(job, dir, displayRoot, findings, binaryReports, vtBudget, pct) {
  log(job, 'Scanning files for malicious patterns, secrets and hidden code…', pct[0]);
  const res = await scanSourceTree(dir, {
    displayRoot,
    onProgress: (i, n) => { job.percent = Math.max(job.percent, Math.round(pct[0] + ((pct[1] - pct[0]) * i) / Math.max(1, n))); },
  });
  findings.push(...res.findings);
  log(job, `Scanned ${res.stats.textScanned} text files out of ${res.stats.totalFiles}; ${res.stats.binaries} binaries found.`, pct[1]);
  if (res.binaries.length) await scanBinaries(job, res.binaries, dir, displayRoot, findings, binaryReports, vtBudget, pct[1], pct[2]);
  return res;
}

function workDirFor(job) {
  return path.join(config.workDir, job.id);
}

async function cleanup(job) {
  if (config.keepFiles) return;
  try { await fs.promises.rm(workDirFor(job), { recursive: true, force: true }); } catch { /* ignore */ }
  if (job.target?.cleanupDir) {
    try { await fs.promises.rm(job.target.cleanupDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

function finalize(job, parts) {
  const { findings } = parts;
  // order by severity
  findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  const verdict = computeVerdict(findings);
  const advice = buildAdvice(verdict, parts.binaries);
  job.report = {
    id: job.id,
    target: job.target,
    startedAt: job.startedAt,
    finishedAt: new Date().toISOString(),
    ...verdict,
    advice,
    categories: CATEGORIES,
    ...parts,
  };
  job.status = 'done';
  job.percent = 100;
  log(job, `Done: ${verdict.verdict} (risk score ${verdict.score}/100).`);
  saveReport(job.report).catch(() => {});
}

async function saveReport(report) {
  const dir = path.join(config.root, 'reports');
  await fs.promises.mkdir(dir, { recursive: true });
  const t = report.target;
  const label = (t.repo ? `${t.owner}_${t.repo}` : path.basename(t.path || 'local')).replace(/[^\w.-]+/g, '_');
  await fs.promises.writeFile(path.join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}_${label}_${report.id}.json`), JSON.stringify(report, null, 2));
}

// ----------------------------------------------------------------------------------
// Public entry points

export function startScan(request) {
  const job = newJob(request);
  run(job, request).catch(async (e) => {
    job.status = 'error';
    job.error = e.message;
    log(job, `Error: ${e.message}`);
    await cleanup(job);
  });
  return job;
}

async function run(job, req) {
  await fs.promises.mkdir(workDirFor(job), { recursive: true });
  if (req.mode === 'local') return runLocal(job, req);
  const ref = parseRepoRef(req.repo);
  job.target = { ...req, owner: ref.owner, repo: ref.repo };
  log(job, `Fetching repository info for ${ref.owner}/${ref.repo}…`, 2);
  const repo = await getRepoInfo(ref.owner, ref.repo);
  if (req.mode === 'release') return runRelease(job, req, ref, repo);
  return runSource(job, req, ref, repo);
}

async function runSource(job, req, ref, repo) {
  const gitRef = req.ref || ref.ref || ref.tag || repo.defaultBranch;
  job.target.ref = gitRef;
  const zip = path.join(workDirFor(job), 'source.zip');
  log(job, `Downloading source archive (${gitRef})…`, 5);
  const dl = await downloadTo(sourceArchiveUrl(ref.owner, ref.repo, gitRef, Boolean(repo.rateLimited)), zip, {
    onProgress: (r) => { job.percent = Math.max(job.percent, Math.min(25, 5 + Math.round(r / 2e6))); },
  });
  log(job, `Downloaded ${(dl.bytes / 1048576).toFixed(2)} MB (sha256 ${dl.sha256.slice(0, 16)}…). Extracting…`, 25);
  const out = path.join(workDirFor(job), 'src');
  const ex = await extractRecursive(zip, out, { maxDepth: 2 });
  // GitHub zipballs have a single top folder "owner-repo-sha"
  const top = (await fs.promises.readdir(out))[0];
  const root = top && (await fs.promises.stat(path.join(out, top))).isDirectory() ? path.join(out, top) : out;
  const findings = [];
  const binaryReports = [];
  const vtBudget = { n: 0 };
  for (const w of ex.warnings) findings.push({ ruleId: 'extract-warning', category: 'binary', severity: /traversal|bomb/i.test(w) ? 'high' : 'info', title: w, desc: 'Reported while extracting the archive.' });
  for (const e of ex.encrypted) findings.push({ ruleId: 'encrypted-zip-entry', category: 'binary', severity: 'high', title: 'Password-protected file inside archive', file: e, desc: 'Encrypted content cannot be scanned and is a common malware delivery method.' });
  const res = await scanExtractedTree(job, root, '', findings, binaryReports, vtBudget, [30, 75, 95]);
  findings.push(...repoContextFindings(repo, res.stats.binaries > 0));
  finalize(job, { kind: 'source', repo, ref: gitRef, archive: { sha256: dl.sha256, bytes: dl.bytes }, stats: res.stats, ruleCounts: res.ruleCounts, binaries: binaryReports, findings });
  await cleanup(job);
}

async function verifyAgainstChecksumFiles(job, release, asset, sha256, findings) {
  const sumAssets = release.assets.filter((a) => a.id !== asset.id && a.size < 2 * 1048576 && /(?:sha256|checksum|sums|\.sha256sum|\.sha256|hashes)/i.test(a.name) && !/\.(?:sig|asc|pem|minisig)$/i.test(a.name));
  const result = { checked: [], matched: null };
  for (const s of sumAssets.slice(0, 4)) {
    try {
      const file = path.join(workDirFor(job), 'sums', s.name);
      await downloadTo(s.url, file, { accept: 'application/octet-stream' });
      const text = await fs.promises.readFile(file, 'utf8');
      const listed = new RegExp(`\\b([a-f0-9]{64})\\b[ \\t*]+\\.?/?${asset.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*$`, 'im').exec(text)
        || (s.name.startsWith(asset.name) ? /\b([a-f0-9]{64})\b/i.exec(text) : null);
      result.checked.push(s.name);
      if (listed) {
        const ok = listed[1].toLowerCase() === sha256;
        result.matched = { file: s.name, ok };
        findings.push(ok
          ? { ruleId: 'checksum-ok', category: 'release', severity: 'info', file: asset.name, title: `SHA-256 matches published ${s.name}`, desc: 'File matches the checksum published in the release. (Checksums in the same release only protect against corruption, not against a compromised account.)' }
          : { ruleId: 'checksum-mismatch', category: 'release', severity: 'critical', file: asset.name, title: `SHA-256 does NOT match ${s.name}`, snippet: `expected ${listed[1]} got ${sha256}`, desc: 'Downloaded file differs from the published checksum — possible tampering.' });
        break;
      }
    } catch (e) {
      log(job, `Checksum file ${s.name} could not be read: ${e.message}`);
    }
  }
  return result;
}

async function runRelease(job, req, ref, repo) {
  log(job, 'Listing releases…', 4);
  const releases = await listReleases(ref.owner, ref.repo);
  if (!releases.length) throw new Error('This repository has no GitHub releases.');
  const rawTag = req.tag || ref.tag;
  const tag = rawTag === 'latest' ? undefined : rawTag;
  const release = tag ? releases.find((r) => r.tag === tag) : releases.find((r) => !r.draft && !r.prerelease) || releases[0];
  if (!release) throw new Error(`Release "${tag}" not found.`);
  job.target.tag = release.tag;

  let assets = release.assets;
  if (Array.isArray(req.assetIds) && req.assetIds.length) assets = assets.filter((a) => req.assetIds.map(String).includes(String(a.id)));
  else if (ref.assetName) assets = assets.filter((a) => a.name === ref.assetName);
  else assets = assets.filter((a) => !/(?:sha256|checksum|sums|\.sig|\.asc|\.pem|\.sbom|\.intoto\.jsonl|\.minisig|\.txt|\.json)$/i.test(a.name)).slice(0, 5);
  if (!assets.length && !req.includeSource) throw new Error('No matching release assets to scan.');

  const findings = [];
  const binaryReports = [];
  const assetReports = [];
  const vtBudget = { n: 0 };
  findings.push(...docRulesOn(release.body || '', `Release notes (${release.tag})`));

  const n = assets.length + (req.includeSource ? 1 : 0);
  let k = 0;
  const span = (i) => [8 + (85 * i) / n, 8 + (85 * (i + 1)) / n];

  for (const asset of assets) {
    const [p0, p1] = span(k++);
    const ar = { name: asset.name, size: asset.size, downloads: asset.downloadCount, uploader: asset.uploader, createdAt: asset.createdAt, updatedAt: asset.updatedAt, githubDigest: asset.digest };
    assetReports.push(ar);
    const dir = path.join(workDirFor(job), `asset_${asset.id}`);
    const file = path.join(dir, asset.name.replace(/[\\/:*?"<>|]/g, '_'));
    log(job, `Downloading ${asset.name} (${(asset.size / 1048576).toFixed(1)} MB)…`, p0);
    const dl = await downloadTo(asset.url, file, {
      accept: 'application/octet-stream',
      onProgress: (r, t) => { job.percent = Math.max(job.percent, Math.round(p0 + ((p1 - p0) * 0.4 * r) / Math.max(1, t || asset.size))); },
    });
    ar.sha256 = dl.sha256;

    // 1. GitHub-published digest
    if (asset.digest?.startsWith('sha256:')) {
      const ok = asset.digest.slice(7).toLowerCase() === dl.sha256;
      ar.digestMatch = ok;
      findings.push(ok
        ? { ruleId: 'gh-digest-ok', category: 'release', severity: 'info', file: asset.name, title: 'SHA-256 matches GitHub-recorded asset digest', desc: 'The download is byte-identical to what GitHub recorded at upload time.' }
        : { ruleId: 'gh-digest-mismatch', category: 'release', severity: 'critical', file: asset.name, title: 'SHA-256 differs from GitHub-recorded digest', snippet: `${asset.digest} vs sha256:${dl.sha256}`, desc: 'Download does not match the asset digest — possible interception or corruption.' });
    }
    // 2. checksum files in the release
    ar.checksumFile = await verifyAgainstChecksumFiles(job, release, asset, dl.sha256, findings);
    // 3. build provenance attestations
    const att = await getAttestations(ref.owner, ref.repo, dl.sha256);
    ar.attestations = att;
    if (att.length) findings.push({ ruleId: 'attestation-found', category: 'release', severity: 'info', file: asset.name, title: `Build provenance attestation found (${att.length})`, snippet: [...new Set(att.map((a) => a.predicateType).filter(Boolean))].join(', '), desc: 'GitHub Artifact Attestation links this file to a CI build. Verify fully with: gh attestation verify <file> --repo ' + `${ref.owner}/${ref.repo}` });
    // 4. asset replaced long after release published
    if (release.publishedAt && asset.updatedAt && new Date(asset.updatedAt) - new Date(release.publishedAt) > 3 * 86400000) {
      findings.push({ ruleId: 'asset-replaced', category: 'release', severity: 'medium', file: asset.name, title: 'Asset uploaded/modified days after the release was published', snippet: `release ${release.publishedAt} → asset ${asset.updatedAt}`, desc: 'Attackers with repo access sometimes swap release binaries after publication.' });
    }
    if (asset.uploader && release.author && asset.uploader !== release.author && asset.uploader !== 'github-actions[bot]') {
      findings.push({ ruleId: 'asset-uploader', category: 'release', severity: 'info', file: asset.name, title: `Asset uploaded by ${asset.uploader}, release authored by ${release.author}`, desc: 'Different accounts touched this release.' });
    }

    // 5. content analysis
    const head = Buffer.alloc(16);
    const fd = await fs.promises.open(file, 'r');
    await fd.read(head, 0, 16, 0);
    await fd.close();
    const magic = sniffMagic(head);
    const mid = p0 + (p1 - p0) * 0.45;
    if (magic === 'zip' || /\.(?:tar\.gz|tgz|tar)$/i.test(asset.name)) {
      log(job, `Extracting ${asset.name}…`, mid);
      const out = path.join(dir, 'x');
      try {
        const ex = await extractRecursive(file, out, { maxDepth: 2 });
        for (const e of ex.encrypted) findings.push({ ruleId: 'encrypted-zip-entry', category: 'binary', severity: 'high', title: 'Password-protected file inside release archive', file: `${asset.name} → ${e}`, desc: 'Encrypted content cannot be scanned — a top malware delivery tactic.' });
        for (const w of ex.warnings) findings.push({ ruleId: 'extract-warning', category: 'binary', severity: /traversal|bomb/i.test(w) ? 'high' : 'info', title: w, file: asset.name, desc: 'Reported while extracting.' });
        const res = await scanExtractedTree(job, out, asset.name, findings, binaryReports, vtBudget, [mid, mid + (p1 - mid) * 0.4, p1]);
        ar.stats = res.stats;
        // also reputation of the archive itself
        if (config.virusTotalKey && vtBudget.n < MAX_VT_LOOKUPS) {
          vtBudget.n++;
          const r = await analyzeBinary(file, { displayName: asset.name, deep: false, signature: false, virusTotal: true });
          ar.virusTotal = r.info.virusTotal;
          findings.push(...r.findings.filter((f) => f.category === 'reputation'));
        }
      } catch (e) {
        findings.push({ ruleId: 'extract-failed', category: 'binary', severity: 'low', file: asset.name, title: `Could not extract archive: ${e.message}`, desc: '' });
      }
    } else {
      log(job, `Analyzing ${asset.name} (${magic || 'unknown type'})…`, mid);
      const useVT = Boolean(config.virusTotalKey) && vtBudget.n < MAX_VT_LOOKUPS;
      if (useVT) vtBudget.n++;
      const r = await analyzeBinary(file, { displayName: asset.name, virusTotal: useVT });
      binaryReports.push(r.info);
      findings.push(...r.findings);
      if (magic === 'rar' || magic === '7z') findings.push({ ruleId: 'opaque-archive', category: 'binary', severity: 'low', file: asset.name, title: `${magic.toUpperCase()} archive: contents not scanned`, desc: 'Extract manually with 7-Zip and scan the folder with "Local" mode.' });
    }
  }

  let sourceStats = null;
  if (req.includeSource) {
    const [p0, p1] = span(k++);
    const zip = path.join(workDirFor(job), 'source.zip');
    log(job, `Downloading source code for ${release.tag}…`, p0);
    await downloadTo(sourceArchiveUrl(ref.owner, ref.repo, release.tag), zip);
    const out = path.join(workDirFor(job), 'src');
    await extractRecursive(zip, out, { maxDepth: 1 });
    const top = (await fs.promises.readdir(out))[0];
    const res = await scanExtractedTree(job, path.join(out, top), 'source', findings, binaryReports, vtBudget, [p0 + (p1 - p0) * 0.3, p0 + (p1 - p0) * 0.8, p1]);
    sourceStats = res.stats;
  }

  findings.push(...repoContextFindings(repo, binaryReports.length > 0));
  finalize(job, {
    kind: 'release', repo,
    release: { tag: release.tag, name: release.name, publishedAt: release.publishedAt, author: release.author, prerelease: release.prerelease, assetCount: release.assets.length },
    assets: assetReports, stats: sourceStats, binaries: binaryReports, findings,
  });
  await cleanup(job);
}

async function runLocal(job, req) {
  const p = path.resolve(String(req.path || ''));
  const st = await fs.promises.stat(p).catch(() => null);
  if (!st) throw new Error(`Path not found: ${p}`);
  job.target = { ...req, path: p };
  const findings = [];
  const binaryReports = [];
  const vtBudget = { n: 0 };
  if (st.isDirectory()) {
    const res = await scanExtractedTree(job, p, path.basename(p), findings, binaryReports, vtBudget, [5, 70, 95]);
    finalize(job, { kind: 'local', path: p, stats: res.stats, binaries: binaryReports, findings });
    await cleanup(job);
    return;
  }
  const head = Buffer.alloc(16);
  const fd = await fs.promises.open(p, 'r');
  await fd.read(head, 0, 16, 0);
  await fd.close();
  const magic = sniffMagic(head);
  if (magic === 'zip' || /\.(?:tar\.gz|tgz|tar)$/i.test(p)) {
    log(job, 'Extracting archive…', 5);
    const out = path.join(workDirFor(job), 'x');
    const ex = await extractRecursive(p, out, { maxDepth: 2 });
    for (const e of ex.encrypted) findings.push({ ruleId: 'encrypted-zip-entry', category: 'binary', severity: 'high', title: 'Password-protected file inside archive', file: e, desc: 'Encrypted content cannot be scanned.' });
    const res = await scanExtractedTree(job, out, path.basename(p), findings, binaryReports, vtBudget, [15, 70, 95]);
    finalize(job, { kind: 'local', path: p, stats: res.stats, binaries: binaryReports, findings });
    await cleanup(job);
    return;
  }
  log(job, `Analyzing ${path.basename(p)}…`, 10);
  const r = await analyzeBinary(p, { displayName: path.basename(p), deep: Boolean(magic), signature: Boolean(magic) || /\.ps1$/i.test(p), virusTotal: Boolean(config.virusTotalKey) });
  binaryReports.push(r.info);
  findings.push(...r.findings);
  // A single script/text file: run the source rules on its folder copy
  if (!magic) {
    const tmp = path.join(workDirFor(job), 'single');
    await fs.promises.mkdir(tmp, { recursive: true });
    await fs.promises.copyFile(p, path.join(tmp, path.basename(p)));
    const res = await scanSourceTree(tmp, {});
    findings.push(...res.findings);
  }
  finalize(job, { kind: 'local', path: p, binaries: binaryReports, findings });
  await cleanup(job);
}

export { walkAll };
