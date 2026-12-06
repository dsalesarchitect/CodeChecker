#!/usr/bin/env node
// Command-line interface:
//   node cli.js owner/repo                       scan default-branch source
//   node cli.js owner/repo --ref v1.2.3          scan a branch/tag/commit
//   node cli.js owner/repo --release [tag]       scan release assets (latest if no tag)
//   node cli.js owner/repo --release v1 --asset app-setup.exe --source
//   node cli.js --local D:\Downloads\tool.zip    scan a local file or folder
//   add --json to print the full JSON report
import { startScan, jobs } from './src/scanner.js';

const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const val = (n) => { const i = args.indexOf(n); return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : undefined; };

if (!args.length || flag('--help') || flag('-h')) {
  console.log(`Usage:
  node cli.js <owner/repo | github-url> [--ref <branch|tag|sha>]
  node cli.js <owner/repo> --release [tag] [--asset <name>] [--source]
  node cli.js --local <file-or-folder>
  Options: --json  print full JSON report`);
  process.exit(0);
}

let req;
if (flag('--local')) req = { mode: 'local', path: val('--local') };
else if (flag('--release')) {
  req = { mode: 'release', repo: args[0], tag: val('--release'), includeSource: flag('--source') };
  const asset = val('--asset');
  if (asset) req.repo = `https://github.com/${args[0].replace(/^https:\/\/github\.com\//, '')}/releases/download/${req.tag || 'latest'}/${asset}`;
} else req = { mode: 'source', repo: args[0], ref: val('--ref') };

const C = { critical: '\x1b[41m\x1b[97m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[90m', reset: '\x1b[0m', bold: '\x1b[1m' };
const job = startScan(req);
let shown = 0;
const timer = setInterval(() => {
  const j = jobs.get(job.id);
  while (shown < j.progress.length) { if (!flag('--json')) console.error(`  [${String(j.percent).padStart(3)}%] ${j.progress[shown].msg}`); shown++; }
  if (j.status === 'error') { clearInterval(timer); console.error(`\nError: ${j.error}`); process.exit(2); }
  if (j.status !== 'done') return;
  clearInterval(timer);
  const r = j.report;
  if (flag('--json')) { console.log(JSON.stringify(r, null, 2)); process.exit(r.level === 'danger' ? 1 : 0); }
  console.log(`\n${C.bold}Verdict: ${r.verdict}${C.reset}   risk score ${r.score}/100`);
  if (r.advice) console.log(`${r.advice}`);
  console.log(`critical ${r.summary.critical} · high ${r.summary.high} · medium ${r.summary.medium} · low ${r.summary.low} · info ${r.summary.info}\n`);
  for (const f of r.findings.filter((x) => x.severity !== 'info').slice(0, 60)) {
    console.log(`${C[f.severity]}${f.severity.toUpperCase().padEnd(8)}${C.reset} ${f.title}${f.file ? `  ${C.info}${f.file}${f.line ? ':' + f.line : ''}${C.reset}` : ''}`);
    if (f.snippet) console.log(`         ${C.info}${String(f.snippet).slice(0, 160)}${C.reset}`);
  }
  for (const b of r.binaries || []) {
    console.log(`\n${C.bold}${b.name}${C.reset}  ${(b.size / 1048576).toFixed(2)} MB  sha256 ${b.sha256}`);
    if (b.frameworks?.length) console.log(`  type: ${b.frameworks.join(', ')}`);
    if (b.signature?.checked) console.log(`  signature: ${b.signature.status}${b.signature.signerName ? ' — ' + b.signature.signerName : ''}`);
    if (b.virusTotal?.checked) console.log(`  VirusTotal: ${b.virusTotal.known ? `${b.virusTotal.malicious} malicious / ${b.virusTotal.suspicious} suspicious` : 'unknown file'}`);
  }
  process.exit(r.level === 'danger' ? 1 : 0);
}, 250);
