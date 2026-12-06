// Scans a directory of source files: regex rules, secrets, deceptive Unicode,
// auto-run hooks (npm/pip/VS Code/MSBuild) and binaries hidden in the tree.
import fs from 'node:fs';
import path from 'node:path';
import { TEXT_RULES, DOC_EXT, TEXT_EXT, TEXT_BASENAMES, RISKY_EXEC_EXT, PE_EXT } from './rules.js';
import { SECRET_RULES, mask, isLikelyPlaceholder, contextSeverity } from './secrets.js';
import { config } from './config.js';
import { walkAll } from './extract.js';

const MAX_MATCHES_PER_RULE_FILE = 3;

function lineIndex(text) {
  const idx = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) idx.push(i + 1);
  return idx;
}
function lineOf(idx, pos) {
  let lo = 0, hi = idx.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (idx[mid] <= pos) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}
function snippetAt(text, idx, line, matchPos, matchLen) {
  const start = idx[line - 1];
  const end = line < idx.length ? idx[line] - 1 : text.length;
  let s = text.slice(start, end);
  if (s.length > 220) {
    const rel = matchPos - start;
    const from = Math.max(0, rel - 80);
    s = (from > 0 ? '… ' : '') + s.slice(from, from + Math.max(200, Math.min(matchLen + 40, 400))) + ' …';
  }
  return s.replace(/\t/g, '  ').trim();
}

export function sniffMagic(buf) {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return 'pe';
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return 'elf';
  if (buf.length >= 4) {
    const be = buf.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(be)) return be === 0xcafebabe && buf.length >= 8 && buf.readUInt32BE(4) > 30 ? 'java-class' : 'macho';
    if (be === 0xd0cf11e0) return 'ole'; // MSI, old Office, .suo
    if (be === 0x504b0304 || be === 0x504b0506) return 'zip';
    if (be === 0x52617221) return 'rar';
    if (be === 0x377abcaf) return '7z';
    if (be === 0x4c000000) return 'lnk';
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) return 'gzip';
  if (buf.length >= 8 && buf.toString('latin1', 0, 8) === '!<arch>\n') return 'ar';
  if (buf.length >= 5 && buf.toString('latin1', 0, 5) === '%PDF-') return 'pdf';
  return null;
}

function isProbablyText(buf) {
  const n = Math.min(buf.length, 8192);
  let ctrl = 0;
  for (let i = 0; i < n; i++) {
    const c = buf[i];
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32)) ctrl++;
  }
  return ctrl / Math.max(1, n) < 0.02;
}

function fileClass(rel) {
  const base = path.basename(rel).toLowerCase();
  const ext = path.extname(base);
  if (DOC_EXT.has(ext) || /^readme|^install|^usage|^changelog/i.test(base)) return 'docs';
  if (TEXT_EXT.has(ext) || TEXT_BASENAMES.has(base)) return 'code';
  return 'unknown';
}

// Unicode checks: Trojan Source bidi, GlassWorm variation selectors, tag smuggling, invisible identifiers, homoglyphs
function unicodeFindings(text, rel, idx, push, cls) {
  if (cls === 'docs') return;
  const checks = [
    { id: 'unicode-bidi', severity: 'high', re: /[\u202A-\u202E\u2066-\u2069]/g, title: 'Bidirectional control characters (Trojan Source)',
      desc: 'Bidi overrides make code display differently from how it executes (CVE-2021-42574).' },
    { id: 'unicode-variation-payload', severity: 'critical', re: /(?:[\uFE00-\uFE0F]|\uDB40[\uDD00-\uDDEF]){12,}/g, title: 'Hidden payload in invisible variation selectors (GlassWorm-style)',
      desc: 'Long runs of invisible Unicode variation selectors encode hidden code — used by the GlassWorm VS Code/OpenVSX worm (2025).' },
    { id: 'unicode-tags', severity: 'high', re: /(?:\uDB40[\uDC00-\uDC7F]){4,}/g, title: 'Invisible Unicode tag characters (ASCII smuggling)',
      desc: 'Unicode tag characters hide text from humans; also used for prompt-injection against AI tools.' },
    { id: 'unicode-hangul-filler', severity: 'high', re: /[\u3164\u115F\u1160\uFFA0]/g, title: 'Invisible Hangul filler used as identifier',
      desc: 'Invisible characters used as variable names to hide backdoor parameters.' },
    // only when touching ASCII identifiers: ZWJ/ZWNJ are legitimate inside Indic/Arabic/Persian words
    { id: 'unicode-zero-width', severity: 'low', re: /[A-Za-z0-9_$][\u200B-\u200D\u2060\u180E]+[A-Za-z0-9_$(.=]/g, title: 'Zero-width characters inside code identifiers', minMatches: 2,
      desc: 'Invisible characters in source code can hide logic or make two identifiers look identical.' },
    { id: 'unicode-homoglyph', severity: 'medium', re: /[A-Za-z_][\u0400-\u04FF\u0370-\u03FF]+[A-Za-z_]|[\u0400-\u04FF][A-Za-z]{2,}\b/g, title: 'Mixed-script identifier (homoglyph)',
      desc: 'Cyrillic/Greek letters that look like Latin ones can impersonate trusted names.', minMatches: 1, skipExt: /\.(?:po|json|ya?ml|svg|xml|properties|ini|strings|resx|arb|lock)$/i },
  ];
  for (const c of checks) {
    if (c.skipExt && c.skipExt.test(rel)) continue;
    const matches = [...text.matchAll(c.re)];
    if (matches.length < (c.minMatches || 1)) continue;
    const m = matches[0];
    const line = lineOf(idx, m.index);
    push({
      ruleId: c.id, title: c.title, severity: c.severity, category: 'unicode', file: rel, line,
      snippet: snippetAt(text, idx, line, m.index, m[0].length).replace(/[\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\uFE00-\uFE0F\u3164]|\uDB40[\uDC00-\uDDEF]/g, (ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase()}>`).slice(0, 300),
      desc: c.desc, count: matches.length,
    });
  }
}

function analyzePackageJson(text, rel, push) {
  let pkg;
  try { pkg = JSON.parse(text); } catch { return; }
  const scripts = pkg.scripts || {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare']) {
    const cmd = scripts[hook];
    if (!cmd) continue;
    const dangerous = /curl|wget|powershell|pwsh|node\s+-e|eval|base64|\bsh\s+-c|https?:\/\/|bun\s+|\.sh\b|nohup|&\s*$/i.test(cmd);
    const benign = /^(?:husky(?:\s+install)?|npm run build|tsc|node-gyp rebuild|patch-package|ngcc|prebuild-install|node-pre-gyp install.*|electron-builder install-app-deps|lerna bootstrap|is-ci \|\| husky.*)$/i.test(cmd.trim());
    push({
      ruleId: 'npm-lifecycle-script', category: 'install-hook', file: rel,
      severity: dangerous ? 'high' : benign ? 'info' : 'low',
      title: `npm "${hook}" script runs automatically on install`,
      snippet: `"${hook}": ${JSON.stringify(cmd)}`.slice(0, 300),
      desc: dangerous ? 'Install hook runs shell/network commands — the main infection vector of npm malware.' : 'Runs automatically during npm install. Review what it executes.',
    });
  }
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}), ...(pkg.optionalDependencies || {}) };
  for (const [name, spec] of Object.entries(deps)) {
    if (typeof spec === 'string' && /^(?:https?:|git\+|github:|[\w-]+\/[\w.-]+(?:#|$))/.test(spec) && !/^workspace:|^file:|^link:/.test(spec)) {
      push({ ruleId: 'npm-url-dependency', category: 'install-hook', severity: 'low', file: rel,
        title: `Dependency "${name}" installed from URL/Git`, snippet: `"${name}": "${spec}"`.slice(0, 300),
        desc: 'Bypasses the npm registry (and its malware scanning); content can change at any time.' });
    }
  }
}

function analyzeSetupPy(text, rel, push) {
  const hasCmdclass = /cmdclass\s*=|class\s+\w+\s*\(\s*(?:install|develop|egg_info|build_py)\s*\)/.test(text);
  const netOrExec = /\b(?:urllib|requests\.|socket\.|subprocess|os\.system|os\.popen|exec\s*\(|eval\s*\(|base64)/.test(text);
  if (hasCmdclass && netOrExec) {
    push({ ruleId: 'setup-py-hook', category: 'install-hook', severity: 'high', file: rel,
      title: 'setup.py overrides install command and runs code/network calls',
      snippet: (text.match(/cmdclass\s*=[^\n]{0,150}/) || [''])[0],
      desc: 'Runs arbitrary code when you pip install — common in malicious PyPI packages.' });
  } else if (netOrExec && /\b(?:urllib|requests\.|socket\.)/.test(text)) {
    push({ ruleId: 'setup-py-network', category: 'install-hook', severity: 'medium', file: rel,
      title: 'setup.py performs network access', snippet: '', desc: 'Network calls during installation are unusual.' });
  }
}

function analyzeVsCodeTasks(text, rel, push) {
  // tasks.json is JSONC; strip comments / trailing commas roughly
  if (!/folderOpen/.test(text)) return;
  const cmd = (text.match(/"command"\s*:\s*"([^"]{0,300})/) || [])[1] || '';
  const dangerous = /curl|wget|powershell|pwsh|iex|node\s+-e|mshta|bash\s+-c|https?:\/\/|\.vbs|\.bat|\.cmd|\.exe|\.woff|\.ttf|\.png|\.jpg/i.test(text);
  push({ ruleId: 'vscode-folder-open', category: 'install-hook', severity: dangerous ? 'critical' : 'high', file: rel,
    title: 'VS Code task runs automatically when the folder is opened',
    snippet: cmd ? `"command": "${cmd}"` : '"runOn": "folderOpen"',
    desc: 'Executes as soon as you open the repo in VS Code (if trusted). Used by fake job-interview / North-Korean "Contagious Interview" repos.' });
}

/**
 * Scan a directory. Returns { findings, stats, binaries:[absPaths], suspiciousFiles }
 */
export async function scanSourceTree(rootDir, { onProgress, displayRoot } = {}) {
  const findings = [];
  const ruleCounts = new Map();
  const push = (f) => {
    const key = f.ruleId;
    const n = (ruleCounts.get(key) || 0) + 1;
    ruleCounts.set(key, n);
    if (n > 60) return; // cap per rule; total kept in ruleCounts
    findings.push(f);
  };

  const files = await walkAll(rootDir);
  const stats = { totalFiles: files.length, textScanned: 0, skippedLarge: 0, binaries: 0, bytes: 0, extensions: {} };
  const binaries = [];
  const relOf = (abs) => (displayRoot ? path.join(displayRoot, path.relative(rootDir, abs)) : path.relative(rootDir, abs)).replace(/\\/g, '/');
  const encryptedArchives = [];

  let i = 0;
  for (const abs of files) {
    i++;
    if (i % 200 === 0) onProgress?.(i, files.length);
    const rel = relOf(abs);
    const base = path.basename(abs).toLowerCase();
    const ext = path.extname(base);
    stats.extensions[ext || '(none)'] = (stats.extensions[ext || '(none)'] || 0) + 1;

    let st;
    try { st = await fs.promises.stat(abs); } catch { continue; }
    stats.bytes += st.size;

    // name-based checks
    if (/\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|avi|zip|rar)\s*\.(?:exe|scr|pif|com|bat|cmd|vbs|js|jse|lnk|hta|msi|ps1)$/i.test(base) || /\s{5,}\.\w{2,4}$/.test(base) || /[\u202E]/.test(base)) {
      push({ ruleId: 'double-extension', category: 'binary', severity: 'high', file: rel, title: 'Deceptive file name (double extension / RLO)', desc: 'File name disguises an executable as a document or media file.' });
    }
    if (['.lnk', '.scr', '.pif', '.hta', '.vbe', '.jse', '.wsf', '.chm', '.xll', '.application', '.library-ms', '.searchconnector-ms'].includes(ext)) {
      push({ ruleId: 'risky-file-type', category: 'binary', severity: 'medium', file: rel, title: `High-risk file type (${ext})`, desc: 'These file types are rarely needed in source repositories and are frequently used by malware.' });
    }
    if (base.endsWith('.suo') || base === '.vs' ) {
      push({ ruleId: 'vs-suo', category: 'install-hook', severity: 'medium', file: rel, title: 'Visual Studio .suo file committed', desc: 'Binary IDE state files have been abused to run code when a solution is opened.' });
    }

    let fd, head;
    try {
      fd = await fs.promises.open(abs, 'r');
      head = Buffer.alloc(Math.min(8192, st.size));
      if (head.length) await fd.read(head, 0, head.length, 0);
    } catch { continue; } finally { await fd?.close(); }

    const magic = sniffMagic(head);
    if (magic === 'pe' || magic === 'elf' || magic === 'macho') {
      stats.binaries++;
      binaries.push(abs);
      if (!PE_EXT.has(ext) && !['.dylib', '.bundle', '.o', '.a', '.out', '.elf', '.axf', '.appimage', '.run'].includes(ext)) {
        push({ ruleId: 'disguised-executable', category: 'binary', severity: 'high', file: rel,
          title: `Executable disguised as "${ext || 'no extension'}" file`, snippet: `magic=${magic.toUpperCase()}`,
          desc: 'File content is a native program but its extension hides that — a common loader trick (e.g. payload stored as .woff/.png/.txt).' });
      }
      continue;
    }
    if (magic === 'ole' && ext === '.msi') { stats.binaries++; binaries.push(abs); continue; }
    if (magic === 'lnk' && ext !== '.lnk') {
      push({ ruleId: 'disguised-lnk', category: 'binary', severity: 'high', file: rel, title: 'Windows shortcut disguised with another extension', desc: 'LNK files can run arbitrary commands.' });
    }
    if ((magic === 'rar' || magic === '7z')) {
      // We cannot open RAR/7z without native tools; check RAR encryption flag heuristically
      const encrypted = magic === '7z' ? head.includes(Buffer.from([0x06, 0xf1, 0x07, 0x01])) : (head[10] & 0x80) !== 0;
      push({ ruleId: 'opaque-archive', category: 'binary', severity: encrypted ? 'high' : 'low', file: rel,
        title: encrypted ? `Password-protected ${magic.toUpperCase()} archive` : `${magic.toUpperCase()} archive (contents not scanned)`,
        desc: encrypted ? 'Encrypted archives hide their contents from scanners — a top malware delivery method on GitHub.' : 'Install 7-Zip and extract manually to inspect contents.' });
      if (encrypted) encryptedArchives.push(rel);
      continue;
    }

    const cls = fileClass(rel);
    if (cls === 'unknown' && !isProbablyText(head)) continue;
    if (st.size > config.maxTextFileBytes) { stats.skippedLarge++; continue; }

    let text;
    try { text = await fs.promises.readFile(abs, 'utf8'); } catch { continue; }
    if (text.indexOf('\u0000') !== -1) continue;
    stats.textScanned++;
    const idx = lineIndex(text);
    const scope = cls === 'docs' ? 'docs' : 'code';
    const isMin = /\.min\.(?:js|css)$|[\\/](?:dist|vendor|third_party|node_modules)[\\/]/i.test(rel);

    for (const rule of TEXT_RULES) {
      if (rule.scope !== 'all' && rule.scope !== scope) continue;
      if (rule.fileRe && !rule.fileRe.test(rel)) continue;
      if (isMin && (rule.id === 'whitespace-hiding' || rule.id === 'b64-blob' || rule.id === 'hex-blob')) continue;
      if (!rule.re.test(text)) continue;
      if (rule.also && !rule.also.test(text)) continue;
      const g = new RegExp(rule.re.source, rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g');
      const all = [...text.matchAll(g)];
      if (all.length < (rule.minMatches || 1)) continue;
      for (const m of all.slice(0, MAX_MATCHES_PER_RULE_FILE)) {
        const line = lineOf(idx, m.index);
        push({ ruleId: rule.id, title: rule.title, severity: rule.severity, category: rule.category, file: rel, line,
          snippet: snippetAt(text, idx, line, m.index, m[0].length), desc: rule.desc, count: all.length });
      }
    }

    // secrets (skip lock files / docs at lower severity)
    if (!/(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|\.lock)$/i.test(rel)) {
      for (const s of SECRET_RULES) {
        const g = new RegExp(s.re.source, s.re.flags + 'g');
        let k = 0;
        for (const m of text.matchAll(g)) {
          const value = m[1] || m[0];
          if (isLikelyPlaceholder(value)) continue;
          if (s.id === 'generic-password' && (/\b(?:process\.env|os\.environ|getenv|config\.)/.test(value) || cls === 'docs')) continue;
          const line = lineOf(idx, m.index);
          const sev = contextSeverity(s.severity, rel);
          const raw = snippetAt(text, idx, line, m.index, m[0].length);
          push({ ruleId: `secret:${s.id}`, title: `Leaked secret: ${s.title}`, severity: sev, category: 'secret', file: rel, line,
            snippet: raw.split(value).join(mask(value)).slice(0, 240),
            desc: 'Credentials committed to source can be abused by anyone. If this is your repo: revoke and rotate the key now.' });
          if (++k >= 2) break;
        }
      }
    }

    unicodeFindings(text, rel, idx, push, cls);

    if (base === 'package.json' && !/node_modules/.test(rel)) analyzePackageJson(text, rel, push);
    if (base === 'setup.py') analyzeSetupPy(text, rel, push);
    if (/(?:^|\/)\.vscode\/tasks\.json$/i.test(rel)) analyzeVsCodeTasks(text, rel, push);
    if (/(?:^|\/)\.vscode\/settings\.json$/i.test(rel) && /"(?:terminal\.integrated\.(?:shellArgs|profiles|env)|python\.(?:defaultInterpreterPath|pythonPath)|git\.path|npm\.packageManager)"/.test(text) && /powershell|cmd|curl|https?:/.test(text)) {
      push({ ruleId: 'vscode-settings-exec', category: 'install-hook', severity: 'medium', file: rel, title: 'Workspace settings change executable paths / shell args', desc: 'Repo-provided VS Code settings can point tools at attacker-controlled programs.' });
    }
    if (/\.pth$/.test(base) && /^\s*import\s/m.test(text)) {
      push({ ruleId: 'python-pth-exec', category: 'install-hook', severity: 'high', file: rel, title: '.pth file executes code at Python startup', desc: 'Lines starting with "import" in .pth files run on every Python launch.' });
    }
  }
  onProgress?.(files.length, files.length);

  return { findings, stats, binaries, ruleCounts: Object.fromEntries(ruleCounts), encryptedArchives };
}
