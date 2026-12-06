// Static analysis of installers / executables: hashes, PE structure, packers, imports,
// embedded strings, installer framework, Authenticode signature, VirusTotal reputation.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { TEXT_RULES } from './rules.js';
import { sniffMagic } from './sourceScanner.js';
import { config } from './config.js';

const STRINGS_MAX_BYTES = 120 * 1048576;

export function entropy(buf, start = 0, end = buf.length) {
  const len = end - start;
  if (len <= 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[buf[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (!counts[i]) continue;
    const p = counts[i] / len;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

export async function hashFile(file) {
  const sha256 = crypto.createHash('sha256');
  const sha1 = crypto.createHash('sha1');
  const md5 = crypto.createHash('md5');
  await new Promise((resolve, reject) => {
    fs.createReadStream(file).on('data', (c) => { sha256.update(c); sha1.update(c); md5.update(c); }).on('end', resolve).on('error', reject);
  });
  return { sha256: sha256.digest('hex'), sha1: sha1.digest('hex'), md5: md5.digest('hex') };
}

// ---------------- PE parsing ----------------
const MACHINES = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c0: 'ARM', 0x1c4: 'ARMv7', 0x200: 'IA64' };
const SUBSYSTEMS = { 1: 'Native', 2: 'Windows GUI', 3: 'Console', 9: 'WinCE', 10: 'EFI app', 14: 'Xbox' };
const PACKER_SECTIONS = {
  UPX0: 'UPX', UPX1: 'UPX', UPX2: 'UPX', '.aspack': 'ASPack', '.adata': 'ASPack', '.MPRESS1': 'MPRESS', '.MPRESS2': 'MPRESS',
  '.themida': 'Themida', '.winlice': 'WinLicense', '.vmp0': 'VMProtect', '.vmp1': 'VMProtect', '.vmp2': 'VMProtect',
  '.enigma1': 'Enigma Protector', '.enigma2': 'Enigma Protector', '.petite': 'Petite', '.nsp0': 'NsPack', '.nsp1': 'NsPack',
  '.perplex': 'Perplex', 'PEC2': 'PECompact', '.yP': 'Y0da', '.boom': 'Boomerang', '.kkrunchy': 'kkrunchy', '.packed': 'Unknown packer', '.ndata': null,
};

function rvaToOffset(rva, sections) {
  for (const s of sections) {
    const size = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + size) return rva - s.virtualAddress + s.rawPointer;
  }
  return -1;
}

function readCString(buf, off, max = 256) {
  if (off < 0 || off >= buf.length) return '';
  let end = off;
  while (end < buf.length && end - off < max && buf[end] !== 0) end++;
  return buf.toString('latin1', off, end);
}

export function parsePE(buf) {
  if (buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) return null;
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 24 > buf.length || buf.readUInt32LE(peOff) !== 0x00004550) return null;
  const coff = peOff + 4;
  const machine = buf.readUInt16LE(coff);
  const nSections = buf.readUInt16LE(coff + 2);
  const timestamp = buf.readUInt32LE(coff + 4);
  const optSize = buf.readUInt16LE(coff + 16);
  const characteristics = buf.readUInt16LE(coff + 18);
  const opt = coff + 20;
  const magic = buf.readUInt16LE(opt);
  const is64 = magic === 0x20b;
  const subsystem = buf.readUInt16LE(opt + 68);
  const dllChars = buf.readUInt16LE(opt + 70);
  const ddOff = opt + (is64 ? 112 : 96);
  const nDD = buf.readUInt32LE(opt + (is64 ? 108 : 92));
  const dd = [];
  for (let i = 0; i < Math.min(nDD, 16); i++) {
    const o = ddOff + i * 8;
    if (o + 8 > buf.length) break;
    dd.push({ rva: buf.readUInt32LE(o), size: buf.readUInt32LE(o + 4) });
  }
  const sections = [];
  const secOff = opt + optSize;
  for (let i = 0; i < nSections && i < 96; i++) {
    const o = secOff + i * 40;
    if (o + 40 > buf.length) break;
    const name = buf.toString('latin1', o, o + 8).replace(/\0+$/, '');
    const s = {
      name,
      virtualSize: buf.readUInt32LE(o + 8),
      virtualAddress: buf.readUInt32LE(o + 12),
      rawSize: buf.readUInt32LE(o + 16),
      rawPointer: buf.readUInt32LE(o + 20),
      flags: buf.readUInt32LE(o + 36),
    };
    const end = Math.min(buf.length, s.rawPointer + s.rawSize);
    s.entropy = s.rawSize ? entropy(buf, Math.min(s.rawPointer, buf.length), end) : 0;
    s.executable = Boolean(s.flags & 0x20000000);
    s.writable = Boolean(s.flags & 0x80000000);
    sections.push(s);
  }
  const lastEnd = sections.reduce((m, s) => Math.max(m, s.rawPointer + s.rawSize), 0);
  const security = dd[4] || { rva: 0, size: 0 }; // for cert table "rva" is a file offset
  let overlayStart = lastEnd;
  let overlaySize = Math.max(0, buf.length - lastEnd);
  if (security.size && security.rva >= lastEnd) overlaySize = Math.max(0, security.rva - lastEnd); // exclude signature

  // imports
  const imports = {};
  try {
    const imp = dd[1];
    if (imp && imp.rva) {
      let o = rvaToOffset(imp.rva, sections);
      for (let n = 0; o > 0 && o + 20 <= buf.length && n < 512; n++, o += 20) {
        const oft = buf.readUInt32LE(o);
        const nameRva = buf.readUInt32LE(o + 12);
        const ft = buf.readUInt32LE(o + 16);
        if (!nameRva && !ft) break;
        const dll = readCString(buf, rvaToOffset(nameRva, sections)).toLowerCase();
        if (!dll) continue;
        const fns = [];
        let t = rvaToOffset(oft || ft, sections);
        const step = is64 ? 8 : 4;
        for (let k = 0; t > 0 && t + step <= buf.length && k < 4000; k++, t += step) {
          const lo = buf.readUInt32LE(t);
          const hi = is64 ? buf.readUInt32LE(t + 4) : 0;
          if (!lo && !hi) break;
          const byOrdinal = is64 ? (hi & 0x80000000) !== 0 : (lo & 0x80000000) !== 0;
          if (byOrdinal) { fns.push(`#${lo & 0xffff}`); continue; }
          const nm = readCString(buf, rvaToOffset(lo & 0x7fffffff, sections) + 2, 128);
          if (nm) fns.push(nm);
        }
        imports[dll] = (imports[dll] || []).concat(fns);
      }
    }
  } catch { /* malformed import table */ }

  const packers = [...new Set(sections.map((s) => PACKER_SECTIONS[s.name]).filter(Boolean))];
  return {
    machine: MACHINES[machine] || `0x${machine.toString(16)}`,
    is64,
    isDll: Boolean(characteristics & 0x2000),
    subsystem: SUBSYSTEMS[subsystem] || String(subsystem),
    timestamp: timestamp ? new Date(timestamp * 1000).toISOString() : null,
    timestampRaw: timestamp,
    aslr: Boolean(dllChars & 0x40),
    dep: Boolean(dllChars & 0x100),
    cfg: Boolean(dllChars & 0x4000),
    isDotNet: Boolean(dd[14] && dd[14].rva),
    hasSignatureBlock: Boolean(security.size),
    sections,
    overlay: { offset: overlayStart, size: overlaySize },
    imports,
    importCount: Object.values(imports).reduce((a, b) => a + b.length, 0),
    packers,
  };
}

// API groups that, combined, indicate malicious capability
const API_GROUPS = [
  { id: 'api-injection', severity: 'high', title: 'Process-injection API set', apis: ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'NtCreateThreadEx', 'QueueUserAPC', 'SetThreadContext', 'NtUnmapViewOfSection', 'ZwUnmapViewOfSection'], min: 3,
    desc: 'Allocates and writes memory in other processes and starts threads there — hallmark of loaders/RATs.' },
  { id: 'api-keylog', severity: 'low', title: 'Keyboard-capture APIs', apis: ['SetWindowsHookExA', 'SetWindowsHookExW', 'GetAsyncKeyState', 'GetKeyboardState', 'GetForegroundWindow', 'GetWindowTextW', 'GetWindowTextA', 'MapVirtualKeyW', 'MapVirtualKeyA'], min: 5,
    desc: 'Can capture keystrokes. Also used by legit hotkey tools.' },
  { id: 'api-credential', severity: 'medium', title: 'Credential decryption APIs', apis: ['CryptUnprotectData', 'CredEnumerateA', 'CredEnumerateW', 'LsaRetrievePrivateData'], min: 1,
    desc: 'Decrypts stored credentials (browsers, Windows vault).' },
  { id: 'api-download', severity: 'low', title: 'Direct download APIs', apis: ['URLDownloadToFileA', 'URLDownloadToFileW', 'InternetOpenUrlA', 'InternetOpenUrlW', 'WinHttpOpen'], min: 1,
    desc: 'Downloads files from the internet (normal for updaters/installers).' },
  { id: 'api-antidebug', severity: 'low', title: 'Anti-debugging APIs', apis: ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess', 'OutputDebugStringA'], min: 2,
    desc: 'Detects debuggers. Common in protected software and in malware.' },
  { id: 'api-dynamic', severity: 'info', title: 'Minimal imports with dynamic API resolution', apis: ['LoadLibraryA', 'LoadLibraryW', 'GetProcAddress'], min: 2,
    desc: 'Imports resolved at runtime hide real capabilities.' },
];

// ---------------- Installer / runtime fingerprinting ----------------
const FINGERPRINTS = [
  ['NSIS installer', /Nullsoft\.NSIS|NullsoftInst|Nullsoft Install System/],
  ['Inno Setup installer', /Inno Setup Setup Data|InnoSetupLdrWindow|JR\.Inno\.Setup/],
  ['InstallShield installer', /InstallShield/],
  ['WiX Burn bundle', /\.wixburn|WixBundle/],
  ['Squirrel installer (Electron)', /SquirrelSetup|Squirrel\.Windows|Update\.exe --install/],
  ['Electron app', /electron\.asar|app\.asar|Electron Framework|ELECTRON_RUN_AS_NODE/],
  ['Tauri app', /tauri::|__TAURI__/],
  ['PyInstaller bundle', /PyInstaller|_MEIPASS|pyi-runtime-tmpdir|pyiboot01_bootstrap/],
  ['Nuitka-compiled Python', /NUITKA|nuitka/],
  ['cx_Freeze bundle', /cx_Freeze/],
  ['AutoIt compiled script', /AU3!EA06|AutoIt v3/],
  ['Go binary', /Go build ID:|runtime\.gopanic/],
  ['Rust binary', /rustc\/[0-9a-f]{40}|\/rustc\//],
  ['Node.js SEA / pkg', /NODE_SEA_BLOB|pkg\/prelude\/bootstrap\.js/],
  ['Advanced Installer', /Advanced Installer/],
  ['Setup Factory', /Setup Factory/],
  ['7-Zip SFX', /7z(?:S|SD)\.sfx|7-Zip SFX/],
  ['WinRAR SFX', /WinRAR SFX|RarSFX/],
  ['.NET single-file app', /DOTNET_BUNDLE_EXTRACT_BASE_DIR|\.NET single-file/],
  ['Delphi binary', /Embarcadero Delphi|Borland Delphi|SOFTWARE\\Borland\\Delphi|Delphi RTL/],
  ['MSI (Windows Installer)', /Windows Installer|MsiExec/],
];

function* extractStrings(buf, min = 6) {
  // ASCII
  let start = -1;
  for (let i = 0; i <= buf.length; i++) {
    const c = i < buf.length ? buf[i] : 0;
    if (c >= 0x20 && c < 0x7f) { if (start < 0) start = i; } else {
      if (start >= 0 && i - start >= min) yield buf.toString('latin1', start, Math.min(i, start + 2000));
      start = -1;
    }
  }
  // UTF-16LE
  start = -1;
  for (let i = 0; i + 1 <= buf.length; i += 2) {
    const c = i + 1 < buf.length ? buf[i] : 0;
    const z = i + 1 < buf.length ? buf[i + 1] : 1;
    if (z === 0 && c >= 0x20 && c < 0x7f) { if (start < 0) start = i; } else {
      if (start >= 0 && (i - start) / 2 >= min) yield buf.toString('utf16le', start, Math.min(i, start + 4000));
      start = -1;
    }
  }
}

async function readSample(file, size) {
  if (size <= STRINGS_MAX_BYTES) return fs.promises.readFile(file);
  const fd = await fs.promises.open(file, 'r');
  const head = Buffer.alloc(64 * 1048576);
  const tail = Buffer.alloc(16 * 1048576);
  await fd.read(head, 0, head.length, 0);
  await fd.read(tail, 0, tail.length, size - tail.length);
  await fd.close();
  return Buffer.concat([head, tail]);
}

// ---------------- Authenticode (Windows) ----------------
export function verifySignature(file) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve({ checked: false, reason: 'Signature verification uses Windows Authenticode; run on Windows for full verification.' });
    const ps = `$ErrorActionPreference='Stop'; try { $s = Get-AuthenticodeSignature -LiteralPath $env:CC_TARGET; $c=$s.SignerCertificate; $t=$s.TimeStamperCertificate; [pscustomobject]@{ status=[string]$s.Status; message=$s.StatusMessage; type=[string]$s.SignatureType; isOSBinary=$s.IsOSBinary; subject= if($c){$c.Subject}else{$null}; issuer= if($c){$c.Issuer}else{$null}; thumbprint= if($c){$c.Thumbprint}else{$null}; notBefore= if($c){$c.NotBefore.ToString('o')}else{$null}; notAfter= if($c){$c.NotAfter.ToString('o')}else{$null}; timestamper= if($t){$t.Subject}else{$null} } | ConvertTo-Json -Compress } catch { [pscustomobject]@{ status='Error'; message=$_.Exception.Message } | ConvertTo-Json -Compress }`;
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps],
      { env: { ...process.env, CC_TARGET: file }, timeout: 30000, windowsHide: true },
      (err, stdout) => {
        if (err && !stdout) return resolve({ checked: false, reason: `Could not run signature check: ${err.message}` });
        try {
          const r = JSON.parse(stdout.trim());
          resolve({ checked: true, ...r, signerName: r.subject ? (r.subject.match(/CN=("?)([^,"]+)\1/) || [])[2] || r.subject : null });
        } catch { resolve({ checked: false, reason: 'Unparseable signature output' }); }
      });
  });
}

// ---------------- VirusTotal ----------------
let vtQueue = Promise.resolve();
let vtLast = 0;
export function virusTotalLookup(sha256) {
  if (!config.virusTotalKey) return Promise.resolve({ checked: false, reason: 'No VirusTotal API key configured (optional, free at virustotal.com).' });
  // public API: 4 req/min — serialize with spacing
  const job = vtQueue.then(async () => {
    const wait = Math.max(0, vtLast + 15500 - Date.now());
    if (vtLast && wait) await new Promise((r) => setTimeout(r, wait));
    vtLast = Date.now();
    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, { headers: { 'x-apikey': config.virusTotalKey } });
      if (res.status === 404) return { checked: true, known: false, link: `https://www.virustotal.com/gui/file/${sha256}` };
      if (res.status === 401 || res.status === 403) return { checked: false, reason: 'VirusTotal rejected the API key.' };
      if (res.status === 429) return { checked: false, reason: 'VirusTotal quota exceeded (free tier: 4/min, 500/day).' };
      if (!res.ok) return { checked: false, reason: `VirusTotal error ${res.status}` };
      const j = await res.json();
      const a = j.data?.attributes || {};
      const st = a.last_analysis_stats || {};
      const detections = Object.entries(a.last_analysis_results || {})
        .filter(([, v]) => v.category === 'malicious' || v.category === 'suspicious')
        .slice(0, 15).map(([engine, v]) => ({ engine, result: v.result }));
      return {
        checked: true, known: true,
        malicious: st.malicious || 0, suspicious: st.suspicious || 0, harmless: st.harmless || 0, undetected: st.undetected || 0,
        reputation: a.reputation, popularThreat: a.popular_threat_classification?.suggested_threat_label || null,
        lastAnalysis: a.last_analysis_date ? new Date(a.last_analysis_date * 1000).toISOString() : null,
        firstSeen: a.first_submission_date ? new Date(a.first_submission_date * 1000).toISOString() : null,
        names: (a.names || []).slice(0, 5), tags: (a.tags || []).slice(0, 10), detections,
        link: `https://www.virustotal.com/gui/file/${sha256}`,
      };
    } catch (e) {
      return { checked: false, reason: `VirusTotal unreachable: ${e.message}` };
    }
  });
  vtQueue = job.catch(() => {});
  return job;
}

/**
 * Full analysis of one binary/installer. Returns { info, findings }
 */
export async function analyzeBinary(file, { displayName, deep = true, signature = true, virusTotal = true } = {}) {
  const st = await fs.promises.stat(file);
  const findings = [];
  const name = displayName || path.basename(file);
  const push = (f) => findings.push({ file: name, ...f });
  const hashes = await hashFile(file);
  const buf = await readSample(file, st.size);
  const magic = sniffMagic(buf.subarray(0, 16));
  const info = { name, size: st.size, ...hashes, type: magic || 'unknown', entropy: entropy(buf), frameworks: [] };

  // fingerprint (search a decoded latin1 view of up to 120MB is heavy; use strings set)
  const strings = [];
  let totalLen = 0;
  for (const s of extractStrings(buf)) {
    strings.push(s);
    totalLen += s.length;
    if (totalLen > 40 * 1048576) break;
  }
  const blob = strings.join('\n');
  for (const [label, re] of FINGERPRINTS) if (re.test(blob)) info.frameworks.push(label);

  if (magic === 'pe') {
    const pe = parsePE(buf);
    if (pe) {
      info.pe = { ...pe, imports: undefined, importDlls: Object.keys(pe.imports) };
      const allApis = new Set(Object.values(pe.imports).flat());
      info.pe.notableImports = [...allApis].filter((a) => API_GROUPS.some((g) => g.apis.includes(a)));
      if (pe.packers.length) push({ ruleId: 'pe-packer', category: 'binary', severity: 'medium', title: `Packed with ${pe.packers.join(', ')}`, desc: 'Packing/protection hides code from static analysis. UPX is common in legit tools; Themida/VMProtect/Enigma are also used to protect malware.' });
      const hiExec = pe.sections.filter((s) => s.executable && s.entropy > 7.2 && s.rawSize > 4096);
      if (hiExec.length && !pe.packers.length) push({ ruleId: 'pe-high-entropy-code', category: 'binary', severity: 'medium', title: 'Encrypted/compressed executable section', snippet: hiExec.map((s) => `${s.name} entropy ${s.entropy}`).join(', '), desc: 'Executable code section looks encrypted — typical of custom packers/crypters.' });
      const wx = pe.sections.filter((s) => s.executable && s.writable);
      if (wx.length) push({ ruleId: 'pe-wx-section', category: 'binary', severity: 'low', title: 'Writable + executable section', snippet: wx.map((s) => s.name || '(unnamed)').join(', '), desc: 'Self-modifying code; common in packers.' });
      const weird = pe.sections.filter((s) => s.name && !/^\.?[A-Za-z0-9_$.]{1,8}$/.test(s.name));
      if (weird.length) push({ ruleId: 'pe-odd-sections', category: 'binary', severity: 'low', title: 'Unusual section names', snippet: weird.map((s) => JSON.stringify(s.name)).join(', '), desc: 'Non-standard section names can indicate packers or crypters.' });
      if (pe.timestampRaw && pe.timestampRaw * 1000 > Date.now() + 86400000 * 2) push({ ruleId: 'pe-future-ts', category: 'binary', severity: 'low', title: 'Compile timestamp in the future', snippet: pe.timestamp, desc: 'Timestamps are forged (or reproducible-build hashes). Weak signal.' });
      if (!pe.isDotNet && pe.importCount > 0 && pe.importCount < 8 && !info.frameworks.some((f) => /installer|SFX/i.test(f))) push({ ruleId: 'pe-few-imports', category: 'binary', severity: 'low', title: `Very few imports (${pe.importCount})`, desc: 'Malware often resolves APIs dynamically to hide its capabilities.' });
      for (const g of API_GROUPS) {
        const hit = g.apis.filter((a) => allApis.has(a));
        if (hit.length >= g.min && g.severity !== 'info') push({ ruleId: g.id, category: 'injection', severity: g.severity, title: g.title, snippet: hit.join(', '), desc: g.desc });
      }
      if (pe.overlay.size > 1048576 && !info.frameworks.length) push({ ruleId: 'pe-overlay', category: 'binary', severity: 'info', title: `Large appended data (overlay ${(pe.overlay.size / 1048576).toFixed(1)} MB)`, desc: 'Installers store payloads here; unknown overlays can hide encrypted payloads.' });
    }
  }

  // run text rules over extracted strings (code-scope + all-scope), skipping noisy ones
  if (deep) {
    const skip = new Set(['b64-blob', 'whitespace-hiding', 'js-obfuscator', 'hex-blob', 'raw-ip-url', 'proc-injection', 'anti-analysis', 'keylogger', 'dpapi-decrypt', 'curl-pipe-shell', 'browser-credentials']);
    const compressed = info.entropy > 7.6 && st.size > 1048576;
    for (const rule of TEXT_RULES) {
      if (rule.scope === 'docs' || skip.has(rule.id) || rule.fileRe) continue;
      const m = blob.match(rule.re);
      if (!m) continue;
      if (rule.also && !rule.also.test(blob)) continue;
      push({ ruleId: `bin:${rule.id}`, category: rule.category, severity: rule.severity, title: `${rule.title} (embedded string)`, snippet: m[0].slice(0, 200), desc: rule.desc });
    }
    // browser credential theft in binaries: needs several markers together
    const stealer = ['Login Data', 'Local State', 'Web Data', 'wallet.dat', 'leveldb', 'Telegram Desktop', 'tdata', 'CryptUnprotectData', 'encrypted_key'].filter((k) => blob.includes(k));
    if (stealer.length >= 4) push({ ruleId: 'bin-stealer-markers', category: 'stealer', severity: 'high', title: 'Info-stealer string markers', snippet: stealer.join(', '), desc: 'Combination of browser/wallet/Telegram data paths typical of info-stealers (RedLine, Lumma, Vidar…).' });
    const urls = [...new Set((blob.match(/\bhttps?:\/\/[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:\/[^\s"'<>]{0,80})?/g) || []))]
      .filter((u) => !/(?:microsoft\.com|windows\.com|digicert|verisign|symantec|sectigo|globalsign|usertrust|comodo|godaddy|entrust|w3\.org|xmlsoap|openssl|apache\.org|gnu\.org|letsencrypt|certum|ssl\.com|identrust|amazontrust|pki\.goog|adobe\.com\/xap|ns\.adobe|purl\.org|schemas\.)/i.test(u));
    info.urls = urls.slice(0, 60);
    info.urlCount = urls.length;
    if (compressed) info.note = 'Payload is compressed/encrypted (high entropy); embedded strings are limited. Reputation lookup is the best additional check.';
  }

  if (signature && (magic === 'pe' || magic === 'ole' || /\.(?:msi|msix|appx|ps1|cab|cat)$/i.test(name))) {
    info.signature = await verifySignature(file);
    const s = info.signature;
    if (s.checked) {
      if (s.status === 'Valid') {
        push({ ruleId: 'sig-valid', category: 'signature', severity: 'info', title: `Validly signed by ${s.signerName || 'unknown'}`, snippet: s.issuer ? `Issuer: ${s.issuer}` : '', desc: 'Authenticode signature verifies and chains to a trusted root. Confirm the signer is the expected publisher.' });
      } else if (s.status === 'NotSigned') {
        push({ ruleId: 'sig-unsigned', category: 'signature', severity: 'low', title: 'Not digitally signed', desc: 'Many open-source releases are unsigned, but signed builds give stronger assurance of origin.' });
      } else if (s.status === 'HashMismatch') {
        push({ ruleId: 'sig-tampered', category: 'signature', severity: 'critical', title: 'Signature hash mismatch — file was modified after signing', snippet: s.message, desc: 'The file has been tampered with after it was signed.' });
      } else {
        push({ ruleId: 'sig-invalid', category: 'signature', severity: 'high', title: `Signature problem: ${s.status}`, snippet: s.message, desc: 'Signature exists but is not trusted (self-signed, revoked, expired without timestamp, or untrusted root).' });
      }
    } else if (info.pe) {
      info.signature.blockPresent = info.pe.hasSignatureBlock;
    }
  }

  if (virusTotal) {
    info.virusTotal = await virusTotalLookup(hashes.sha256);
    const v = info.virusTotal;
    if (v.checked && v.known) {
      if (v.malicious >= 5) push({ ruleId: 'vt-malicious', category: 'reputation', severity: 'critical', title: `VirusTotal: ${v.malicious} engines flag as malicious`, snippet: v.popularThreat || v.detections.map((d) => `${d.engine}: ${d.result}`).slice(0, 4).join('; '), desc: 'Multiple antivirus engines detect this exact file.' });
      else if (v.malicious >= 1 || v.suspicious >= 2) push({ ruleId: 'vt-some', category: 'reputation', severity: 'medium', title: `VirusTotal: ${v.malicious} malicious / ${v.suspicious} suspicious detections`, snippet: v.detections.map((d) => `${d.engine}: ${d.result}`).slice(0, 4).join('; '), desc: 'A few detections can be false positives (esp. for unsigned/packed tools) — check which engines.' });
      else push({ ruleId: 'vt-clean', category: 'reputation', severity: 'info', title: `VirusTotal: 0 detections (${v.harmless + v.undetected} engines)`, desc: 'Known to VirusTotal with no detections. New malware may not be detected yet.' });
    } else if (v.checked && !v.known) {
      push({ ruleId: 'vt-unknown', category: 'reputation', severity: 'info', title: 'VirusTotal has never seen this file', desc: 'Not necessarily bad (new release), but there is no reputation history. You can upload it manually at virustotal.com.' });
    }
  }

  // A valid Authenticode signature lowers the weight of capability heuristics (not reputation/integrity findings)
  if (info.signature?.status === 'Valid') {
    const down = { high: 'medium', medium: 'low', low: 'info' };
    for (const f of findings) {
      if ((f.category === 'injection' || f.category === 'binary' || f.category === 'evasion') && down[f.severity]) {
        f.severity = down[f.severity];
        f.note = 'Severity lowered: file has a valid signature.';
      }
    }
  }

  return { info, findings };
}
