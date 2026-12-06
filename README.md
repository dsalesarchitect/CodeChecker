# CodeChecker

Local security scanner for **GitHub source code**, **release installers**, and **local files/folders**.

CodeChecker runs completely on your machine (Node.js ≥ 20) to inspect repositories and release assets before you build or execute them.

> **Landing Page:** https://dsalesarchitect.github.io/CodeChecker/

## What It Checks

- **Malware & Backdoor Patterns**: PowerShell download cradles & encoded commands, LOLBins (`certutil`, `bitsadmin`, `mshta`, `regsvr32`, `rundll32`), obfuscated JS/Python loaders (`new Function("require", ...)`, `exec(base64...)`, `marshal.loads`), reverse shells, browser/wallet/Discord info-stealers, Discord/Telegram exfiltration endpoints, persistence, defense evasion, and crypto-miners.
- **Auto-Run & Supply-Chain Traps**: `package.json` lifecycle scripts, `setup.py` `cmdclass` hooks, `.vscode/tasks.json` (`runOn: folderOpen`), MSBuild `PreBuildEvent`/`PostBuildEvent`, Cargo `build.rs`, Python `.pth` startup hooks, and Shai-Hulud / AI-CLI abuse indicators.
- **Deceptive Unicode & File Tricks**: Trojan Source bidi overrides, invisible variation-selector payloads, tag smuggling, Hangul fillers, homoglyphs, whitespace-padded hidden code, double extensions, and executables disguised with non-executable extensions.
- **Leaked Secrets**: 24 secret patterns (AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, npm, PyPI, private keys, DB URLs, etc.) with values masked in reports.
- **Social-Engineering Lures**: README/release-note checks for "disable antivirus", "add exclusion", password-protected archives, and cheat/crack lure themes.
- **Release & Binary Analysis**:
  - SHA-256 verification against GitHub-published asset digests and release checksum files (`*.sha256` / `checksums`).
  - GitHub Artifact Attestations lookup.
  - Windows PE header & import analysis (packers, entropy, suspicious API groups) + installer/runtime fingerprinting (NSIS, Inno Setup, WiX, Electron, Tauri, PyInstaller, Go, Rust, etc.).
  - Windows Authenticode digital signature verification (`Get-AuthenticodeSignature`).
  - Optional **VirusTotal** hash lookup (hash-only — files are never uploaded).

## Quick Start (No Coding Required)

1. Install **Node.js (LTS)** from [nodejs.org](https://nodejs.org/) if you don't already have it.
2. **Windows Installer (`.msi`):** Download **`CodeChecker-1.0.0.msi`** from **[Releases](https://github.com/dsalesarchitect/CodeChecker/releases/latest)**, double-click to install, and launch **CodeChecker** from your Desktop or Start Menu shortcut.
   - *Portable / Mac:* Download **`CodeChecker-Portable.zip`**, extract it, and double-click **`CodeChecker.bat`** (Windows) or **`CodeChecker.command`** (Mac).
3. Paste any GitHub link — or drag & drop a downloaded `.exe`, `.msi`, or `.zip` into the **Local file / folder** tab.

## Developer Quick Start

```bash
git clone https://github.com/dsalesarchitect/CodeChecker.git
cd CodeChecker
npm install
npm start
```

Open **`http://127.0.0.1:7788`** in your browser.

### CLI Usage

```bash
# Scan default-branch source of a GitHub repo
node cli.js owner/repo

# Scan a specific branch, tag, or commit
node cli.js owner/repo --ref v1.2.3

# Scan release installers/assets (and optionally the release source code)
node cli.js owner/repo --release v1.0.0 --asset app-setup.exe --source

# Scan a local file, archive, or folder
node cli.js --local /path/to/download.zip

# Output full JSON report
node cli.js owner/repo --json
```

### Self-Test

```bash
npm test
```

## Optional API Keys

CodeChecker works offline and without API keys. In **Settings** (or via environment variables `GITHUB_TOKEN` and `VT_API_KEY`) you can optionally add:
- **GitHub Token**: raises the GitHub API rate limit from 60 to 5,000 requests/hour.
- **VirusTotal API Key**: checks file SHA-256 hashes against 70+ antivirus engines without uploading your files.

## Limitations

Static analysis cannot prove software is safe. A clean result means no known suspicious patterns were found — combine it with digital signature verification, VirusTotal reputation, and your own judgment. `.rar` and `.7z` archives are flagged rather than extracted natively; extract them manually and scan the folder in Local mode.

## License

[MIT](LICENSE)
