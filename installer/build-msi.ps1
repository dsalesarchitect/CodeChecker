$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$stage = Join-Path $PSScriptRoot 'stage'
$outDir = Join-Path $PSScriptRoot 'out'
$msi = Join-Path $outDir 'CodeChecker-1.0.0.msi'

Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage, $outDir | Out-Null

foreach ($f in @('CodeChecker.bat', 'server.js', 'cli.js', 'package.json', 'package-lock.json', 'LICENSE', 'README.md')) {
  Copy-Item (Join-Path $root $f) (Join-Path $stage $f) -Force
}
foreach ($d in @('src', 'public', 'node_modules')) {
  Copy-Item (Join-Path $root $d) (Join-Path $stage $d) -Recurse -Force
}

& wix build (Join-Path $PSScriptRoot 'Package.wxs') -b $PSScriptRoot -d "StageDir=$stage" -arch x64 -o $msi
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }

Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
Get-Item $msi | Select-Object FullName, Length
