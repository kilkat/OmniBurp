<#
  OmniBurp one-shot environment setup (Windows / PowerShell).

  Installs everything OmniBurp needs and builds the extension jar:
    - Prerequisites: JDK 21, Go, Python 3, Git  (installed via winget when missing)
    - External tools into ~/.omniburp/tools:
        ffuf, nuclei        (go install)
        sqlmap              (git clone)
        SSTImap             (git clone + its own isolated .venv  -- never touches your Python)
        ysoserial           (release jar download)
    - Builds build/libs/omniburp-all.jar

  Usage:
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -SkipPrereqs   # only tools + build
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -SkipBuild     # skip gradle build

  Re-runnable: existing installs are reused, clones are updated.
#>
[CmdletBinding()]
param(
  [switch]$SkipPrereqs,
  [switch]$SkipTools,
  [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Tools   = Join-Path $HOME '.omniburp\tools'
$Bin     = Join-Path $Tools 'bin'
$RepoDir = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force -Path $Bin | Out-Null

function Info($m) { Write-Host "[setup] $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "[ ok ] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[warn] $m" -ForegroundColor Yellow }
function Have($name) { $null -ne (Get-Command $name -ErrorAction SilentlyContinue) }

function Install-WithWinget($id, $probe) {
  if (Have $probe) { Ok "$probe already present"; return $true }
  if (-not (Have winget)) { Warn "$probe missing and winget unavailable -- install $id manually"; return $false }
  Info "winget install $id"
  winget install --id $id -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
  # winget does not refresh this shell's PATH; probe common locations too.
  $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
  if (Have $probe) { Ok "$probe installed"; return $true }
  Warn "$probe installed but not on PATH yet -- open a new terminal and re-run if later steps fail"; return $true
}

# ---- Prerequisites ----------------------------------------------------------
if (-not $SkipPrereqs) {
  Info 'Checking prerequisites (JDK 21, Go, Python 3, Git)'
  Install-WithWinget 'EclipseAdoptium.Temurin.21.JDK' 'java'  | Out-Null
  Install-WithWinget 'GoLang.Go'                       'go'    | Out-Null
  Install-WithWinget 'Python.Python.3.12'              'python'| Out-Null
  Install-WithWinget 'Git.Git'                         'git'   | Out-Null
} else { Info 'Skipping prerequisites' }

# ---- External tools ---------------------------------------------------------
function Install-Go($module, $exe) {
  if (Test-Path (Join-Path $Bin $exe)) { Ok "$exe already in tools/bin"; return }
  if (-not (Have go)) { Warn "Go not available -- skipping $exe (install Go, then re-run)"; return }
  Info "go install $module"
  $env:GOBIN = $Bin
  go install $module
  if (Test-Path (Join-Path $Bin $exe)) { Ok "$exe installed" } else { Warn "go install did not produce $exe" }
}

function Clone-OrUpdate($url, $dir) {
  if (Test-Path (Join-Path $dir '.git')) { Info "updating $(Split-Path $dir -Leaf)"; git -C $dir pull --ff-only --quiet }
  else { Info "cloning $url"; git clone --depth 1 $url $dir }
}

if (-not $SkipTools) {
  Install-Go 'github.com/ffuf/ffuf/v2@latest' 'ffuf.exe'
  Install-Go 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest' 'nuclei.exe'

  if (Have git) {
    Clone-OrUpdate 'https://github.com/sqlmapproject/sqlmap.git' (Join-Path $Tools 'sqlmap')
    Ok 'sqlmap ready (no extra dependencies)'

    $ssti = Join-Path $Tools 'SSTImap'
    Clone-OrUpdate 'https://github.com/vladko312/SSTImap.git' $ssti
    if (Have python) {
      # Isolated venv so SSTImap's dependencies never change your user Python.
      $venv = Join-Path $ssti '.venv'
      if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) { Info 'creating SSTImap venv'; python -m venv $venv }
      $vpy = Join-Path $venv 'Scripts\python.exe'
      $reqs = Join-Path $ssti 'requirements.txt'
      if (Test-Path $reqs) { Info 'installing SSTImap requirements (isolated venv)'; & $vpy -m pip install --disable-pip-version-check -q -r $reqs }
      Ok 'SSTImap ready (isolated venv)'
    } else { Warn 'Python missing -- SSTImap needs it; install Python and re-run' }
  } else { Warn 'Git missing -- skipping sqlmap and SSTImap' }

  # ysoserial release jar
  $ysoDir = Join-Path $Tools 'ysoserial'
  $ysoJar = Join-Path $ysoDir 'ysoserial-all.jar'
  New-Item -ItemType Directory -Force -Path $ysoDir | Out-Null
  if ((Test-Path $ysoJar) -and ((Get-Item $ysoJar).Length -gt 1MB)) { Ok 'ysoserial already present' }
  else {
    Info 'downloading ysoserial-all.jar'
    try {
      Invoke-WebRequest -Uri 'https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar' -OutFile $ysoJar -UseBasicParsing
      if ((Get-Item $ysoJar).Length -gt 1MB) { Ok "ysoserial installed ($([int]((Get-Item $ysoJar).Length/1MB)) MiB)" } else { Warn 'ysoserial download looks too small' }
    } catch { Warn "ysoserial download failed: $($_.Exception.Message)" }
  }
} else { Info 'Skipping tools' }

# ---- Build ------------------------------------------------------------------
if (-not $SkipBuild) {
  Info 'Building omniburp-all.jar'
  Push-Location $RepoDir
  try {
    # Work around a JDK NIO loopback failure seen on some Windows hosts.
    if (-not $env:JAVA_TOOL_OPTIONS) { $env:JAVA_TOOL_OPTIONS = "-Djdk.net.unixdomain.tmpdir=$HOME\.jtmp"; New-Item -ItemType Directory -Force -Path "$HOME\.jtmp" | Out-Null }
    & (Join-Path $RepoDir 'gradlew.bat') shadowJar --console=plain
    $jar = Join-Path $RepoDir 'build\libs\omniburp-all.jar'
    if (Test-Path $jar) { Ok "built $jar" } else { Warn 'build finished but jar not found' }
  } finally { Pop-Location }
} else { Info 'Skipping build' }

Write-Host ''
Ok 'Done. Load build\libs\omniburp-all.jar in Burp (Extensions -> Add -> Java).'
Info "Tools live in $Tools . Verify in OmniBurp -> Settings -> Tools."
