<#
  OmniBurp build (Windows / PowerShell).

  Builds build\libs\omniburp-all.jar via the Gradle wrapper. Requires JDK 21
  (set JAVA_HOME or point gradle at it); no tools are installed -- use
  scripts\setup.ps1 for a full environment.

  Usage:
    powershell -ExecutionPolicy Bypass -File scripts\build.ps1            # shadowJar
    powershell -ExecutionPolicy Bypass -File scripts\build.ps1 test       # pass extra gradle tasks/args
#>
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments = $true)] [string[]]$GradleArgs)

$ErrorActionPreference = 'Stop'
$RepoDir = Split-Path -Parent $PSScriptRoot

# Work around a JDK NIO loopback failure seen on some Windows hosts.
if (-not $env:JAVA_TOOL_OPTIONS) {
  $env:JAVA_TOOL_OPTIONS = "-Djdk.net.unixdomain.tmpdir=$HOME\.jtmp"
  New-Item -ItemType Directory -Force -Path "$HOME\.jtmp" | Out-Null
}

# Build a flat argument array. Note: a splat of a single-element array (@tasks) unrolls to a
# scalar string and then splats character-by-character, so pass the array by enumeration instead.
$tasks = if ($GradleArgs) { @($GradleArgs) } else { @('shadowJar') }
$gradleArgs = @($tasks) + '--console=plain'

Push-Location $RepoDir
try {
  & (Join-Path $RepoDir 'gradlew.bat') $gradleArgs
  if ($LASTEXITCODE -ne 0) { throw "gradle exited with $LASTEXITCODE" }
  $jar = Join-Path $RepoDir 'build\libs\omniburp-all.jar'
  if (Test-Path $jar) {
    Write-Host "[ ok ] built $jar ($([int]((Get-Item $jar).Length/1KB)) KiB)" -ForegroundColor Green
    Write-Host "[info] Load it in Burp: Extensions -> Add -> Java -> select the jar." -ForegroundColor Cyan
  } else {
    Write-Host "[warn] build finished but jar not found (did you run a non-build task?)" -ForegroundColor Yellow
  }
} finally { Pop-Location }
