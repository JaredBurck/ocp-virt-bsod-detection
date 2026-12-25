# test_ps_protect_guest_staging_dir.ps1
# -----------------------------------------------------------------------------
# Offline unit-style regression test for Protect-GuestStagingDir (v0.16.0
# review #2 -- LPE fix) in scripts/lib/Protect-GuestStagingDir.ps1, dot-sourced
# by windows-exporter/install-windows-exporter.ps1.
#
# Mirrors tests/test_qga_harden_staging_dir.sh, which covers the equivalent
# bash+QGA function (harden_guest_staging_dir). Both functions must agree on
# the fail-closed contract: reclaim ownership, strip inherited ACEs, grant
# only SYSTEM + Administrators, then re-read the ACL and abort if any
# Users/Everyone/Authenticated Users ACE survives.
#
# This dot-sources the actual production file directly (same pattern as
# tests/test_ps_verdict.ps1 for Get-StreamDriverVerdict.ps1) rather than
# extracting the function body, since the file contains nothing but function
# definitions and has no top-level side effects. Invoke-Icacls -- the only
# seam that touches the OS -- is stubbed after dot-sourcing so this can run
# on any platform pwsh supports, without a real Windows ACL engine.
#
# Usage: pwsh tests/test_ps_protect_guest_staging_dir.ps1
# Exit code: 0 if every scenario matches its expected result, else 1.
# -----------------------------------------------------------------------------
param()

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot = Split-Path -Parent $ScriptDir
$Target = Join-Path $RepoRoot 'scripts/lib/Protect-GuestStagingDir.ps1'

if (-not (Test-Path $Target)) {
  Write-Host "FAIL: $Target not found"
  exit 1
}

. $Target

if (-not (Get-Command Protect-GuestStagingDir -ErrorAction SilentlyContinue)) {
  Write-Host "FAIL: Protect-GuestStagingDir did not source correctly"
  exit 1
}

$PassCount = 0
$FailCount = 0

function Test-Pass { param([string]$Name) Write-Host "PASS: $Name"; $script:PassCount++ }
function Test-Fail { param([string]$Name) Write-Host "FAIL: $Name"; $script:FailCount++ }

$Good = 'O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

# Stubs for the Windows-only calls.
$script:Calls = @()
$script:SddlAfter = $Good
$script:Links = @()
function Invoke-Icacls { param([string[]]$Arguments) $script:Calls += ('icacls ' + ($Arguments -join ' ')) }
function Write-DirectoryDacl { param([string]$Path, [string]$Sddl) $script:Calls += "dacl $Path $Sddl" }
function Get-DirectorySddl { param([string]$Path) $null = $Path; $script:SddlAfter }
$RealGetReparsePointPath = ${function:Get-ReparsePointPath}
function Get-ReparsePointPath { param([string]$Path) $null = $Path; $script:Links }

# --- SDDL allowlist, using the vectors shared with the bash implementation ---
$vectors = Get-Content (Join-Path $PSScriptRoot 'fixtures/sddl-test-vectors.json') -Raw | ConvertFrom-Json
foreach ($v in $vectors) {
  if ((Test-AdminOnlySddl -Sddl $v.sddl) -eq $v.trusted) { Test-Pass "SDDL: $($v.name)" }
  else { Test-Fail "SDDL: $($v.name) should be trusted=$($v.trusted)" }
}

$dir = Join-Path ([System.IO.Path]::GetTempPath()) ('bsod-pgsd-test-' + [guid]::NewGuid().ToString('N'))
function Test-Protect {
  param([string]$Name, [bool]$ShouldThrow)
  $script:Calls = @()
  try { Protect-GuestStagingDir -Path $dir; $threw = $false } catch { $threw = $true }
  if ($threw -eq $ShouldThrow) { Test-Pass $Name } else { Test-Fail "$Name (threw=$threw)" }
}

Test-Protect 'clean folder is accepted' $false
if (Test-Path $dir) { Test-Pass 'folder is created' } else { Test-Fail 'folder is created' }

$expected = @(
  "icacls $dir /setowner *S-1-5-32-544 /T /C",
  "dacl $dir D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
  "icacls $(Join-Path $dir '*') /reset /T /C")
if (($script:Calls -join '|') -eq ($expected -join '|')) { Test-Pass 'takes ownership, replaces the DACL, then resets children' }
else { Test-Fail "unexpected calls: $($script:Calls -join ' | ')" }
if ($script:Calls -match '\(OI\)|/grant') { Test-Fail 'an inheritable grant must never be applied to files' }
else { Test-Pass 'no inheritable grant is applied to files' }

$script:SddlAfter = 'O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)'
Test-Protect 'a surviving entry for another account aborts' $true
$script:SddlAfter = ''
Test-Protect 'an unreadable ACL aborts' $true
$script:SddlAfter = $Good

$script:Links = @("$dir/lib")
Test-Protect 'a planted link aborts' $true
if ($script:Calls.Count -eq 0) { Test-Pass 'nothing is changed when a link is found' }
else { Test-Fail 'permissions were changed through a link' }
$script:Links = @()

# The real link scan works on any platform.
$target = New-Item -ItemType Directory -Path (Join-Path $dir 'target')
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $dir 'lib') -Target $target.FullName
$found = @(& $RealGetReparsePointPath -Path $dir)
if ($found.Count -eq 1 -and $found[0] -eq (Join-Path $dir 'lib')) { Test-Pass 'link scan finds a planted link' }
else { Test-Fail "link scan returned: $($found -join ', ')" }
Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "=============================================="
Write-Host " test_ps_protect_guest_staging_dir.ps1: $PassCount passed, $FailCount failed"
Write-Host "=============================================="
if ($FailCount -gt 0) { exit 1 }
exit 0
