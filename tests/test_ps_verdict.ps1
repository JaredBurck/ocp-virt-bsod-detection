# Cross-layer PowerShell verdict test harness (CR-1).
# Dot-sources Get-StreamDriverVerdict from scripts/lib/Get-StreamDriverVerdict.ps1
# and validates each shared test vector produces the expected verdict.
#
# Requirements: PowerShell 5.1+ or pwsh
# Usage: pwsh tests/test_ps_verdict.ps1
param()

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot = Split-Path -Parent $ScriptDir

$VectorsFile = Join-Path $RepoRoot 'shared/driver-verdict-test-vectors.json'
$ThresholdsFile = Join-Path $RepoRoot 'shared/virtio-win-thresholds.json'

if (-not (Test-Path $VectorsFile)) {
  Write-Host "SKIP: $VectorsFile not found"
  exit 0
}
if (-not (Test-Path $ThresholdsFile)) {
  Write-Host "SKIP: $ThresholdsFile not found"
  exit 0
}

$cfg = Get-Content $ThresholdsFile -Raw | ConvertFrom-Json
$Remediation = [version]$cfg.remediation_baseline
$ToolingFloor = [version]$cfg.tooling_floor

# Source the production verdict function (single source of truth).
. (Join-Path $RepoRoot 'scripts/lib/Get-StreamDriverVerdict.ps1')

$vectors = (Get-Content $VectorsFile -Raw | ConvertFrom-Json).vectors

$passCount = 0
$failCount = 0
$total = 0
$failures = @()

foreach ($v in $vectors) {
  $stream = $v.stream
  $expected = $v.expected
  $note = $v.note

  $streamData = $cfg.streams.PSObject.Properties | Where-Object { $_.Name -eq $stream } | Select-Object -First 1

  $StreamFail = $null
  $StreamWarn = $null
  $StreamMax = $null

  if ($streamData) {
    if ($streamData.Value.fail) { $StreamFail = [version]$streamData.Value.fail }
    if ($streamData.Value.warn) { $StreamWarn = [version]$streamData.Value.warn }
    if ($streamData.Value.max)  { $StreamMax  = [version]$streamData.Value.max }
  }

  # Clean/anchor the version the same way the production script does
  # (collect-windows-guest-info.ps1), via the shared ConvertTo-CleanDriverVersion
  # helper -- a raw [version] cast throws on inputs like "1.9.41-1" or
  # "1.9.57-2.el9" (real RPM NVR suffixes, which several test vectors
  # intentionally exercise), and a naive char-strip (this harness's own
  # previous inline copy) silently mis-grades a non-numeric-leading string
  # like "v1.9.20" instead of rejecting it as unparseable.
  $script:StreamDriverVerdictReason = ''
  $driverVersion = ConvertTo-CleanDriverVersion -VersionString $v.version

  $actual = Get-StreamDriverVerdict -DriverVersion $driverVersion

  # Required, empty for PASS. A verdict that matches for another reason can change the score.
  $expectedReason = $v.expected_reason
  $actualReason = $script:StreamDriverVerdictReason

  $total++
  if ($null -eq $expectedReason -or $actualReason -ne $expectedReason) {
    $failCount++
    $msg = "  FAIL: version=$($v.version) stream=$stream -> reason '$actualReason', expected '$expectedReason' ($note)"
    $failures += $msg
    Write-Host $msg
  } elseif ($actual -eq $expected) {
    $passCount++
    Write-Host "  PASS: version=$($v.version) stream=$stream -> $actual ($note)"
  } else {
    $failCount++
    $msg = "  FAIL: version=$($v.version) stream=$stream -> got $actual, expected $expected ($note)"
    $failures += $msg
    Write-Host $msg
  }
}

Write-Host ""
Write-Host "PowerShell verdict test results: $passCount/$total passed, $failCount failed"

# N-06 (Wave 7, R-47): os_compat_vectors -- guest-OS-support axis, a SEPARATE
# function (Get-GuestOSDriverCompatibility) from the stream-version axis
# tested above.
$OSSupportFile = Join-Path $RepoRoot 'shared/virtio-win-guest-os-support.json'
if (-not (Test-Path $OSSupportFile)) {
  Write-Host "SKIP: $OSSupportFile not found -- skipping os_compat_vectors"
} else {
  $osSupportConfig = Get-Content $OSSupportFile -Raw | ConvertFrom-Json
  $osCompatVectors = (Get-Content $VectorsFile -Raw | ConvertFrom-Json).os_compat_vectors

  foreach ($v in $osCompatVectors) {
    $osHint = $v.os_hint
    $verString = $v.version
    $expected = $v.expected
    $note = $v.note

    $osResult = Get-GuestOSDriverCompatibility -OSHint $osHint -DriverVersionString $verString -OSSupportConfig $osSupportConfig

    $total++
    if ($osResult.Verdict -eq $expected) {
      $passCount++
      Write-Host "  PASS: os_hint=$osHint version=$verString -> '$($osResult.Verdict)' ($note)"
    } else {
      $failCount++
      $msg = "  FAIL: os_hint=$osHint version=$verString -> got '$($osResult.Verdict)', expected '$expected' ($note)"
      $failures += $msg
      Write-Host $msg
    }
  }
}

# --- Get-VirtioWinPackageVersion: where the package version is read from ---
# Seen live on Windows Server 2022 with virtio-win 1.9.40: the installer
# records the version only in the installed-programs list, and
# HKLM\SOFTWARE\Red Hat\Virtio-Win does not exist.
function U($name, $ver) { [pscustomobject]@{ DisplayName = $name; DisplayVersion = $ver } }
$qga = U 'QEMU guest agent' '108.0.1'
$cases = @(
  @{ n = 'installed-programs entry only (live case)'; rh = $null;    u = @($qga, (U 'Virtio-win-driver-installer' '1.9.40'), (U 'Virtio-win-guest-tools' '1.9.40')); v = '1.9.40'; src = 'Virtio-win-driver-installer' },
  @{ n = 'Red Hat key wins when present';            rh = '1.9.57'; u = @((U 'Virtio-win-driver-installer' '1.9.40')); v = '1.9.57'; src = 'HKLM\SOFTWARE\Red Hat\Virtio-Win' },
  @{ n = 'driver installer before guest tools';      rh = $null;    u = @((U 'Virtio-win-guest-tools' '1.9.38'), (U 'Virtio-win-driver-installer' '1.9.40')); v = '1.9.40'; src = 'Virtio-win-driver-installer' },
  @{ n = 'guest tools alone';                        rh = $null;    u = @((U 'Virtio-win-guest-tools' '1.9.38')); v = '1.9.38'; src = 'Virtio-win-guest-tools' },
  @{ n = 'guest agent version is not used';          rh = $null;    u = @($qga); v = $null },
  @{ n = 'nothing installed';                        rh = $null;    u = @(); v = $null },
  @{ n = 'empty version is not used';                rh = '';       u = @((U 'Virtio-win-driver-installer' '')); v = $null }
)
foreach ($c in $cases) {
  $total++
  try {
    $r = Get-VirtioWinPackageVersion -RedHatKeyVersion $c.rh -UninstallEntries $c.u
    $got = if ($r) { $r.Version } else { $null }
    $okSrc = (-not $r) -or ($r.Source -eq $c.src)
    if ($got -eq $c.v -and $okSrc) { $passCount++ }
    else { $failCount++; $failures += "  FAIL package-version '$($c.n)': got '$got' from '$($r.Source)', expected '$($c.v)' from '$($c.src)'" }
  } catch { $failCount++; $failures += "  FAIL package-version '$($c.n)': $($_.Exception.Message)" }
}

# --- Get-PackageFromDriverBuild: the same vectors as in Bash and Python ---
$buildVectors = (Get-Content (Join-Path $RepoRoot 'tests/fixtures/driver-build-vectors.json') -Raw | ConvertFrom-Json).vectors
foreach ($v in $buildVectors) {
  $total++
  $got = [string](Get-PackageFromDriverBuild -Drivers $v.drivers -Builds $cfg.storage_driver_builds)
  if ($got -eq [string]$v.package) { $passCount++ }
  else { $failCount++; $failures += "  FAIL driver-build '$($v.name)': got '$got', expected '$($v.package)'" }
}
$total++
if ($null -eq (Get-PackageFromDriverBuild -Drivers $buildVectors[0].drivers -Builds $null)) { $passCount++ }
else { $failCount++; $failures += '  FAIL driver-build: a thresholds file without build numbers must give nothing' }

# --- Get-VirtioRestartPending: seen live after an update from 1.9.40 to 1.9.63 ---
function D($svc, $flag) { [pscustomobject]@{ Name = "dev $svc"; Service = $svc; RestartNeeded = $flag } }
$cases = @(
  @{ n = 'boot disk driver waits';     d = @((D 'viostor' $true), (D 'netkvm' $false)); checked = $true;  p = 'viostor' },
  @{ n = 'nothing waits';              d = @((D 'viostor' $false), (D 'netkvm' $false)); checked = $true; p = '' },
  @{ n = 'one device did not answer';  d = @((D 'viostor' $null), (D 'netkvm' $false)); checked = $false; p = '' },
  @{ n = 'one waits, one is unknown';  d = @((D 'viostor' $true), (D 'netkvm' $null)); checked = $false;  p = 'viostor' },
  @{ n = 'no virtio devices found';    d = @(); checked = $false; p = '' }
)
foreach ($c in $cases) {
  $total++
  try {
    $r = Get-VirtioRestartPending -Devices $c.d
    $got = @($r.Devices | ForEach-Object { $_.Service }) -join ','
    if ($got -eq $c.p -and $r.Checked -eq $c.checked) { $passCount++ }
    else { $failCount++; $failures += "  FAIL restart-pending '$($c.n)': got '$got' checked=$($r.Checked)" }
  } catch { $failCount++; $failures += "  FAIL restart-pending '$($c.n)': $($_.Exception.Message)" }
}

# --- Get-RunningVMwareDriver: names and states as seen on a VM that MTV migrated ---
function S($name, $state, $path) { [pscustomobject]@{ Name = $name; State = $state; PathName = $path } }
$cases = @(
  @{ n = 'stopped leftovers do not count'; d = @((S 'pvscsi' 'Stopped'), (S 'vm3dmp_loader' 'Stopped'), (S 'netkvm' 'Running')); checked = $true; r = '' },
  @{ n = 'VMMemCtl runs';                  d = @((S 'VMMemCtl' 'Running'), (S 'pvscsi' 'Stopped')); checked = $true; r = 'VMware VMMemCtl' },
  @{ n = 'pvscsi that Windows 2025 ships'; d = @((S 'pvscsi' 'Running' 'C:\WINDOWS\system32\drivers\pvscsii.sys'), (S 'VMMemCtl' 'Stopped')); checked = $true; r = '' },
  @{ n = 'pvscsi of VMware Tools runs';    d = @((S 'pvscsi' 'Running' 'C:\Windows\system32\drivers\pvscsi.sys')); checked = $true; r = 'VMware pvscsi' },
  @{ n = 'Hyper-V names are not VMware';   d = @((S 'vmbus' 'Running'), (S 'vmgid' 'Running'), (S 'VMBusHID' 'Running')); checked = $true; r = '' },
  @{ n = 'no list from Windows';           d = @(); checked = $false; r = '' }
)
foreach ($c in $cases) {
  $total++
  try {
    $r = Get-RunningVMwareDriver -SystemDrivers $c.d
    $got = @($r.Drivers | ForEach-Object { $_.DeviceName }) -join ','
    if ($got -eq $c.r -and $r.Checked -eq $c.checked) { $passCount++ }
    else { $failCount++; $failures += "  FAIL vmware-driver '$($c.n)': got '$got' checked=$($r.Checked)" }
  } catch { $failCount++; $failures += "  FAIL vmware-driver '$($c.n)': $($_.Exception.Message)" }
}

foreach ($v in (Get-Content $VectorsFile -Raw | ConvertFrom-Json).ocp_vectors) {
  $total++
  $m = Get-StreamForOcpVersion -OCPVersion $v.ocp_version -Streams $cfg.streams
  $got = if ($m) { "$($m.Name) $($m.Release)" } else { ' ' }
  if ($got -eq "$($v.stream) $($v.listed_release)") { $passCount++ }
  else { $failCount++; $failures += "  FAIL: OCP '$($v.ocp_version)' -> '$got', expected '$($v.stream) $($v.listed_release)'" }
}

Write-Host ""
Write-Host "Combined PowerShell verdict test results: $passCount/$total passed, $failCount failed"

if ($failCount -gt 0) {
  Write-Host ""
  Write-Host "Failures:"
  $failures | ForEach-Object { Write-Host $_ }
  exit 1
}
