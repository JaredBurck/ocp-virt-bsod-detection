# Get-StreamDriverVerdict.ps1 -- stream-aware driver version verdict logic.
# Single source of truth for the PowerShell layer. Dot-sourced by:
#   - scripts/collect-windows-guest-info.ps1 (production)
#   - windows-exporter/bsod-textfile-collector.ps1 (production)
#   - tests/test_ps_verdict.ps1 (CI harness)
#
# Expects callers to set: $StreamMax, $StreamFail, $StreamWarn,
#   $ToolingFloor, $Remediation

# ConvertTo-CleanDriverVersion: R-01 (v0.19.0 unified review U-01) FORMAT
# ANCHOR, PowerShell layer. Strips a real RPM release/NVR suffix (the first
# '-' and everything after -- e.g. '1.9.57-2.el9' -> '1.9.57'), then requires
# the remaining upstream portion be STRICTLY dotted-numeric with 2+
# components before parsing it as a [version].
#
# Every caller of this function previously did the cleaning inline as
# `-replace '[^0-9.]', ''`, which SILENTLY STRIPS offending characters
# instead of rejecting the string outright. 'v1.9.20' cleaned to '1.9.20'
# and graded on that real (and, on el9_6, FAIL-range) value instead of being
# rejected as unparseable evidence -- caught live by
# shared/driver-verdict-test-vectors.json's cross-layer 'v1.9.20' -> WARN
# vector (bash's evaluate_driver_version_stream anchor already rejects it;
# only the two inline PowerShell copies of this cleaning step did not). A
# wrong-identity string that happens to reduce to a real PASS-range number
# after stripping would have graded a false PASS on this framework's single
# most important guest check -- the exact bug class R-01 exists to close.
#
# Returns a [version] or $null (never throws). Mirrors bash's format anchor
# in scripts/lib/driver-verdict.sh and Python's parse_version() in
# insights-rules/plugins/common.py -- keep all three in sync.
function ConvertTo-CleanDriverVersion {
  param([string]$VersionString)
  # Get-StreamDriverVerdict gets only $null for both, so the reason is set here.
  $script:StreamDriverVerdictReason = 'empty_version'
  if ([string]::IsNullOrEmpty($VersionString)) { return $null }
  $script:StreamDriverVerdictReason = 'unparseable_version'
  $upstream = ($VersionString -split '-')[0]
  # Anchor: only digits and dots, at least two dot-separated components (a
  # bare major like '2' or '100' has too little precision to grade against
  # an x.y.z threshold), no leading/trailing/doubled dots -- all rejected
  # implicitly by requiring >=1 repetition of '.<digits>' after the leading
  # digits.
  if ($upstream -notmatch '^[0-9]+(\.[0-9]+)+$') { return $null }
  $parsed = $null
  if (-not [version]::TryParse($upstream, [ref]$parsed)) { return $null }
  $script:StreamDriverVerdictReason = ''
  return $parsed
}

# Get-StreamForOcpVersion: the stream whose limits apply, and the listed release it comes
# from. A release that is not listed uses the closest older one. $null when the version is
# unknown or older than the list. Same rule as stream_for_ocp in driver-verdict.sh.
function Get-StreamForOcpVersion {
  param([string]$OCPVersion, $Streams)
  if ($OCPVersion -notmatch '^([0-9]+)\.([0-9]+)' -or -not $Streams) { return $null }
  $want = [version]('{0}.{1}' -f $Matches[1], $Matches[2])
  $best = $null
  foreach ($stream in $Streams.PSObject.Properties) {
    foreach ($listed in $stream.Value.ocp_versions) {
      $release = [version]$listed
      if ($release -le $want -and ($null -eq $best -or $release -gt $best.Release)) {
        $best = [pscustomobject]@{ Name = $stream.Name; Value = $stream.Value; Release = $release; Listed = ($release -eq $want) }
      }
    }
  }
  return $best
}

function Get-StreamDriverVerdict {
  param([version]$DriverVersion)
  # F-03/F-06: reason channel, mirroring bash's DRIVER_VERDICT_REASON and
  # Python's details['verdict_reason']. The verdict STRING alone is ambiguous
  # -- several distinct conditions all return 'WARN' -- and two of them carry
  # real consequences downstream:
  #   at_stream_max       -> scored in the weight-0 `platform` domain, because
  #                          it is a limit of the cluster's virtio-win image
  #   below_tooling_floor -> cited under KCS-7128506 (a collection utility
  #                          article) rather than KCS-7141291, the difference
  #                          between GENERAL-KNOWLEDGE and KCS-VALIDATED
  #
  # Deliberately a $script: variable rather than a richer return type: this
  # file is dot-sourced, and collect-windows-guest-info.ps1 plus
  # bsod-textfile-collector.ps1 both consume the bare [string] return. Changing
  # that signature would break them. Same globals-as-return-channel idiom bash
  # already uses here.
  if (-not $DriverVersion) {
    if (-not $script:StreamDriverVerdictReason) { $script:StreamDriverVerdictReason = 'empty_version' }
    return 'WARN'
  }
  $script:StreamDriverVerdictReason = ''
  # Sanity guard: a Win32_PnPSignedDriver "binary" DriverVersion (e.g.
  # 100.85.104.20700 -- confirmed real-world via Red Hat Bugzilla #1998933 for
  # the VirtIO SCSI driver) is easy to mistake for the virtio-win *package*
  # version (e.g. 1.9.57): both are dotted-numeric strings. virtio-win package
  # majors are 1.x for the foreseeable future, so major > 50 unambiguously
  # signals the wrong identity was captured upstream. Never let this silently
  # evaluate as PASS (tuple/version comparison would otherwise treat 100.x as
  # "way above" any real threshold).
  if ($DriverVersion.Major -gt 50) {
    $script:StreamDriverVerdictReason = 'binary_format_version'
    return 'WARN'
  }
  # Community (Fedora) builds, 0.1.x: their numbers do not compare with Red Hat's 1.9.x.
  if ($DriverVersion.Major -eq 0) {
    $script:StreamDriverVerdictReason = 'community_driver'
    return 'WARN'
  }
  if ($StreamFail -and $DriverVersion -lt $StreamFail) {
    $script:StreamDriverVerdictReason = 'below_stream_fail'
    return 'FAIL'
  }
  if ($StreamWarn -and $DriverVersion -lt $StreamWarn) {
    $script:StreamDriverVerdictReason = 'below_stream_warn'
    return 'WARN'
  }
  # Only a stream without its own limits gets here (OCP 4.12): no virtio-win image with the
  # fixes is known for it. A driver with every known fix still passes (KCS-7142138).
  if ($StreamMax -and $DriverVersion -ge $StreamMax -and $DriverVersion -lt $Remediation) {
    $script:StreamDriverVerdictReason = 'at_stream_max'
    return 'WARN'
  }
  if ($DriverVersion -lt $ToolingFloor) {
    $script:StreamDriverVerdictReason = 'below_tooling_floor'
    # H-2: on capped streams where max < tooling floor, FAIL is unactionable
    if ($StreamMax -and $StreamMax -lt $ToolingFloor) { return 'WARN' }
    return 'FAIL'
  }
  if ($DriverVersion -lt $Remediation) {
    $script:StreamDriverVerdictReason = 'below_remediation_baseline'
    return 'WARN'
  }
  return 'PASS'
}

# Get-GuestOSDriverCompatibility: N-06 (Wave 7, R-47) -- a SEPARATE axis from
# Get-StreamDriverVerdict above, deliberately not fused into it. That
# function answers "is this driver version current for the host-stream
# running it"; this one answers "is this guest OS a Red Hat Certified
# OpenShift Virtualization guest at all (KCS 4234591 --
# https://access.redhat.com/articles/4234591), and does ANY virtio-win
# '1.9.x' package this framework tracks even claim to support it", which is
# independent of the specific version reported. Mirrors bash's
# evaluate_guest_os_driver_compatibility in scripts/lib/driver-verdict.sh --
# keep both in sync; see shared/virtio-win-guest-os-support.json for the
# single source of truth both consume.
#
# Params:
#   -OSHint               free-form os_hint string (vm.kubevirt.io/os
#                         annotation/label value, or template name)
#   -DriverVersionString  raw virtio-win package version string, or empty/
#                         $null if not collected (this function still fires
#                         for incompatible_with_any_tracked_version=true
#                         entries even with no version at all)
#   -OSSupportConfig      parsed shared/virtio-win-guest-os-support.json
#                         (ConvertFrom-Json output)
#
# Returns a PSCustomObject: Verdict ('INCOMPATIBLE' or ''), OSName, Ceiling.
# Get-VirtioWinPackageVersion: the installed virtio-win PACKAGE version (e.g.
# 1.9.40), never a per-device binary DriverVersion.
#
# HKLM\SOFTWARE\Red Hat\Virtio-Win is read first, but the virtio-win
# installer does not reliably create it: on Windows Server 2022 with virtio-win
# 1.9.40 it was absent, and the version was only in the installed-programs list
# (Uninstall key, DisplayName Virtio-win-driver-installer / Virtio-win-guest-tools).
# Reading only the Red Hat key left every such guest without a version.
#
# Both parameters exist so tests can run without a registry. Returns
# @{ Version; Source } or $null.
function Get-VirtioWinPackageVersion {
  param(
    [AllowNull()][AllowEmptyString()][string]$RedHatKeyVersion,
    [AllowNull()][object[]]$UninstallEntries
  )
  if (-not $PSBoundParameters.ContainsKey('RedHatKeyVersion')) {
    $RedHatKeyVersion = $null
    foreach ($rp in @('HKLM:\SOFTWARE\Red Hat\Virtio-Win', 'HKLM:\SOFTWARE\WOW6432Node\Red Hat\Virtio-Win')) {
      $prop = Get-ItemProperty -Path $rp -Name 'Version' -ErrorAction SilentlyContinue
      if ($prop -and $prop.Version) { $RedHatKeyVersion = [string]$prop.Version; break }
    }
  }
  if ($RedHatKeyVersion) {
    return [pscustomobject]@{ Version = $RedHatKeyVersion; Source = 'HKLM\SOFTWARE\Red Hat\Virtio-Win' }
  }
  if (-not $PSBoundParameters.ContainsKey('UninstallEntries')) {
    $UninstallEntries = @(Get-ItemProperty -ErrorAction SilentlyContinue -Path @(
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
      'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'))
  }
  # The driver package first: guest tools is a bundle that includes it.
  foreach ($name in @('Virtio-win-driver-installer', 'Virtio-win-guest-tools')) {
    foreach ($e in @($UninstallEntries)) {
      if ($e -and $e.DisplayName -eq $name -and $e.DisplayVersion) {
        return [pscustomobject]@{ Version = [string]$e.DisplayVersion; Source = $name }
      }
    }
  }
  return $null
}

# Get-PackageFromDriverBuild: the newest virtio-win package that has no newer storage driver than this
# guest, or $null. MTV installs drivers without a package version. Same rule as package_from_builds in
# Bash and Python; all read tests/fixtures/driver-build-vectors.json.
#   -Drivers  objects with DeviceName and DriverVersion (Win32_PnPSignedDriver)
#   -Builds   storage_driver_builds of shared/virtio-win-thresholds.json
function Get-PackageFromDriverBuild {
  param(
    [AllowNull()][AllowEmptyCollection()][object[]]$Drivers,
    [AllowNull()][PSObject]$Builds
  )
  if (-not $Builds) { return $null }
  $names = @{
    'Red Hat VirtIO SCSI controller'              = 'viostor'
    'Red Hat VirtIO SCSI pass-through controller' = 'vioscsi'
  }
  $found = @(foreach ($d in @($Drivers)) {
    if ($d -and $d.DeviceName -and $names.ContainsKey([string]$d.DeviceName)) {
      $build = if ([string]$d.DriverVersion -match '^100\.[0-9]+\.[0-9]+\.([0-9]+)$') { [int]$Matches[1] } else { 0 }
      [pscustomobject]@{ Driver = $names[[string]$d.DeviceName]; Build = $build }
    }
  })
  if ($found.Count -eq 0) { return $null }
  $best = $null
  foreach ($package in $Builds.PSObject.Properties) {
    $older = @($found | Where-Object { $_.Build -lt $package.Value.($_.Driver) })
    if ($older.Count -eq 0 -and ($null -eq $best -or [version]$package.Name -gt [version]$best)) { $best = $package.Name }
  }
  return $best
}

function Get-GuestOSDriverCompatibility {
  param(
    [string]$OSHint,
    [string]$DriverVersionString,
    [Parameter(Mandatory = $true)][PSObject]$OSSupportConfig
  )
  $result = [PSCustomObject]@{
    Verdict = ''
    OSName  = ''
    Ceiling = ''
  }
  if ([string]::IsNullOrEmpty($OSHint)) { return $result }
  if (-not $OSSupportConfig) { return $result }

  $matchKey = $null
  foreach ($key in $OSSupportConfig._match_order) {
    $entry = $OSSupportConfig.os_support.$key
    if (-not $entry) { continue }
    if ([regex]::IsMatch($OSHint, $entry.match_pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
      $matchKey = $key
      break
    }
  }
  if (-not $matchKey) { return $result }

  $entry = $OSSupportConfig.os_support.$matchKey
  $result.OSName = $entry.display_name
  if ($entry.last_supported_package_version) { $result.Ceiling = $entry.last_supported_package_version }

  if ($entry.incompatible_with_any_tracked_version -eq $true) {
    $result.Verdict = 'INCOMPATIBLE'
    return $result
  }

  # Ceiling-based path: no os_support token carries a non-null
  # last_supported_package_version as of this writing (every entry is
  # incompatible_with_any_tracked_version=true per KCS 4234591 -- see the
  # shared JSON), so this branch is currently unreached in production.
  # Implemented now so a future OS added with a real ceiling only requires a
  # JSON change, not new code here.
  if ($entry.last_supported_package_version -and $DriverVersionString) {
    $parsedVersion = ConvertTo-CleanDriverVersion -VersionString $DriverVersionString
    if ($parsedVersion) {
      $ceilingVersion = [version]$entry.last_supported_package_version
      if ($parsedVersion -gt $ceilingVersion) {
        $result.Verdict = 'INCOMPATIBLE'
      }
    }
  }
  return $result
}

# Get-VirtioRestartPending: virtio devices whose new driver only starts after a
# restart. Windows cannot replace the driver of the boot disk while it runs, so
# after an update the old driver keeps running, while the package version and
# DriverVersion already show the new one (seen on Server 2022, 1.9.40 to 1.9.63).
#
# Checked is $false when Windows did not answer for every device. -Devices is for
# tests: objects with Name, Service and RestartNeeded ($true, $false or $null).
function Get-VirtioRestartPending {
  param([AllowNull()][AllowEmptyCollection()][object[]]$Devices)
  if (-not $PSBoundParameters.ContainsKey('Devices')) {
    $Devices = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
      Where-Object { $_.InstanceId -match 'VEN_1AF4' } |
      ForEach-Object {
        $flag = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_IsRebootRequired' -ErrorAction SilentlyContinue
        [pscustomobject]@{
          Name          = [string]$_.FriendlyName
          Service       = [string]$_.Service
          RestartNeeded = if ($flag -and $flag.Data -is [bool]) { $flag.Data } else { $null }
        }
      })
  }
  $all = @($Devices | Where-Object { $_ })
  $noAnswer = @($all | Where-Object { $null -eq $_.RestartNeeded })
  $pending = @($all | Where-Object { $_.RestartNeeded -eq $true } | Select-Object Name, Service)
  return [pscustomobject]@{
    Checked = ($all.Count -gt 0 -and $noAnswer.Count -eq 0)
    Devices = $pending
  }
}

# Get-RunningVMwareDriver: VMware drivers that Windows runs now. VMMemCtl, which
# KCS-7132519 names, has no device, so only Win32_SystemDriver lists it. A stopped
# driver is not returned: after MTV removes VMware Tools, pvscsi and vm3dmp stay behind
# but do not run (seen on Server 2022). pvscsii.sys is not VMware Tools: Windows 11 and
# Server 2025 ship it, and can run it on a VM that never saw VMware.
#
# Checked is $false when Windows returned no list. The parameter is for tests.
function Get-RunningVMwareDriver {
  param([AllowNull()][AllowEmptyCollection()][object[]]$SystemDrivers)
  if (-not $PSBoundParameters.ContainsKey('SystemDrivers')) {
    $SystemDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
  }
  $all = @($SystemDrivers | Where-Object { $_ })
  $names = '^(vmmemctl|vmci|vsock|vmhgfs|vmrawdsk|vmmouse|vmusbmouse|vm3dmp.*|vmxnet.*|pvscsi)$'
  $running = @($all | Where-Object { $_.Name -match $names -and $_.State -eq 'Running' -and
      $_.PathName -notmatch '\\pvscsii\.sys$' } |
    ForEach-Object { [pscustomobject]@{ DeviceName = "VMware $($_.Name)"; DriverVersion = '' } })
  return [pscustomobject]@{
    Checked = ($all.Count -gt 0)
    Drivers = $running
  }
}
