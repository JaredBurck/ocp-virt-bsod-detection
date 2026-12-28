# Protect-GuestStagingDir.ps1 -- ACL hardening for a SYSTEM-executed staging
# directory on a Windows guest. Dot-sourced by:
#   - windows-exporter/install-windows-exporter.ps1 (production)
#   - tests/test_ps_protect_guest_staging_dir.ps1 (CI harness)
#
# v0.16.0 review #2: install-windows-exporter.ps1 creates
# C:\ProgramData\windows_exporter\{lib,textfile} and later runs a SYSTEM
# scheduled task out of that tree with no ACL hardening -- the same LPE class
# harden_guest_staging_dir() (scripts/cnv-qga-fleet-collect.sh) already fixed
# for C:\DebugInfo (L-9). Directories created under C:\ProgramData inherit an
# ACL that lets BUILTIN\Users create files, and a standard user who
# pre-creates the directory becomes its owner -- either way an unprivileged
# guest user could plant a payload that a SYSTEM scheduled task then executes.
#
# This runs directly on the guest as Administrator or SYSTEM. The contract is
# the same as scripts/lib/qga-guest.sh: only SYSTEM and Administrators may have
# access, checked as SIDs against an allowlist, and any doubt aborts.
#
# The DACL is REPLACED, not edited. `icacls /inheritance:r /grant:r` leaves
# explicit entries for other accounts in place, so a user who pre-created the
# folder could keep access.
#
# The four functions below are separate so tests can stub them off Windows.

function Invoke-Icacls {
  [CmdletBinding()]
  [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Icacls is the Windows program name (icacls.exe), not a pluralized noun.')]
  param(
    [Parameter(Mandatory)]
    [string[]]$Arguments
  )
  & "$env:SystemRoot\System32\icacls.exe" @Arguments 2>&1
}

function Write-DirectoryDacl {
  param([string]$Path, [string]$Sddl)
  $security = New-Object System.Security.AccessControl.DirectorySecurity
  $security.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
  [System.IO.Directory]::SetAccessControl($Path, $security)
}

function Get-DirectorySddl {
  param([string]$Path)
  (Get-Acl -LiteralPath $Path).Sddl
}

# Junctions and symbolic links at or below a path. A user who pre-created the
# folder could plant one to redirect trusted files to a place they control.
function Get-ReparsePointPath {
  param([string]$Path)
  $items = @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)
  $items | Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint } |
    ForEach-Object { $_.FullName }
}

# True only for a trusted owner and a protected DACL whose every entry allows
# SYSTEM or Administrators. Mirrors qga_sddl_admin_only in qga-guest.sh.
function Test-AdminOnlySddl {
  param([string]$Sddl)
  $sid = '(SY|BA|S-1-5-18|S-1-5-32-544)'
  return $Sddl -cmatch "^O:$sid(G:[A-Z0-9-]+)?D:(AI|AR)*P(AI|AR)*(\(A;[A-Z]*;[A-Za-z0-9]+;;;$sid\))+(S:.*)?`$"
}

function Protect-GuestStagingDir {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [string]$Path
  )

  if (-not (Test-Path $Path)) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
  }

  # Checked before touching anything, so ownership is never changed through a link.
  $links = @(Get-ReparsePointPath -Path $Path)
  if ($links.Count -gt 0) {
    throw "Protect-GuestStagingDir: '$Path' contains links that could redirect files -- aborting. Remove: $($links -join ', ')"
  }

  # Reclaim ownership first: an owner can rewrite any DACL set afterwards.
  Invoke-Icacls -Arguments @($Path, '/setowner', '*S-1-5-32-544', '/T', '/C') | Out-Null

  Write-DirectoryDacl -Path $Path -Sddl 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

  # Checked again now that nobody else can add one.
  $links = @(Get-ReparsePointPath -Path $Path)
  if ($links.Count -gt 0) {
    throw "Protect-GuestStagingDir: a link appeared in '$Path' during hardening -- aborting: $($links -join ', ')"
  }

  # Make existing children inherit from the folder. Never apply the (OI)(CI)
  # grant to files with /T: Windows drops the malformed entry and leaves an
  # empty DACL that not even SYSTEM can open.
  Invoke-Icacls -Arguments @((Join-Path $Path '*'), '/reset', '/T', '/C') | Out-Null

  $sddl = Get-DirectorySddl -Path $Path
  if (-not (Test-AdminOnlySddl -Sddl $sddl)) {
    throw "Protect-GuestStagingDir: '$Path' is not restricted to SYSTEM and Administrators after hardening -- aborting. ACL: $sddl"
  }
}
