@echo off
REM collect-win2k8-kb-probe.cmd
REM
REM Downlevel companion to collect-windows-guest-info.ps1, for ONE guest OS
REM that collector cannot run on at all: Windows Server 2008 Standard/SP2/
REM Enterprise (NT 6.0 kernel). collect-windows-guest-info.ps1 requires
REM PowerShell 5.1 (Get-PnpDevice, Get-CimInstance) -- see CLAUDE.md's
REM "PowerShell scripts must target PS 5.1" pitfall -- and PS 5.1 is not
REM available on Server 2008 out of the box. This script uses only cmd.exe
REM and wmic, both present on Server 2008 since RTM, and implements KCS-7149435
REM ("Windows Server 2008 VM fails to boot with Blue Screen (BSOD) after
REM migration to OpenShift Virtualization") Diagnostic Step 1 verbatim:
REM
REM   wmic qfe get HotFixID,InstalledOn | findstr /I "KB4474419"
REM
REM NOT applicable to Windows Server 2008 R2 (NT 6.1) -- that kernel already
REM has SHA-2 code-signing support and KCS-7149435 does not apply to it.
REM
REM Usage: run this ON THE SOURCE Windows Server 2008 VM in an elevated
REM Command Prompt, BEFORE migration (same timing as the rest of KCS-7149435's
REM Step 1 pre-migration actions). It writes KB4474419Status.txt next to
REM itself. Retrieve that file the same way the rest of GUEST_ARTIFACTS is
REM retrieved (manually, or via cnv-qga-fleet-collect.sh's QGA file-read path
REM once QGA itself is confirmed working on this guest) so analyze.py / Gate
REM 15 can read it.
REM
REM Format written (deliberately NOT reusing the literal string "KB4474419" a
REM second time in the absent-marker line, so a simple grep/findstr for that
REM string cannot misread the absent marker as a hit):
REM   PROBE_RAN=1
REM   KB4474419=PRESENT    (or)   KB4474419=ABSENT

setlocal enabledelayedexpansion
set "OUTFILE=%~dp0KB4474419Status.txt"

wmic qfe get HotFixID 2>nul | findstr /I "KB4474419" >nul
if %ERRORLEVEL%==0 (
    >"%OUTFILE%" echo PROBE_RAN=1
    >>"%OUTFILE%" echo KB4474419=PRESENT
) else (
    >"%OUTFILE%" echo PROBE_RAN=1
    >>"%OUTFILE%" echo KB4474419=ABSENT
)

echo Wrote %OUTFILE%:
type "%OUTFILE%"
endlocal
