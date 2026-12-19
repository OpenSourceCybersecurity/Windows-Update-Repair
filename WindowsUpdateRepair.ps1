<#
.SYNOPSIS
OS Windows Update Repair: diagnose and fix Windows Update.

.DESCRIPTION
Run with no switches to diagnose (read-only) and see the repair plan.
Add -Fix to run the repairs the diagnosis calls for. Every reversible change is recorded so -Undo can put it back.
Supported on Windows 11 and Windows Server 2022 or later. Older Windows is refused.

.EXAMPLE
.\WindowsUpdateRepair.ps1
Diagnose only. Prints findings, the verdict and the repair plan, and saves an HTML report.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Check
Lists the updates this PC is missing and why each one is not installing, repairs those causes (asks once),
installs the updates, searches again and shows what is left. Add -DryRun to only look.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Check -BypassWsus
Same, for a WSUS client whose server is down or has not approved the updates: searches and installs from
Microsoft, switching WSUS off for that and back on afterwards (even if the install fails).

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -DryRun
Shows every step the repair would take without changing anything.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix
Runs the recommended Safe and Standard repairs after asking once.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -Only ManifestRepair
Repairs broken or missing manifests and payloads in the component store. Reads CBS.log to find the damaged
build, fetches the matching cumulative update from the Microsoft Update Catalog and repairs from it.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -Only ManifestRepair -Source D:\Win11_24H2.iso -NoDownload
Repairs the component store from an ISO (or a .wim, .esd, .msu, .cab or folder) without downloading anything.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -Level Deep -Source D:\sources\install.wim:6 -Yes
Runs every recommended repair including Deep ones, repairs the component store from local media, and doesn't ask.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -Only InPlaceRepair -Source D:\Win11_24H2.iso
Last resort: an in-place repair upgrade that keeps apps and files. Needs media of the same build and edition.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -CatalogKB KB5048667
Downloads that cumulative update (and any checkpoint update it needs) from the Microsoft Update Catalog and
installs it with DISM. The usual fix when an update keeps failing through Windows Update.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Fix -HideKB KB5040000
Hides an update that keeps failing (usually a driver) so the rest can install.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Explain 0x800f0922

.EXAMPLE
.\WindowsUpdateRepair.ps1 -Undo

.EXAMPLE
.\WindowsUpdateRepair.ps1 -CollectLogs
Zips CBS, DISM, Windows Update and setup logs, event logs, update configuration and a diagnosis for support.

.EXAMPLE
.\WindowsUpdateRepair.ps1 -ComputerName (Get-Content servers.txt)
Diagnoses many computers over PowerShell remoting and writes a fleet summary.
#>
[CmdletBinding(DefaultParameterSetName = 'Diagnose')]
param(
    [Parameter(ParameterSetName = 'Check', Mandatory)] [switch] $Check,
    [Parameter(ParameterSetName = 'Check')] [switch] $NoInstall,
    [Parameter(ParameterSetName = 'Check')] [switch] $IncludeDrivers,
    [Parameter(ParameterSetName = 'Check')] [Parameter(ParameterSetName = 'Install')] [switch] $BypassWsus,
    [Parameter(ParameterSetName = 'Fix', Mandatory)] [switch] $Fix,
    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Fleet')] [Parameter(ParameterSetName = 'Check')]
    [ValidateSet('Safe', 'Standard', 'Deep')] [string] $Level = 'Standard',
    [Parameter(ParameterSetName = 'Fix')] [string[]] $Only = @(),
    [Parameter(ParameterSetName = 'Fix')] [string[]] $Exclude = @(),
    [Parameter(ParameterSetName = 'Fix')] [switch] $All,
    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Check')] [string] $Source,
    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Check')] [switch] $IgnorePendingReboot,
    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Check')] [switch] $NoRestorePoint,
    [Parameter(ParameterSetName = 'Fix')] [switch] $InstallUpdates,
    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Check')] [switch] $NoDownload,
    [Parameter(ParameterSetName = 'Fix')] [string[]] $HideKB = @(),
    [Parameter(ParameterSetName = 'Fix')] [string[]] $CatalogKB = @(),

    [Parameter(ParameterSetName = 'Undo', Mandatory)] [switch] $Undo,
    [Parameter(ParameterSetName = 'Undo')] [string] $RunId,
    [Parameter(ParameterSetName = 'Undo')] [switch] $ListRuns,

    [Parameter(ParameterSetName = 'Explain', Mandatory)] [string[]] $Explain,
    [Parameter(ParameterSetName = 'Catalog', Mandatory)] [switch] $ListRepairs,
    [Parameter(ParameterSetName = 'Install', Mandatory)] [switch] $Install,
    [Parameter(ParameterSetName = 'Install')] [string[]] $KB = @(),

    [Parameter(ParameterSetName = 'Collect', Mandatory)] [switch] $CollectLogs,

    [Parameter(ParameterSetName = 'Fleet', Mandatory)] [string[]] $ComputerName,
    [Parameter(ParameterSetName = 'Fleet')] [pscredential] $Credential,
    [Parameter(ParameterSetName = 'Fleet')] [switch] $FleetRepair,

    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Undo')] [Parameter(ParameterSetName = 'Install')] [Parameter(ParameterSetName = 'Fleet')] [Parameter(ParameterSetName = 'Check')]
    [switch] $DryRun,
    [Parameter(ParameterSetName = 'Fix')] [Parameter(ParameterSetName = 'Undo')] [Parameter(ParameterSetName = 'Install')] [Parameter(ParameterSetName = 'Fleet')] [Parameter(ParameterSetName = 'Check')]
    [switch] $Yes,

    [switch] $SkipNetwork,
    [switch] $ShowOk,
    [string] $ReportPath
)

$ErrorActionPreference = 'Stop'

# "powershell -File" passes "a,b" as one string; accept comma lists either way.
foreach ($listParam in 'Explain', 'Only', 'Exclude', 'KB', 'HideKB', 'CatalogKB', 'ComputerName') {
    $v = Get-Variable -Name $listParam -ValueOnly -ErrorAction SilentlyContinue
    if ($v) { Set-Variable -Name $listParam -Value @($v -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
}
Import-Module (Join-Path $PSScriptRoot 'src/WindowsUpdateRepair/WindowsUpdateRepair.psd1') -Force

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'Run this from an elevated PowerShell (Run as administrator).' -ForegroundColor Red
        exit 2
    }
}

function Assert-Supported {
    $module = Get-Module WindowsUpdateRepair
    $why = & $module {
        if (-not (Test-UFIsWindows)) { return 'This tool runs on Windows 11 and Windows Server 2022 or later only.' }
        $s = Test-UFSupportedPlatform -Platform (Get-UFPlatform)
        if (-not $s.Supported) { return $s.Reason }
        $null
    }
    if ($why) {
        Write-Host $why -ForegroundColor Red
        exit 3
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Explain' {
        Get-WindowsUpdateErrorInfo -Code $Explain | ForEach-Object {
            Write-Host ''
            Write-Host ("{0}  {1}" -f $_.Code, $_.Name) -ForegroundColor White
            Write-Host ("  Facility: {0}" -f $_.Facility) -ForegroundColor DarkGray
            Write-Host ("  Meaning:  {0}" -f $_.Meaning)
            if ($_.Cause) { Write-Host ("  Cause:    {0}" -f $_.Cause) }
            if ($_.Repairs) { Write-Host ("  Repairs:  {0}" -f ($_.Repairs -join ', ')) -ForegroundColor Cyan }
            foreach ($a in $_.Advice) { Write-Host ("  > {0}" -f $a) -ForegroundColor DarkYellow }
            Write-Host ("  More:     {0}" -f $_.Reference) -ForegroundColor DarkGray
            if ($_.Repairs -contains 'HideUpdate') {
                Write-Host '  Run:      .\WindowsUpdateRepair.ps1 -Fix -HideKB <KB number of the failing update>' -ForegroundColor DarkGray
            } elseif ($_.Repairs) {
                Write-Host ("  Run:      .\WindowsUpdateRepair.ps1 -Fix -Only {0}" -f ($_.Repairs -join ',')) -ForegroundColor DarkGray
            }
        }
        Write-Host ''
        return
    }
    'Collect' {
        Assert-Supported
        Assert-Admin
        $zip = Export-WindowsUpdateLogBundle -Path $ReportPath
        Write-Host ("Log bundle: {0}" -f $zip) -ForegroundColor White
        return
    }
    'Catalog' {
        Get-WindowsUpdateRepairCatalog | Format-Table Id, Level, Reversible, Reboot, Minutes, Name -AutoSize
        return
    }
    'Undo' {
        if ($ListRuns) { Undo-WindowsUpdateRepair -List | Format-Table -AutoSize; return }
        Assert-Supported
        Assert-Admin
        $r = Undo-WindowsUpdateRepair -RunId $RunId -DryRun:$DryRun -Force:$Yes
        $r | Format-Table Type, RepairId, Status, Message -AutoSize -Wrap
        return
    }
    'Check' {
        Assert-Supported
        if (-not $DryRun) { Assert-Admin }
        $p = @{ Level = $Level; DryRun = $DryRun; Force = $Yes; NoInstall = $NoInstall; IncludeDrivers = $IncludeDrivers
            IgnorePendingReboot = $IgnorePendingReboot; NoRestorePoint = $NoRestorePoint; NoDownload = $NoDownload; SkipNetwork = $SkipNetwork
            BypassWsus = $BypassWsus }
        if ($Source) { $p.Source = $Source }
        if ($ReportPath) { $p.ReportPath = $ReportPath }
        $r = Invoke-WindowsUpdateCheck @p
        # 0: nothing left missing (or a dry run that could search); 1: updates still missing or the search fails.
        $scan = if ($r -and $r.PSObject.Properties['ScanCodeAfter']) { $r.ScanCodeAfter } elseif ($r) { $r.ScanCode } else { $null }
        if ($r -and ($r.StillMissing -gt 0 -or $scan)) { exit 1 }
        exit 0
    }
    'Install' {
        Assert-Supported
        Assert-Admin
        Install-PendingWindowsUpdate -KB $KB -DryRun:$DryRun -BypassWsus:$BypassWsus -Force:$Yes | Format-Table -AutoSize -Wrap
        return
    }
    'Fleet' {
        $p = @{ ComputerName = $ComputerName; Repair = $FleetRepair; Level = $Level; DryRun = $DryRun; Force = $Yes; SkipNetwork = $SkipNetwork }
        if ($Credential) { $p.Credential = $Credential }
        if ($ReportPath) { $p.ReportPath = $ReportPath }
        Invoke-WindowsUpdateFleet @p | Format-Table ComputerName, Verdict, VerdictBefore, Critical, Warnings, TopIssues -AutoSize -Wrap
        return
    }
    'Fix' {
        Assert-Supported
        Assert-Admin
        $p = @{
            Level = $Level; Only = $Only; Exclude = $Exclude; All = $All; DryRun = $DryRun
            IgnorePendingReboot = $IgnorePendingReboot; NoRestorePoint = $NoRestorePoint; SkipNetwork = $SkipNetwork; Force = $Yes
            NoDownload = $NoDownload; HideKB = $HideKB; CatalogKB = $CatalogKB
        }
        if ($Source) { $p.Source = $Source }
        if ($ReportPath) { $p.ReportPath = $ReportPath }
        $result = Repair-WindowsUpdate @p
        if ($result -and $result.PSObject.Properties['Repairs'] -and $result.Repairs) {
            $result.Repairs | Format-Table Name, Status, Message -AutoSize -Wrap
        }
        if ($InstallUpdates -and -not $DryRun -and $result.Verdict -ne 'Broken') {
            Install-PendingWindowsUpdate -Force:$Yes | Format-Table -AutoSize -Wrap
        }
        if ($result -and $result.PSObject.Properties['ReportFiles'] -and $result.ReportFiles) {
            Write-Host ("Open the report: {0}" -f $result.ReportFiles.Html) -ForegroundColor White
        }
        return
    }
    default {
        Assert-Supported
        $rp = $ReportPath
        if (-not $rp) { $rp = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WindowsUpdateRepair\reports' }
        $report = Test-WindowsUpdateHealth -SkipNetwork:$SkipNetwork -ReportPath $rp
        $module = Get-Module WindowsUpdateRepair
        & $module { param($r, $ok) Write-UFSummary -Report $r -ShowOk:$ok } $report $ShowOk
        $rebootPending = [bool] ($report.Facts.Reboot -and $report.Facts.Reboot.Pending)
        $plan = & $module { param($f, $lvl, $rb) Get-UFRepairPlan -Findings $f -Level $lvl -RebootPending:$rb } $report.Findings 'Standard' $rebootPending
        & $module { param($p) Write-UFPlan -Plan $p } $plan
        if ($plan.Selected) { Write-Host 'To run this plan: .\WindowsUpdateRepair.ps1 -Fix   (add -DryRun to preview)' -ForegroundColor White }
        Write-Host ("Report: {0}" -f $report.ReportFiles.Html) -ForegroundColor DarkGray
        if ($report.Verdict -eq 'Broken') { exit 1 }
    }
}
