# Log bundle: one zip with everything Microsoft support, a vendor or a colleague asks for when Windows Update
# fails. Nothing is uploaded; the zip stays on this computer. Logs contain the computer name and user paths.

# Files and folders to collect: Path (wildcards allowed), destination folder in the zip, and a size cap per file.
$script:UFLogSources = @(
    @{ Path = '%windir%\Logs\CBS\CBS.log'; To = 'CBS' }
    @{ Path = '%windir%\Logs\CBS\CbsPersist_*.*'; To = 'CBS'; Newest = 4 }
    @{ Path = '%windir%\Logs\DISM\dism.log'; To = 'DISM' }
    @{ Path = '%windir%\Logs\WindowsUpdate\*.etl'; To = 'WindowsUpdate\etl'; Newest = 20 }
    @{ Path = '%windir%\SoftwareDistribution\ReportingEvents.log'; To = 'WindowsUpdate' }
    @{ Path = '%ProgramData%\USOShared\Logs\System\*.etl'; To = 'UpdateOrchestrator'; Newest = 20 }
    @{ Path = '%windir%\Logs\waasmedic\*.etl'; To = 'Medic'; Newest = 10 }
    @{ Path = '%windir%\Logs\SIH\*.etl'; To = 'SIH'; Newest = 10 }
    @{ Path = '%windir%\Panther\setupact.log'; To = 'Setup\Panther' }
    @{ Path = '%windir%\Panther\setuperr.log'; To = 'Setup\Panther' }
    @{ Path = '%SystemDrive%\$WINDOWS.~BT\Sources\Panther\setupact.log'; To = 'Setup\BT-Panther' }
    @{ Path = '%SystemDrive%\$WINDOWS.~BT\Sources\Panther\setuperr.log'; To = 'Setup\BT-Panther' }
    @{ Path = '%SystemDrive%\$WINDOWS.~BT\Sources\Panther\CompatData_*.xml'; To = 'Setup\BT-Panther'; Newest = 5 }
    @{ Path = '%SystemDrive%\$WINDOWS.~BT\Sources\Rollback\setupact.log'; To = 'Setup\Rollback' }
    @{ Path = '%SystemDrive%\$WINDOWS.~BT\Sources\Rollback\setuperr.log'; To = 'Setup\Rollback' }
    @{ Path = '%windir%\Logs\MoSetup\BlueBox.log'; To = 'Setup' }
    @{ Path = '%windir%\System32\Recovery\ReAgent.xml'; To = 'Recovery' }
)

$script:UFLogEventLogs = @('Microsoft-Windows-WindowsUpdateClient/Operational', 'Setup', 'System', 'Application', 'Microsoft-Windows-Bits-Client/Operational')

function Copy-UFSharedFile {
    <#
    .SYNOPSIS
    Copies a file that another process has open for writing (CBS.log, dism.log) by opening it with sharing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Destination)
    $in = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $out = [IO.File]::Create($Destination)
        try { $in.CopyTo($out) } finally { $out.Dispose() }
    } finally { $in.Dispose() }
}

function Save-UFCommandOutput {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [scriptblock] $Script)
    try {
        $o = & $Script 2>&1 | Out-String -Width 400
        Set-Content -LiteralPath $Path -Value $o -Encoding UTF8
    } catch {
        Set-Content -LiteralPath $Path -Value ("Failed: {0}" -f $_.Exception.Message) -Encoding UTF8
    }
}

function New-UFLogBundle {
    <#
    .SYNOPSIS
    Collects update logs, event logs, configuration and a fresh diagnosis into one zip. Returns the zip path.
    #>
    [CmdletBinding()]
    param([string] $Directory, [int] $Days = 30, [int64] $MaxFileBytes = 512MB, [switch] $SkipDiagnosis)
    if (-not $Directory) { $Directory = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WindowsUpdateRepair\bundles' }
    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    $name = 'WindowsUpdateLogs-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date).ToString('yyyyMMdd-HHmmss')
    $stage = Join-Path ([IO.Path]::GetTempPath()) $name
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $skipped = New-Object System.Collections.ArrayList
    try {
        # 1. Log files.
        foreach ($src in $script:UFLogSources) {
            $pattern = [Environment]::ExpandEnvironmentVariables($src.Path)
            $dir = Split-Path -Parent $pattern
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            $files = @(Get-ChildItem -Path $dir -Filter (Split-Path -Leaf $pattern) -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
            if ($src.Newest) { $files = @($files | Select-Object -First $src.Newest) }
            if (-not $files) { continue }
            $to = Join-Path $stage $src.To
            New-Item -ItemType Directory -Path $to -Force | Out-Null
            foreach ($f in $files) {
                if ($f.Length -gt $MaxFileBytes) { [void] $skipped.Add(("{0} ({1:N0} MB, over the size cap)" -f $f.FullName, ($f.Length / 1MB))); continue }
                try { Copy-UFSharedFile -Path $f.FullName -Destination (Join-Path $to $f.Name) } catch { [void] $skipped.Add(("{0} ({1})" -f $f.FullName, $_.Exception.Message)) }
            }
        }

        # 2. Event logs, last $Days days.
        $ev = Join-Path $stage 'EventLogs'
        New-Item -ItemType Directory -Path $ev -Force | Out-Null
        $ms = [int64] $Days * 86400000
        foreach ($log in $script:UFLogEventLogs) {
            $file = Join-Path $ev (($log -replace '[\\/]', '-') + '.evtx')
            $r = Invoke-UFNative -FilePath 'wevtutil.exe' -ArgumentList @('epl', $log, $file, ("/q:*[System[TimeCreated[timediff(@SystemTime) <= {0}]]]" -f $ms), '/ow:true') -TimeoutSec 300
            if ($r.ExitCode -ne 0) { [void] $skipped.Add(("event log {0} ({1})" -f $log, $r.ExitHex)) }
        }

        # 3. Configuration and state.
        $cfg = Join-Path $stage 'State'
        New-Item -ItemType Directory -Path $cfg -Force | Out-Null
        foreach ($k in @(
                @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; File = 'policy-WindowsUpdate.reg' }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\WindowsUpdate'; File = 'WindowsUpdate.reg' }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'; File = 'CurrentVersion-WindowsUpdate.reg' }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\SessionsPending'; File = 'CBS-SessionsPending.reg' }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Servicing'; File = 'policy-Servicing.reg' }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update'; File = 'MDM-Update.reg' }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot'; File = 'SecureBoot.reg' }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators'; File = 'UpgradeIndicators.reg' }
            )) {
            [void] (Invoke-UFNative -FilePath 'reg.exe' -ArgumentList @('export', $k.Key, (Join-Path $cfg $k.File), '/y') -TimeoutSec 60)
        }
        Save-UFCommandOutput -Path (Join-Path $cfg 'os.txt') -Script { Get-UFPlatform | Format-List; Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, FreePhysicalMemory }
        Save-UFCommandOutput -Path (Join-Path $cfg 'hotfixes.txt') -Script { Get-HotFix | Sort-Object InstalledOn | Format-Table HotFixID, Description, InstalledOn, InstalledBy -AutoSize }
        Save-UFCommandOutput -Path (Join-Path $cfg 'packages.txt') -Script { Get-WindowsPackage -Online | Sort-Object PackageState, PackageName | Format-Table PackageState, ReleaseType, InstallTime, PackageName -AutoSize }
        Save-UFCommandOutput -Path (Join-Path $cfg 'update-history.txt') -Script { (Get-UFUpdateHistory -Max 500).Items | Format-Table Date, Result, HResult, Kb, Title -AutoSize }
        Save-UFCommandOutput -Path (Join-Path $cfg 'services.txt') -Script { Get-CimInstance Win32_Service | Where-Object { $_.Name -match '^(wuauserv|bits|cryptsvc|trustedinstaller|usosvc|dosvc|waasmedicsvc|msiserver|appidsvc|rpcss|eventlog|w32time)$' } | Format-Table Name, StartMode, State, StartName, PathName -AutoSize }
        Save-UFCommandOutput -Path (Join-Path $cfg 'disks.txt') -Script { Get-Volume | Format-Table DriveLetter, FileSystemLabel, FileSystem, SizeRemaining, Size -AutoSize; Get-Partition | Format-Table DiskNumber, PartitionNumber, Type, GptType, Size -AutoSize }
        Save-UFCommandOutput -Path (Join-Path $cfg 'winhttp-proxy.txt') -Script { Get-UFWinHttpProxy | Format-List }
        Save-UFCommandOutput -Path (Join-Path $cfg 'dism-checkhealth.txt') -Script { (Invoke-UFNative -FilePath 'dism.exe' -ArgumentList @('/Online', '/English', '/Cleanup-Image', '/CheckHealth') -TimeoutSec 600).Output }
        Save-UFCommandOutput -Path (Join-Path $cfg 'reagentc.txt') -Script { (Invoke-UFNative -FilePath 'reagentc.exe' -ArgumentList @('/info') -TimeoutSec 60).Output }

        # 4. A fresh diagnosis, and this tool's own run logs and reports (not the large backups).
        if (-not $SkipDiagnosis) {
            try {
                $prev = $script:UFState.Quiet; $script:UFState.Quiet = $true
                $facts = Get-UFFacts -Days $Days
                $rep = New-UFReport -Facts $facts -Findings @(Invoke-UFAnalysis -Facts $facts -Days $Days)
                [void] (Save-UFReport -Report $rep -Directory (Join-Path $stage 'Diagnosis') -BaseName 'diagnosis')
            } catch { [void] $skipped.Add("diagnosis ($($_.Exception.Message))") } finally { $script:UFState.Quiet = $prev }
        }
        $runs = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WindowsUpdateRepair\runs'
        if (Test-Path -LiteralPath $runs) {
            foreach ($d in @(Get-ChildItem -LiteralPath $runs -Directory | Sort-Object Name -Descending | Select-Object -First 10)) {
                $to = Join-Path $stage ("ToolRuns\{0}" -f $d.Name)
                New-Item -ItemType Directory -Path $to -Force | Out-Null
                Get-ChildItem -LiteralPath $d.FullName -File | Copy-Item -Destination $to -ErrorAction SilentlyContinue
            }
        }

        $readme = @(
            "Windows Update log bundle from $env:COMPUTERNAME, made $((Get-Date).ToString('u')) by OS Windows Update Repair $script:UFVersion."
            'Contains servicing (CBS, DISM), Windows Update, Update Orchestrator and setup logs, event logs for the last ' + $Days + ' days,'
            'update configuration, installed updates and packages, and a diagnosis. Nothing was uploaded.'
            'The logs include the computer name and may include user names in file paths; review before sharing.'
            ''
            'Not collected:'
        ) + @(if ($skipped.Count) { $skipped | ForEach-Object { "  $_" } } else { '  (nothing)' })
        Set-Content -LiteralPath (Join-Path $stage 'README.txt') -Value $readme -Encoding UTF8

        $zip = Join-Path $Directory ($name + '.zip')
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
        Write-UFLog -Level Ok -Message ("Log bundle: {0} ({1:N1} MB)" -f $zip, ((Get-Item -LiteralPath $zip).Length / 1MB))
        $zip
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
