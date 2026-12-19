# Microsoft Defender Antivirus updates that fail through Windows Update.
# "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602" and the antimalware platform
# update (KB4052623) are among the most reported Windows Update failures (0x80070643, 0x80240022,
# 0x80070652, 0x8024402C). They are not serviced by CBS, so DISM and SFC do not help. The documented fix is to
# clear the cached dynamic signatures and update through Defender's own client, which also re-registers it.
# Loaded after AdvancedRepairs.ps1, which defines the catalog this file appends to.

$script:UFDefenderTitlePattern = '(?i)Security Intelligence Update for Microsoft Defender|Microsoft Defender Antivirus antimalware platform|Definition Update for Microsoft Defender|KB2267602|KB4052623|KB915597'

function Get-UFDefenderUpdateFailures {
    <#
    .SYNOPSIS
    Defender updates that failed in the last few days with no successful Defender update since. Pure, so it
    is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] $History, [int] $Days = 30, [datetime] $Now = (Get-Date))
    if (-not $History -or -not $History.Items) { return @() }
    $items = @($History.Items | Where-Object { $_.Title -match $script:UFDefenderTitlePattern -and $_.Date })
    $since = $Now.AddDays(-$Days)
    $fails = @($items | Where-Object { $_.Result -eq 'Failed' -and $_.Date -ge $since } | Sort-Object Date -Descending)
    if (-not $fails) { return @() }
    $okLater = @($items | Where-Object { ($_.Result -eq 'Succeeded' -or $_.Result -eq 'SucceededWithErrors') -and $_.Date -gt $fails[0].Date })
    if ($okLater) { return @() }
    $fails
}

function Test-UFDefenderFacts {
    [CmdletBinding()]
    param([AllowNull()] $History, [int] $Days = 30)
    $fails = @(Get-UFDefenderUpdateFailures -History $History -Days $Days)
    if (-not $fails) { return }
    $codes = @($fails | ForEach-Object { $_.HResult } | Where-Object { $_ } | Select-Object -Unique)
    New-UFFinding -Id 'DEFENDER-UPDATE' -Severity Warning -Category 'Errors' -Title 'Microsoft Defender updates keep failing' `
        -Detail ('{0} Defender update(s) failed in the last {1} days ({2}). These are not repaired by DISM or SFC; Defender has to update itself.' -f $fails.Count, $Days, $(if ($codes) { $codes -join ', ' } else { 'no code' })) `
        -Evidence @($fails | Select-Object -First 5 | ForEach-Object { '{0:yyyy-MM-dd} {1} {2}' -f $_.Date, $_.HResult, $_.Title }) `
        -Recommends @('DefenderUpdate') `
        -Advice @('If another antivirus is installed and active, Defender updates may be skipped or fail by design; update that product instead.')
}

function Get-UFMpCmdRun {
    <#
    .SYNOPSIS
    The newest Defender command-line client: the platform folder copy, else the one in Program Files.
    #>
    [CmdletBinding()]
    param()
    $platform = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
    if (Test-Path -LiteralPath $platform) {
        $newest = Get-ChildItem -LiteralPath $platform -Directory -ErrorAction SilentlyContinue |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'MpCmdRun.exe') } |
            Sort-Object { try { [version] ($_.Name -replace '-.*$', '') } catch { [version] '0.0' } } -Descending |
            Select-Object -First 1
        if ($newest) { return (Join-Path $newest.FullName 'MpCmdRun.exe') }
    }
    $pf = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path -LiteralPath $pf) { return $pf }
    $null
}

$script:UFRepairCatalog += @(
    [pscustomobject]@{ Id = 'DefenderUpdate'; Order = 36; Level = 'Safe'; Manual = $false; Reversible = $false; Reboot = $false; Minutes = 3
        Name = 'Repair Microsoft Defender updates'
        Description = 'Clears Defender''s cached dynamic signatures and updates security intelligence through Defender''s own client (MpCmdRun), falling back to the Microsoft Malware Protection Center download. Fixes KB2267602 and platform updates failing in Windows Update.' }
)

function Repair-UFDefenderUpdate {
    [CmdletBinding()]
    param([hashtable] $Context)
    $exe = Get-UFMpCmdRun
    if (-not $exe) { return 'Microsoft Defender is not installed here; nothing to do.' }
    $svc = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') {
        return ('The Microsoft Defender Antivirus service is not running here ({0}); another antivirus or a policy turned it off, so its updates do not apply.' -f $(if ($svc) { $svc.Status } else { 'not installed' }))
    }
    $before = $null; $mode = $null
    if (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            $before = $st.AntivirusSignatureVersion
            $mode = [string] $st.AMRunningMode
        } catch { Write-UFLog -Level Debug -Message "Defender status unavailable: $_" }
    }
    if ($mode -match '(?i)not running|sxs passive') {
        return ('Defender is not the active antivirus here (mode: {0}); its updates are handled by the active product.' -f $mode)
    }
    Invoke-UFStep -Description 'clear Defender''s cached dynamic signatures (MpCmdRun -RemoveDefinitions -DynamicSignatures)' -Action {
        $r = Invoke-UFNative -FilePath $exe -ArgumentList @('-RemoveDefinitions', '-DynamicSignatures') -TimeoutSec 300
        Write-UFLog -Level Debug -Message ("RemoveDefinitions exit {0}" -f $r.ExitCode)
    }
    Invoke-UFStep -Description 'update Defender security intelligence (MpCmdRun -SignatureUpdate, then -MMPC if needed)' -Action {
        $r = Invoke-UFNative -FilePath $exe -ArgumentList @('-SignatureUpdate') -TimeoutSec 900
        if ($r.ExitCode -ne 0) {
            Write-UFLog -Level Warn -Message ("Signature update through the configured source failed ({0}); trying the Microsoft Malware Protection Center." -f $r.ExitHex)
            $r = Invoke-UFNative -FilePath $exe -ArgumentList @('-SignatureUpdate', '-MMPC') -TimeoutSec 900
        }
        if ($r.ExitCode -ne 0) { throw ("Defender could not update its security intelligence (exit {0}). Check the network and proxy, then run the update scan again." -f $r.ExitHex) }
    }
    if ($script:UFDryRun) { return 'Would clear the cached signatures and update Defender.' }
    $after = $null
    try { $after = (Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion } catch { Write-UFLog -Level Debug -Message "Defender status unavailable: $_" }
    if ($before -and $after) { return ('Defender security intelligence updated: {0} -> {1}.' -f $before, $after) }
    'Defender security intelligence updated.'
}
