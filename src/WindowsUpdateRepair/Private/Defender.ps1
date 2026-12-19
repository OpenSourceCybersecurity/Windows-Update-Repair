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
        Description = 'Clears Defender''s cached dynamic signatures and updates security intelligence through Defender''s own client (MpCmdRun), falling back to the Microsoft Malware Protection Center download and then Microsoft Update, and waits for an update that is already running. Fixes KB2267602 and platform updates failing in Windows Update.' }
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
    $state = @{ Error = $null; Note = $null }
    Invoke-UFStep -Description 'update Defender security intelligence (MpCmdRun -SignatureUpdate, then -MMPC, then Microsoft Update)' -Action {
        $attempts = @(
            @{ Name = 'the configured source'; Args = @('-SignatureUpdate') }
            @{ Name = 'the Microsoft Malware Protection Center'; Args = @('-SignatureUpdate', '-MMPC') }
            @{ Name = 'Microsoft Update'; Cmdlet = $true }
        )
        foreach ($a in $attempts) {
            if ($a.Cmdlet) {
                if (-not (Get-Command -Name Update-MpSignature -ErrorAction SilentlyContinue)) { continue }
                try { Update-MpSignature -UpdateSource MicrosoftUpdateServer -ErrorAction Stop; $state.Error = $null; return }
                catch {
                    $code = Get-UFMpUpdateCode -Text $_.Exception.Message
                    $hr = '0x{0:X8}' -f [int] $_.Exception.HResult
                    # Generic .NET and CIM wrapper codes say nothing; keep only update, Win32 and Defender codes.
                    if (-not $code -and $hr -match '^0x80(07|24|50|51)') { $code = $hr }
                    $state.Error = [pscustomobject]@{ Source = $a.Name; Code = $code; Text = $_.Exception.Message.Trim() }
                }
            } else {
                $r = Invoke-UFNative -FilePath $exe -ArgumentList $a.Args -TimeoutSec 900
                if ($r.ExitCode -eq 0) { $state.Error = $null; return }
                $code = Get-UFMpUpdateCode -Text ($r.Output + ' ' + $r.Error)
                $state.Error = [pscustomobject]@{ Source = $a.Name; Code = $code; Text = ('MpCmdRun exit {0}' -f $r.ExitHex) }
            }
            # Defender (or Windows Update) may be updating at the same moment; then the update lands anyway.
            if (Test-UFDefenderSignatureNewer -Before $before) { $state.Note = 'An update that was already running finished.'; $state.Error = $null; return }
            Write-UFLog -Level Warn -Message ("Signature update through {0} failed ({1}{2})." -f $a.Name, $state.Error.Text, $(if ($state.Error.Code) { ', ' + $state.Error.Code } else { '' }))
            if ($state.Error.Code -eq '0x80070652') {
                Write-UFLog -Level Info -Message 'Another update is installing; waiting up to 3 minutes for it.'
                for ($w = 0; $w -lt 18; $w++) {
                    Start-Sleep -Seconds 10
                    if (Test-UFDefenderSignatureNewer -Before $before) { $state.Note = 'The update that was already running finished.'; $state.Error = $null; return }
                }
            }
        }
    }
    if ($state.Error) {
        $e = $state.Error
        $why = 'Check the network and proxy, then run the update scan again.'
        if ($e.Code) {
            $info = Get-UFErrorInfo -Code $e.Code
            $why = '{0} {1}: {2}' -f $e.Code, $info.Name, $(if ($info.Cause) { $info.Cause } else { $info.Meaning })
        }
        throw ("Defender could not update its security intelligence through any source (last: {0}, {1}). {2}" -f $e.Source, $e.Text, $why)
    }
    if ($script:UFDryRun) { return 'Would clear the cached signatures and update Defender.' }
    $after = $null
    try { $after = (Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion } catch { Write-UFLog -Level Debug -Message "Defender status unavailable: $_" }
    $note = if ($state.Note) { ' ' + $state.Note } else { '' }
    if ($before -and $after) { return ('Defender security intelligence updated: {0} -> {1}.{2}' -f $before, $after, $note) }
    'Defender security intelligence updated.' + $note
}

function Get-UFMpUpdateCode {
    <#
    .SYNOPSIS
    The HRESULT in MpCmdRun or Update-MpSignature output ("Signature update failed with hr: 0x80070652"). MpCmdRun's
    own exit code is only 2 for any failure. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if (-not $Text) { return $null }
    if ($Text -match '(?i)\bhr\s*[:=]\s*(0x[0-9a-f]{8})') { return $Matches[1].ToUpperInvariant() -replace '^0X', '0x' }
    if ($Text -match '(?i)\b(0x80[0-9a-f]{6})\b') { return $Matches[1].ToUpperInvariant() -replace '^0X', '0x' }
    # Some messages carry the HRESULT as a signed number (-2147023278 is 0x80070652).
    if ($Text -match '(?<![0-9])(-214\d{7})(?![0-9])') { return ('0x{0:X8}' -f [int] $Matches[1]) }
    $null
}

function Test-UFDefenderSignatureNewer {
    [CmdletBinding()]
    param([AllowNull()] [string] $Before)
    if (-not $Before -or -not (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return $false }
    try {
        $now = (Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureVersion
        return [bool] ($now -and ([version] $now -gt [version] $Before))
    } catch { return $false }
}
