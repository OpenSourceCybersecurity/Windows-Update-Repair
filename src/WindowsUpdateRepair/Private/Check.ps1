# -Check: start from the updates this PC is missing, work out why each one is not installing, repair those
# causes, install the updates, and show what is left.
#   1. Ask the Windows Update Agent what is missing. If the search itself fails, that failure is the first cause.
#   2. Match each missing update to its install history: failing (with the error code and what it means),
#      downloaded and waiting, or not tried yet (and what is holding it: restart, pause, metered, policy).
#   3. Turn those causes into findings, so the usual planner picks the repairs.
#   4. After repairs, install and rescan, and report every update as installed, needs a restart, or still failing.

function ConvertTo-UFMissingUpdate {
    <#
    .SYNOPSIS
    Flattens a Windows Update Agent IUpdate into the fields -Check shows and matches on.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Update)
    $kbs = @($Update.KBArticleIDs | ForEach-Object { "KB$_" })
    $class = $null
    try { $class = @($Update.Categories | Where-Object { $_.Type -eq 'UpdateClassification' } | ForEach-Object { $_.Name })[0] } catch { Write-UFLog -Level Debug -Message "Categories unreadable: $_" }
    $released = $null
    try { $released = $Update.LastDeploymentChangeTime } catch { Write-UFLog -Level Debug -Message "Release date unreadable: $_" }
    [pscustomobject]@{
        Title          = [string] $Update.Title
        Kb             = $(if ($kbs) { $kbs[0] } else { $null })
        UpdateId       = [string] $Update.Identity.UpdateID
        Classification = $class
        Severity       = [string] $Update.MsrcSeverity
        SizeMB         = [math]::Round(([double] $Update.MaxDownloadSize) / 1MB, 1)
        Downloaded     = [bool] $Update.IsDownloaded
        Driver         = ([int] $Update.Type -eq 2)
        Released       = $released
    }
}

function Get-UFMissingUpdates {
    <#
    .SYNOPSIS
    Searches for updates that apply to this PC and are not installed (hidden ones excluded).
    #>
    [CmdletBinding()]
    param([switch] $IncludeDrivers, [switch] $WindowsUpdate)
    $criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
    if ($IncludeDrivers) { $criteria = 'IsInstalled=0 and IsHidden=0' }
    $scan = Invoke-UFUpdateScan -Criteria $criteria -WindowsUpdate:$WindowsUpdate
    if (-not $scan.Ok) { return [pscustomobject]@{ Ok = $false; Code = $scan.Code; Error = $scan.Error; Updates = @() } }
    $items = @(foreach ($u in $scan.Updates) { ConvertTo-UFMissingUpdate -Update $u })
    [pscustomobject]@{ Ok = $true; Code = $null; Error = $null; Updates = $items }
}

# What holds back an update that has not failed, most decisive first. The first matching finding is the reason.
$script:UFWaitReasons = @(
    @{ Pattern = '^OS-EOS$'; Text = 'This Windows version is out of support, so newer updates are not offered.' }
    @{ Pattern = '^REBOOT-PENDING'; Text = 'A restart is pending; updates that change system files wait for it.' }
    @{ Pattern = '^POLICY-PAUSED'; Text = 'Updates are paused.' }
    @{ Pattern = '^POLICY-AU-OFF'; Text = 'Automatic Updates is turned off by policy, so nothing installs on its own.' }
    @{ Pattern = '^NET-METERED$'; Text = 'The connection is metered, so downloads wait.' }
    @{ Pattern = '^DISK-CRITICAL'; Text = 'The system drive is almost full.' }
    @{ Pattern = '^SVC-'; Text = 'An update service is disabled or not running.' }
    @{ Pattern = '^TASKS-DISABLED'; Text = 'The scheduled tasks that start update scans and installs are turned off.' }
    @{ Pattern = '^(IFEO-HIJACK|FIREWALL-BLOCK|NET-DNS-BLOCKED|HOSTS-BLOCK)'; Text = 'Something is blocking Windows Update (see the findings).' }
)

function Resolve-UFMissingUpdateCause {
    <#
    .SYNOPSIS
    Explains, per missing update, why it is not installed: its failures and their meaning, or what holds it.
    Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Missing = @(),
        [AllowNull()] $History,
        [AllowEmptyCollection()] [object[]] $Findings = @()
    )
    $hist = @()
    if ($History -and $History.Items) { $hist = @($History.Items) }
    $ids = @($Findings | Where-Object { $_ -and $_.Severity -ne 'OK' } | ForEach-Object { $_.Id })
    $wait = $null
    foreach ($w in $script:UFWaitReasons) {
        if (@($ids | Where-Object { $_ -match $w.Pattern })) { $wait = $w.Text; break }
    }
    foreach ($m in @($Missing | Where-Object { $_ })) {
        $mine = @($hist | Where-Object { ($m.Kb -and $_.Kb -eq $m.Kb) -or (-not $m.Kb -and $_.Title -eq $m.Title) } | Sort-Object Date -Descending)
        $lastOk = $mine | Where-Object { $_.Result -eq 'Succeeded' -or $_.Result -eq 'SucceededWithErrors' } | Select-Object -First 1
        $fails = @($mine | Where-Object { $_.Result -eq 'Failed' -and (-not $lastOk -or $_.Date -gt $lastOk.Date) })
        $status = 'NotTried'; $why = ''; $repairs = @(); $code = $null; $name = $null
        if ($fails) {
            $status = 'Failing'
            $code = $fails[0].HResult
            $info = Get-UFErrorInfo -Code $code
            $name = $info.Name
            $why = '{0} {1}: {2}' -f $code, $info.Name, $(if ($info.Cause) { $info.Cause } else { $info.Meaning })
            $repairs = @($info.Repairs)
        } elseif ($m.Downloaded) {
            $status = 'Downloaded'
            $why = 'Downloaded and waiting to install.'
            if ($wait) { $why += ' ' + $wait }
        } else {
            $why = if ($wait) { $wait } else { 'Not installed yet; no failure recorded.' }
        }
        [pscustomobject]@{
            Title = $m.Title; Kb = $m.Kb; Classification = $m.Classification; SizeMB = $m.SizeMB
            Status = $status; Failures = $fails.Count; LastCode = $code; LastCodeName = $name
            LastFailed = $(if ($fails) { $fails[0].Date } else { $null }); Why = $why; Repairs = $repairs
        }
    }
}

function Get-UFCheckFindings {
    <#
    .SYNOPSIS
    Findings from the missing-update search: a failed search, and each missing update that keeps failing.
    Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Missing, [AllowEmptyCollection()] [object[]] $Causes = @())
    if (-not $Missing.Ok) {
        $info = Get-UFErrorInfo -Code $Missing.Code
        $rec = @($info.Repairs)
        if (-not $rec) { $rec = @('ResetComponents') }
        New-UFFinding -Id 'CHECK-SCAN-FAILED' -Severity Critical -Category 'Errors' `
            -Title ('Windows Update cannot search for updates: {0} {1}' -f $Missing.Code, $info.Name) `
            -Detail $(if ($info.Cause) { $info.Cause } else { $info.Meaning }) -Evidence @($Missing.Error) `
            -Recommends $rec -Advice @($info.Advice) -Reference $info.Reference
        return
    }
    foreach ($c in @($Causes | Where-Object { $_.Status -eq 'Failing' })) {
        $label = if ($c.Kb) { $c.Kb } else { $c.Title }
        $slug = $label -replace '\W', ''
        $slug = $slug.Substring(0, [math]::Min(40, $slug.Length))
        New-UFFinding -Id ('MISSING-' + $slug) -Severity Warning -Category 'Missing updates' `
            -Title ('{0} is missing and keeps failing ({1} time(s), last {2})' -f $label, $c.Failures, $c.LastCode) `
            -Detail $c.Why -Evidence @($c.Title) -Recommends @($c.Repairs)
    }
}

function Merge-UFCheckOutcome {
    <#
    .SYNOPSIS
    The end state of each update that was missing: installed, installed but needs a restart, still failing
    (with the new code and its meaning), or still waiting. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Before = @(),
        [AllowEmptyCollection()] [object[]] $Installs = @(),
        [AllowNull()] $After
    )
    $stillIds = @()
    if ($After -and $After.Ok) { $stillIds = @($After.Updates | ForEach-Object { if ($_.Kb) { $_.Kb } else { $_.Title } }) }
    foreach ($b in @($Before | Where-Object { $_ })) {
        $key = if ($b.Kb) { $b.Kb } else { $b.Title }
        $inst = $Installs | Where-Object { $_.Title -eq $b.Title } | Select-Object -First 1
        $outcome = 'StillMissing'; $why = $b.Why
        if ($inst -and $inst.Result -like 'Succeeded*') {
            $restart = $inst.PSObject.Properties['RebootRequired'] -and $inst.RebootRequired
            $outcome = if ($restart) { 'InstalledRestart' } else { 'Installed' }
            $why = if ($restart) { 'Installed; restart to finish.' } else { 'Installed.' }
        } elseif ($inst -and $inst.HResult -and $inst.HResult -ne '0x00000000') {
            $outcome = 'StillFailing'
            $info = Get-UFErrorInfo -Code $inst.HResult
            $why = '{0} {1}: {2}' -f $inst.HResult, $info.Name, $(if ($info.Cause) { $info.Cause } else { $info.Meaning })
        } elseif ($After -and $After.Ok -and $stillIds -notcontains $key) {
            $outcome = 'Installed'; $why = 'No longer missing.'
        }
        [pscustomobject]@{ Title = $b.Title; Kb = $b.Kb; Before = $b.Status; Outcome = $outcome; Why = $why }
    }
    # Updates the first search did not list: it failed (fixed by the repairs), or installing one update offered
    # the next. Report those too, so a fixed search does not look like an empty result.
    $beforeTitles = @($Before | Where-Object { $_ } | ForEach-Object Title)
    $beforeKeys = @($Before | Where-Object { $_ } | ForEach-Object { if ($_.Kb) { $_.Kb } else { $_.Title } })
    $seen = @()
    foreach ($inst in @($Installs | Where-Object { $_ -and $beforeTitles -notcontains $_.Title })) {
        $seen += $inst.Title
        $kb = if ([string] $inst.Title -match '\b(KB\d{6,8})\b') { $Matches[1].ToUpperInvariant() } else { $null }
        if ($inst.Result -like 'Succeeded*') {
            $restart = $inst.PSObject.Properties['RebootRequired'] -and $inst.RebootRequired
            $o = if ($restart) { 'InstalledRestart' } else { 'Installed' }
            $w = if ($restart) { 'Installed; restart to finish.' } else { 'Installed.' }
        } else {
            $o = 'StillFailing'
            $info = Get-UFErrorInfo -Code $inst.HResult
            $w = '{0} {1}: {2}' -f $inst.HResult, $info.Name, $(if ($info.Cause) { $info.Cause } else { $info.Meaning })
        }
        [pscustomobject]@{ Title = $inst.Title; Kb = $kb; Before = 'Unknown'; Outcome = $o; Why = $w }
    }
    if ($After -and $After.Ok) {
        foreach ($u in @($After.Updates | Where-Object { $_ })) {
            $key = if ($u.Kb) { $u.Kb } else { $u.Title }
            if ($beforeKeys -contains $key -or $seen -contains $u.Title) { continue }
            [pscustomobject]@{ Title = $u.Title; Kb = $u.Kb; Before = 'Unknown'; Outcome = 'StillMissing'
                Why = 'Listed only after the repairs or installs; run -Check again to install it.' }
        }
    }
}

function Write-UFMissingUpdates {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Causes = @(), [Parameter(Mandatory)] $Missing)
    Write-Host ''
    if (-not $Missing.Ok) {
        Write-Host ('  Windows Update cannot search for updates ({0}). Fixing that comes first.' -f $Missing.Code) -ForegroundColor Red
        Write-Host ''
        return
    }
    if (-not $Causes) {
        Write-Host '  No updates are missing.' -ForegroundColor Green
        Write-Host ''
        return
    }
    Write-Host ('  Missing updates ({0}):' -f @($Causes).Count) -ForegroundColor White
    foreach ($c in $Causes) {
        $color = switch ($c.Status) { 'Failing' { 'Red' } 'Downloaded' { 'Cyan' } default { 'Yellow' } }
        $label = if ($c.Kb) { $c.Kb } else { '-' }
        Write-Host ('   {0,-10} {1}' -f $label, $c.Title) -ForegroundColor $color
        Write-Host ('              {0}' -f $c.Why) -ForegroundColor Gray
    }
    Write-Host ''
}

function Join-UFFindings {
    <#
    .SYNOPSIS
    Adds findings to a list and keeps it worst first, the order Invoke-UFAnalysis returns. Pure.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Findings = @(), [AllowEmptyCollection()] [object[]] $Extra = @())
    $rank = @{ Critical = 0; Warning = 1; Info = 2; OK = 3 }
    @(@($Findings) + @($Extra) | Where-Object { $_ } | Sort-Object @{ Expression = { $rank[$_.Severity] } }, Category)
}

function Get-UFCheckNextSteps {
    <#
    .SYNOPSIS
    What to try next for updates that are still not installed after -Check. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Outcome = @(), [string] $Level = 'Standard')
    $left = @($Outcome | Where-Object { $_.Outcome -eq 'StillFailing' -or $_.Outcome -eq 'StillMissing' })
    if (-not $left) { return @() }
    $steps = @()
    $cus = @($left | Where-Object { $_.Kb -and (Test-UFOsCumulativeTitle -Title $_.Title) })
    foreach ($c in $cus) { $steps += ('Install {0} straight from the Microsoft Update Catalog: .\WindowsUpdateRepair.ps1 -Fix -CatalogKB {0}' -f $c.Kb) }
    $drivers = @($left | Where-Object { $_.Title -match '(?i)driver|firmware|\b(Intel|AMD|NVIDIA|Realtek|Lenovo|Dell|HP|Synaptics|Qualcomm)\b' -and $_.Kb -notin $cus.Kb })
    foreach ($d in $drivers) { $steps += ('If "{0}" keeps failing, hide it so the rest can install: .\WindowsUpdateRepair.ps1 -Fix -HideKB {1}' -f $d.Title, $(if ($d.Kb) { $d.Kb } else { '<KB>' })) }
    if ($Level -ne 'Deep') { $steps += 'Run the deeper repairs too: .\WindowsUpdateRepair.ps1 -Check -Level Deep' }
    $steps += 'Collect the logs for support: .\WindowsUpdateRepair.ps1 -CollectLogs'
    $steps
}
