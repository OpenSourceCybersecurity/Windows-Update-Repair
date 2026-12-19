# Analyzers turn facts into findings. They are pure functions: no system access, so they're unit-tested on any OS.

function Test-UFServiceFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Services)
    if (-not $Services) { return }
    $bad = @()
    foreach ($s in $Services) {
        if (-not $s.Exists) {
            if ($s.Required) {
                $bad += $s
                New-UFFinding -Id ("SVC-MISSING-{0}" -f $s.Name) -Severity Critical -Category 'Services' `
                    -Title ("{0} service is missing" -f $s.Display) `
                    -Detail ("The {0} ({1}) service is not registered. Windows Update cannot work without it." -f $s.Display, $s.Name) `
                    -Recommends @('DismRestore', 'Sfc') `
                    -Advice @('If repair does not restore it, an in-place upgrade (run setup.exe from matching media, keep files and apps) re-registers all services.')
            }
            continue
        }
        if ($s.StartMode -eq 'Disabled') {
            # Unmanaged optional services (Medic) can't be changed by this tool and updates work without them.
            $sev = 'Info'
            if ($s.Managed) { $sev = 'Warning' }
            if ($s.Required) { $sev = 'Critical' }
            $rec = @()
            $adv = @()
            if ($s.Managed) { $rec = @('Services') } else { $adv = @('This service is protected by Windows. Re-enable it by removing the tool or policy that disabled it.') }
            New-UFFinding -Id ("SVC-DISABLED-{0}" -f $s.Name) -Severity $sev -Category 'Services' `
                -Title ("{0} service is disabled" -f $s.Display) `
                -Detail ("{0} ({1}) is set to Disabled. Expected: {2}." -f $s.Display, $s.Name, ($s.Expected -join ' or ')) `
                -Evidence @("StartMode=Disabled", "State=$($s.State)") -Recommends $rec -Advice $adv `
                -Reference 'https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/additional-resources-for-windows-update'
            $bad += $s
        } elseif ($s.Expected -notcontains $s.StartMode) {
            New-UFFinding -Id ("SVC-STARTMODE-{0}" -f $s.Name) -Severity Info -Category 'Services' `
                -Title ("{0} has an unusual start mode" -f $s.Display) `
                -Detail ("Start mode is {0}; expected {1}." -f $s.StartMode, ($s.Expected -join ' or ')) `
                -Recommends @(if ($s.Managed) { 'Services' })
        }
        if ($s.Name -eq 'CryptSvc' -and $s.State -ne 'Running' -and $s.StartMode -ne 'Disabled') {
            New-UFFinding -Id 'SVC-CRYPTSVC-STOPPED' -Severity Warning -Category 'Services' `
                -Title 'Cryptographic Services is not running' `
                -Detail 'Update signature checks need Cryptographic Services running.' -Recommends @('Services')
        }
    }
    if (-not $bad) {
        New-UFFinding -Id 'SVC-OK' -Severity OK -Category 'Services' -Title 'Update services are configured correctly'
    }
}

function Test-UFRebootFacts {
    [CmdletBinding()]
    param([AllowNull()] $Reboot, [AllowNull()] $Os)
    if ($Reboot -and $Reboot.Pending) {
        New-UFFinding -Id 'REBOOT-PENDING' -Severity Warning -Category 'Reboot' `
            -Title 'A restart is pending' `
            -Detail 'Windows has servicing work waiting for a restart. Many update errors clear after it. Restart before running deeper repairs.' `
            -Evidence $Reboot.Reasons -Advice @('Restart the computer, then run this tool again.')
    }
    if ($Os -and $Os.UptimeDays -ge 30) {
        New-UFFinding -Id 'UPTIME-LONG' -Severity Info -Category 'Reboot' `
            -Title ("The computer has been up for {0} days" -f $Os.UptimeDays) `
            -Detail 'Long uptimes leave half-finished servicing work and locked files behind.' `
            -Advice @('Restart before troubleshooting further.')
    }
}

function Test-UFDiskFacts {
    [CmdletBinding()]
    param([AllowNull()] $Disk)
    if (-not $Disk -or $null -eq $Disk.FreeBytes) { return }
    $free = [int64] $Disk.FreeBytes
    $ev = @(("Free on {0}: {1}" -f $Disk.Drive, (Format-UFBytes $free)))
    if ($Disk.DownloadCache) { $ev += ("Update download cache: {0}" -f (Format-UFBytes $Disk.DownloadCache)) }
    if ($free -lt 5GB) {
        New-UFFinding -Id 'DISK-CRITICAL' -Severity Critical -Category 'Disk' -Title 'The system drive is almost full' `
            -Detail 'Cumulative updates need about 10 GB free to stage and install.' -Evidence $ev -Recommends @('FreeSpace', 'ComponentCleanup') `
            -Advice @('Run Disk Cleanup (cleanmgr /sageset) or move user data off the system drive.')
    } elseif ($free -lt 10GB) {
        New-UFFinding -Id 'DISK-LOW' -Severity Warning -Category 'Disk' -Title 'The system drive is low on space' `
            -Detail 'Quality updates need about 10 GB free; feature updates need about 20 GB.' -Evidence $ev -Recommends @('FreeSpace')
    } else {
        New-UFFinding -Id 'DISK-OK' -Severity OK -Category 'Disk' -Title ("{0} free on {1}" -f (Format-UFBytes $free), $Disk.Drive)
    }
    if ($Disk.DataStoreBytes -and $Disk.DataStoreBytes -gt 1GB) {
        New-UFFinding -Id 'DATASTORE-LARGE' -Severity Warning -Category 'Cache' -Title 'The Windows Update datastore is unusually large' `
            -Detail ("DataStore.edb is {0}. A bloated datastore slows scans and causes timeouts." -f (Format-UFBytes $Disk.DataStoreBytes)) `
            -Recommends @('ResetComponents')
    }
}

function Get-UFObservedErrors {
    <#
    .SYNOPSIS
    Collects recent failure codes from update history and event logs, counted and newest first.
    #>
    [CmdletBinding()]
    param([AllowNull()] $History, [AllowNull()] [object[]] $Events, [int] $Days = 30)
    $since = (Get-Date).AddDays(-$Days)
    $raw = New-Object System.Collections.ArrayList
    if ($History -and $History.Items) {
        foreach ($h in $History.Items) {
            if (($h.Result -eq 'Failed' -or $h.Result -eq 'Aborted' -or $h.Result -eq 'SucceededWithErrors') -and $h.HResult -and $h.HResult -ne '0x00000000') {
                if ($h.Date -and ([datetime] $h.Date) -lt $since) { continue }
                [void] $raw.Add([pscustomobject]@{ Code = $h.HResult; Time = $h.Date; Source = 'History'; Title = $h.Title })
            }
        }
    }
    foreach ($e in @($Events)) {
        if ($e -and $e.Code -and $e.Code -ne '0x00000000') {
            [void] $raw.Add([pscustomobject]@{ Code = $e.Code; Time = $e.Time; Source = $e.Log; Title = $e.Message })
        }
    }
    $raw | Group-Object Code | ForEach-Object {
        $latest = $_.Group | Sort-Object Time -Descending | Select-Object -First 1
        [pscustomobject]@{
            Code   = $_.Name
            Count  = $_.Count
            Last   = $latest.Time
            Titles = @($_.Group | ForEach-Object { $_.Title } | Where-Object { $_ } | Select-Object -Unique -First 3)
        }
    } | Sort-Object @{ Expression = 'Last'; Descending = $true }, @{ Expression = 'Count'; Descending = $true }
}

function Test-UFErrorFacts {
    [CmdletBinding()]
    param([AllowNull()] $History, [AllowNull()] [object[]] $Events, [AllowNull()] $Recovery, [int] $Days = 30)
    $observed = @(Get-UFObservedErrors -History $History -Events $Events -Days $Days)
    if (-not $observed) {
        if ($History -and $History.Available) {
            New-UFFinding -Id 'ERR-NONE' -Severity OK -Category 'Errors' -Title ("No update failures in the last {0} days" -f $Days)
        }
        return
    }
    foreach ($o in $observed) {
        $info = Get-UFErrorInfo -Code $o.Code
        $sev = 'Critical'
        if ($info.Category -eq 'Reboot' -or $info.Category -eq 'Driver') { $sev = 'Warning' }
        if ($o.Code -eq '0x80070BC2') { $sev = 'Info' }
        $advice = @($info.Advice)
        if ($o.Code -eq '0x80070643' -and ($o.Titles -match 'Recovery Environment|KB5034441|KB5034440|KB5034439|KB5034957')) {
            $advice = @('This is the known WinRE partition-size failure. Resize the recovery partition by about 250 MB (KB5028997), or hide the update if WinRE is not used.') + $advice
            if ($Recovery -and $Recovery.Enabled -eq $false) { $advice += 'WinRE is currently disabled on this machine.' }
        }
        $ev = @(("Seen {0} time(s), last {1}" -f $o.Count, $o.Last))
        $ev += @($o.Titles | ForEach-Object { "Seen in: $_" })
        New-UFFinding -Id ("ERR-{0}" -f $o.Code) -Severity $sev -Category 'Errors' `
            -Title ("{0} {1}: {2}" -f $o.Code, $info.Name, $info.Meaning) `
            -Detail $info.Cause -Evidence $ev -Recommends $info.Repairs -Advice $advice -Reference $info.Reference
    }
}

function Test-UFPolicyFacts {
    [CmdletBinding()]
    param([AllowNull()] $Policy)
    if (-not $Policy) { return }
    if ($Policy.UsesWsus) {
        New-UFFinding -Id 'POLICY-WSUS' -Severity Info -Category 'Policy' -Title ("Managed by WSUS: {0}" -f $Policy.WUServer) `
            -Detail 'Updates come from the WSUS server. They must be approved there before this machine can install them.'
        if ($Policy.DoNotConnectToWU -eq 1 -and -not $Policy.RepairContentServerSource) {
            New-UFFinding -Id 'POLICY-NO-REPAIR-SOURCE' -Severity Info -Category 'Policy' `
                -Title 'DISM cannot download repair files from Microsoft' `
                -Detail 'This WSUS client is blocked from Windows Update, so component store repair needs a local source.' `
                -Advice @('Run with -Source pointing at install.wim from matching media, or enable the Group Policy "Specify settings for optional component installation and component repair" with "Download repair content directly from Windows Update".')
        }
    }
    if ($Policy.NoAutoUpdate -eq 1) {
        New-UFFinding -Id 'POLICY-AU-OFF' -Severity Warning -Category 'Policy' -Title 'Automatic Updates is turned off by policy' `
            -Detail 'NoAutoUpdate=1. Updates only install when someone starts them.'
    }
    if ($Policy.DisableWUAccess -eq 1 -or $Policy.SetDisableUXWUAccess -eq 1) {
        New-UFFinding -Id 'POLICY-UX-BLOCKED' -Severity Info -Category 'Policy' -Title 'Users are blocked from Windows Update by policy' `
            -Detail 'DisableWindowsUpdateAccess or SetDisableUXWUAccess is set.'
    }
    if ($Policy.UseWUServer -eq 1 -and -not $Policy.WUServer) {
        New-UFFinding -Id 'POLICY-WSUS-BROKEN' -Severity Critical -Category 'Policy' -Title 'WSUS is enabled but no server is set' `
            -Detail 'UseWUServer=1 with no WUServer value. Scans will fail.' -Recommends @('PolicyReset') `
            -Advice @('Fix the Group Policy object that sets "Specify intranet Microsoft update service location".')
    }
    if ($Policy.PauseUpdatesExpiry) {
        $until = $null
        try { $until = [datetime]::Parse($Policy.PauseUpdatesExpiry, [Globalization.CultureInfo]::InvariantCulture) } catch { Write-Verbose 'Pause date not parseable.' }
        if ($until -and $until -gt (Get-Date)) {
            New-UFFinding -Id 'POLICY-PAUSED' -Severity Warning -Category 'Policy' -Title ("Updates are paused until {0:yyyy-MM-dd}" -f $until) `
                -Detail 'Someone paused updates in Settings.' -Advice @('Resume updates in Settings > Windows Update.')
        }
    }
}

function Test-UFNetworkFacts {
    [CmdletBinding()]
    param([AllowNull()] $Network)
    if (-not $Network) { return }
    $failed = @($Network.Endpoints | Where-Object { -not $_.Tcp })
    foreach ($f in $failed) {
        $sev = 'Warning'
        if ($f.Purpose -eq 'WSUS server') { $sev = 'Critical' }
        New-UFFinding -Id ("NET-{0}" -f $f.Host) -Severity $sev -Category 'Network' `
            -Title ("Cannot reach {0} ({1})" -f $f.Host, $f.Purpose) -Detail ("Port {0}: {1}" -f $f.Port, $f.Error) `
            -Evidence @($f.Addresses) -Recommends @(if ($Network.WinHttpProxy -and -not $Network.WinHttpProxy.Direct) { 'WinHttpProxy' }) `
            -Advice @('Allow this host through the firewall and proxy. See the Windows Update endpoint list.') `
            -Reference 'https://learn.microsoft.com/windows/privacy/manage-windows-11-endpoints'
    }
    if ($Network.Endpoints -and -not $failed) {
        New-UFFinding -Id 'NET-OK' -Severity OK -Category 'Network' -Title 'Update servers are reachable'
    }
    if ($Network.WinHttpProxy -and -not $Network.WinHttpProxy.Direct) {
        $sev = 'Info'
        if ($failed) { $sev = 'Warning' }
        New-UFFinding -Id 'NET-WINHTTP-PROXY' -Severity $sev -Category 'Network' -Title ("A machine-wide WinHTTP proxy is set: {0}" -f $Network.WinHttpProxy.Server) `
            -Detail 'Windows Update uses the WinHTTP proxy. A stale or wrong one breaks scans and downloads.' `
            -Evidence @("Bypass: $($Network.WinHttpProxy.Bypass)") -Recommends @(if ($failed) { 'WinHttpProxy' })
    }
}

function Test-UFTimeFacts {
    [CmdletBinding()]
    param([AllowNull()] $Time)
    if (-not $Time -or $null -eq $Time.SkewSeconds) { return }
    $abs = [math]::Abs([double] $Time.SkewSeconds)
    if ($abs -ge 300) {
        New-UFFinding -Id 'TIME-SKEW' -Severity Critical -Category 'Time' -Title ("The clock is off by {0:N0} minutes" -f ($abs / 60)) `
            -Detail 'TLS and update signature checks fail when the clock is more than a few minutes off.' `
            -Evidence @("Time source: $($Time.TimeSource)") -Recommends @('TimeSync')
    } elseif ($abs -ge 60) {
        New-UFFinding -Id 'TIME-DRIFT' -Severity Info -Category 'Time' -Title ("The clock is off by {0:N0} seconds" -f $abs) -Recommends @('TimeSync')
    }
}

function Test-UFStoreFacts {
    [CmdletBinding()]
    param([AllowNull()] $Store, [AllowNull()] $Reboot)
    if (-not $Store) { return }
    switch ($Store.DismHealth) {
        'Healthy' { New-UFFinding -Id 'STORE-OK' -Severity OK -Category 'ComponentStore' -Title 'Component store has no corruption flagged' }
        'Repairable' {
            New-UFFinding -Id 'STORE-CORRUPT' -Severity Critical -Category 'ComponentStore' -Title 'The component store is corrupt (repairable)' `
                -Detail 'DISM reports corruption in WinSxS. Updates fail until it is repaired.' -Recommends @('DismRestore', 'Sfc') -Reference $script:UFRefDism
        }
        'NotRepairable' {
            New-UFFinding -Id 'STORE-UNREPAIRABLE' -Severity Critical -Category 'ComponentStore' -Title 'The component store is corrupt and DISM says it cannot be repaired online' `
                -Detail 'Try a repair with a matching local source. If that fails, an in-place upgrade is the reliable fix.' -Recommends @('DismRestore') `
                -Advice @('Mount a Windows ISO of the same build and edition and run with -Source <drive>:\sources\install.wim:<index>.', 'Last resort: in-place upgrade with setup.exe from matching media, keeping files and apps.')
        }
        'Error' {
            New-UFFinding -Id 'STORE-DISM-ERROR' -Severity Warning -Category 'ComponentStore' -Title ("DISM health check failed to run ({0})" -f $Store.DismExit) `
                -Detail 'DISM itself failed, which usually points at servicing stack trouble.' -Recommends @('DismRestore') `
                -Advice @(if ($Reboot -and $Reboot.Pending) { 'A restart is pending; DISM often fails until it is done.' })
        }
    }
    if ($Store.CbsMarkers -and $Store.CbsMarkers.Count -gt 0 -and $Store.DismHealth -ne 'Repairable' -and $Store.DismHealth -ne 'NotRepairable') {
        New-UFFinding -Id 'STORE-CBS-MARKERS' -Severity Warning -Category 'ComponentStore' -Title 'CBS.log mentions corruption' `
            -Detail 'Recent servicing log entries report corrupt or missing payloads.' -Evidence ($Store.CbsMarkers | Select-Object -First 5) -Recommends @('DismRestore', 'Sfc')
    }
}

function Test-UFSecurityFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Products)
    $third = @($Products | Where-Object { $_ -and $_ -notmatch '(?i)Windows Defender|Microsoft Defender' })
    if ($third) {
        New-UFFinding -Id 'AV-THIRDPARTY' -Severity Info -Category 'Interference' -Title ("Third-party security software: {0}" -f ($third -join ', ')) `
            -Detail 'Security software is a common cause of access denied and file locked errors during updates.' `
            -Advice @('If updates keep failing with 0x80070005 or 0x80070020, pause it or test in a clean boot.')
    }
}

function Test-UFOsFacts {
    [CmdletBinding()]
    param([AllowNull()] $Os)
    if (-not $Os) { return }
    if (-not $Os.IsAdmin) {
        New-UFFinding -Id 'NOT-ADMIN' -Severity Warning -Category 'Tool' -Title 'Not running as administrator' `
            -Detail 'Some checks were limited and no repairs can run. Start PowerShell with "Run as administrator".'
    }
}

function Invoke-UFAnalysis {
    <#
    .SYNOPSIS
    Runs every analyzer over a facts object and returns the findings, worst first.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Facts, [int] $Days = 30)
    $all = @()
    $all += @(Test-UFOsFacts -Os $Facts.Os)
    $all += @(Test-UFServiceFacts -Services $Facts.Services)
    $all += @(Test-UFRebootFacts -Reboot $Facts.Reboot -Os $Facts.Os)
    $all += @(Test-UFDiskFacts -Disk $Facts.Disk)
    $all += @(Test-UFErrorFacts -History $Facts.History -Events $Facts.Events -Recovery $Facts.Recovery -Days $Days)
    $all += @(Test-UFStoreFacts -Store $Facts.Store -Reboot $Facts.Reboot)
    $all += @(Test-UFPolicyFacts -Policy $Facts.Policy)
    $all += @(Test-UFTimeFacts -Time $Facts.Time)
    if ($Facts.PSObject.Properties['Network']) { $all += @(Test-UFNetworkFacts -Network $Facts.Network) }
    $all += @(Test-UFSecurityFacts -Products $Facts.Security)
    foreach ($e in @($Facts.ProbeErrors)) {
        if ($e) { $all += New-UFFinding -Id ('PROBE-' + ($e -split ':')[0]) -Severity Info -Category 'Tool' -Title ("Check could not run: {0}" -f $e) }
    }
    $rank = @{ Critical = 0; Warning = 1; Info = 2; OK = 3 }
    @($all | Where-Object { $_ } | Sort-Object @{ Expression = { $rank[$_.Severity] } }, Category)
}

function Get-UFVerdict {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Findings = @())
    $crit = @($Findings | Where-Object { $_.Severity -eq 'Critical' }).Count
    $warn = @($Findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    if ($crit -gt 0) { return 'Broken' }
    if ($warn -gt 0) { return 'Degraded' }
    return 'Healthy'
}
