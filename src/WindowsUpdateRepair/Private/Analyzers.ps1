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
    if ($Policy.PSObject.Properties['WsusBypassPending'] -and $Policy.WsusBypassPending) {
        New-UFFinding -Id 'POLICY-WSUS-BYPASSED' -Severity Warning -Category 'Policy' -Title 'WSUS is still bypassed by an interrupted run of this tool' `
            -Detail 'A run with -BypassWsus did not finish, so this machine gets updates from Microsoft instead of its WSUS server.' `
            -Advice @('Run the tool with -Fix, -Check, -Install or -Undo: each one switches WSUS back first. Or run gpupdate /force.')
    }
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
    if ($Policy.DoNotConnectToWU -eq 1 -and -not $Policy.UsesWsus) {
        # Microsoft: this policy only applies when an intranet update service (WSUS) is configured, so on its own it
        # blocks nothing (confirmed on a real Server 2025 runner, where scans work with it set). It bites the moment
        # WSUS is set, by cutting off DISM's and the Store's internet fallback.
        New-UFFinding -Id 'POLICY-DNC-NO-WSUS' -Severity Info -Category 'Policy' -Title '"Do not connect to any Windows Update Internet locations" is set without WSUS' `
            -Detail 'DoNotConnectToWindowsUpdateInternetLocations=1 has no effect until a WSUS server is configured; then it also stops DISM and the Store from using Windows Update.' `
            -Advice @('Nothing to do now. If you later point this machine at WSUS, expect DISM repairs to need -Source or the "Specify settings for optional component installation and component repair" policy.')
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
    # A DNS filter (Pi-hole, AdGuard, a router or a security product) or the hosts file answering 0.0.0.0 or loopback.
    $sinkholed = @($Network.Endpoints | Where-Object { $_.Addresses -and -not @($_.Addresses | Where-Object { $_ -notmatch '^(0\.0\.0\.0|127\.|::1?$|0:0:0:0:0:0:0:[01]$)' }) })
    if ($sinkholed) {
        New-UFFinding -Id 'NET-DNS-BLOCKED' -Severity Critical -Category 'Network' -Title 'Update servers resolve to a blocked address' `
            -Detail 'Name lookups for Microsoft update servers return 0.0.0.0 or a loopback address, which is how DNS filters and hosts-file blockers stop Windows Update.' `
            -Evidence @($sinkholed | ForEach-Object { "{0} -> {1}" -f $_.Host, ($_.Addresses -join ', ') }) `
            -Advice @('If the hosts file check also flags these hosts, the HostsFile repair fixes it. Otherwise allow these hosts in your DNS filter (Pi-hole, AdGuard, router, or security product).')
    }
    if ($Network.Endpoints -and -not $failed -and -not $sinkholed) {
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
                -Detail 'DISM reports corruption in WinSxS. Updates fail until it is repaired.' -Recommends @('ManifestRepair', 'Sfc') -Reference $script:UFRefDism
        }
        'NotRepairable' {
            New-UFFinding -Id 'STORE-UNREPAIRABLE' -Severity Critical -Category 'ComponentStore' -Title 'The component store is corrupt and DISM says it cannot be repaired online' `
                -Detail 'Try a repair with a matching local source. If that fails, an in-place upgrade is the reliable fix.' -Recommends @('ManifestRepair') `
                -Advice @('Mount a Windows ISO of the same build and edition and run with -Source <drive>:\sources\install.wim:<index>.', 'Last resort: in-place upgrade with setup.exe from matching media, keeping files and apps.')
        }
        'Error' {
            New-UFFinding -Id 'STORE-DISM-ERROR' -Severity Warning -Category 'ComponentStore' -Title ("DISM health check failed to run ({0})" -f $Store.DismExit) `
                -Detail 'DISM itself failed, which usually points at servicing stack trouble.' -Recommends @('ManifestRepair') `
                -Advice @(if ($Reboot -and $Reboot.Pending) { 'A restart is pending; DISM often fails until it is done.' })
        }
    }
    $hasDamage = $Store.PSObject.Properties['Damage'] -and $Store.Damage -and @($Store.Damage.Unfixed).Count -gt 0
    # When CBS.log holds a finished scan, that scan is the answer; older marker lines are history.
    $scanKnown = $Store.PSObject.Properties['Damage'] -and $Store.Damage -and $Store.Damage.Summary -and $Store.Damage.Summary.Found
    if (-not $hasDamage -and -not $scanKnown -and $Store.CbsMarkers -and $Store.CbsMarkers.Count -gt 0 -and $Store.DismHealth -ne 'Repairable' -and $Store.DismHealth -ne 'NotRepairable') {
        New-UFFinding -Id 'STORE-CBS-MARKERS' -Severity Warning -Category 'ComponentStore' -Title 'CBS.log mentions corruption' `
            -Detail 'Recent servicing log entries report corrupt or missing payloads.' -Evidence ($Store.CbsMarkers | Select-Object -First 5) -Recommends @('ManifestRepair', 'Sfc')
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
    $p = $Facts.PSObject.Properties
    if ($p['Platform']) {
        $all += @(Test-UFPlatformFacts -Platform $Facts.Platform)
        $all += @(Test-UFLifecycleFacts -Platform $Facts.Platform)
    }
    if ($p['Upgrade']) { $all += @(Test-UFUpgradeFacts -Indicators $Facts.Upgrade -Platform $(if ($p['Platform']) { $Facts.Platform } else { $null })) }
    if ($p['Platform']) { $all += @(Test-UFTargetVersionFacts -Policy $Facts.Policy -Platform $Facts.Platform) }
    if ($p['SecureBoot']) { $all += @(Test-UFSecureBootFacts -SecureBoot $Facts.SecureBoot) }
    $all += @(Test-UFDefenderFacts -History $Facts.History -Days $Days)
    if ($p['Memory']) { $all += @(Test-UFMemoryFacts -Memory $Facts.Memory) }
    $all += @(Test-UFDamageFacts -Store $Facts.Store)
    if ($p['Packages']) { $all += @(Test-UFPackageFacts -Packages $Facts.Packages -Reboot $Facts.Reboot) }
    if ($p['Hosts']) { $all += @(Test-UFHostsFacts -Hosts $Facts.Hosts) }
    if ($p['Tls']) { $all += @(Test-UFTlsFacts -Tls $Facts.Tls) }
    if ($p['Ifeo']) { $all += @(Test-UFIfeoFacts -Ifeo $Facts.Ifeo) }
    if ($p['Firewall']) { $all += @(Test-UFFirewallFacts -Rules $Facts.Firewall) }
    if ($p['Metered']) { $all += @(Test-UFMeteredFacts -Metered $Facts.Metered) }
    if ($p['Tasks']) { $all += @(Test-UFTaskFacts -Tasks $Facts.Tasks) }
    if ($p['ServiceReg']) { $all += @(Test-UFServiceRegFacts -ServiceReg $Facts.ServiceReg) }
    if ($p['BootPart']) { $all += @(Test-UFBootPartFacts -BootPart $Facts.BootPart) }
    if ($p['Setup']) { $all += @(Test-UFSetupFacts -Setup $Facts.Setup) }
    foreach ($c in @(Get-UFHideCandidates -History $Facts.History)) {
        $all += New-UFFinding -Id ('LOOP-' + ($c.Title -replace '\W', '').Substring(0, [math]::Min(40, ($c.Title -replace '\W', '').Length))) -Severity Warning -Category 'Errors' `
            -Title ("Keeps failing: {0}" -f $c.Title) -Detail ("{0} ({1} failures). A repair will not stop this; hiding the update does." -f $c.Reason, $c.Failures) -Recommends @('HideUpdate')
    }
    foreach ($c in @(Get-UFCatalogInstallCandidates -History $Facts.History)) {
        $all += New-UFFinding -Id ('CATALOG-' + $c.Kb) -Severity Warning -Category 'Errors' `
            -Title ("{0} keeps failing through Windows Update" -f $c.Kb) `
            -Detail ("{0} failed {1} time(s), last with {2}. After the component store is repaired, installing it straight from the Microsoft Update Catalog usually gets past this." -f $c.Title, $c.Failures, $c.LastCode) `
            -Recommends @('ResetComponents', 'ManifestRepair', 'CatalogInstall')
    }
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

# ---------------------------------------------------------------- analyzers for the extra probes

function Test-UFDamageFacts {
    [CmdletBinding()]
    param([AllowNull()] $Store)
    if (-not $Store -or -not $Store.PSObject.Properties['Damage'] -or -not $Store.Damage) { return }
    $unfixed = @($Store.Damage.Unfixed)
    if (-not $unfixed) { return }
    $missingPkgs = @($unfixed | Where-Object { $_.Kind -eq 'PackageManifestMissing' })
    $manifests = @($unfixed | Where-Object { $_.Kind -match 'Manifest|Mum|Catalog' -and $_.Kind -ne 'PackageManifestMissing' })
    $payloads = @($unfixed | Where-Object { $_.Kind -match 'Payload' })
    if ($missingPkgs) {
        New-UFFinding -Id 'CBS-PACKAGE-MANIFEST-MISSING' -Severity Critical -Category 'ComponentStore' `
            -Title ("Missing package manifest in the component store ({0} package(s))" -f $missingPkgs.Count) `
            -Detail 'An update needs the manifest of an earlier update package, and that manifest is gone (0x800F0831). The update that shipped it has to be reinstalled or used as a repair source.' `
            -Evidence (Format-UFDamage -Items $missingPkgs) -Recommends @('ManifestRepair') `
            -Reference 'https://learn.microsoft.com/troubleshoot/windows-server/installing-updates-features-roles/error-0x800f0831-installing-update'
    }
    if ($manifests) {
        New-UFFinding -Id 'CBS-MANIFEST-CORRUPT' -Severity Critical -Category 'ComponentStore' `
            -Title ("Broken manifests or package metadata ({0})" -f $manifests.Count) `
            -Detail 'Component manifests, MUM or catalog files are corrupt or missing. Servicing cannot install updates on top of them.' `
            -Evidence (Format-UFDamage -Items $manifests) -Recommends @('ManifestRepair', 'Sfc') `
            -Reference 'https://learn.microsoft.com/troubleshoot/windows-server/installing-updates-features-roles/fix-windows-update-errors'
    }
    if ($payloads) {
        New-UFFinding -Id 'CBS-PAYLOAD-CORRUPT' -Severity Critical -Category 'ComponentStore' `
            -Title ("Corrupt or missing component files ({0})" -f $payloads.Count) `
            -Detail 'Files in the component store do not match their manifests.' `
            -Evidence (Format-UFDamage -Items $payloads) -Recommends @('ManifestRepair', 'Sfc') `
            -Reference 'https://learn.microsoft.com/troubleshoot/windows-server/installing-updates-features-roles/fix-windows-update-errors'
    }
}

function Test-UFPackageFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Packages, [AllowNull()] $Reboot)
    $stuck = @($Packages | Where-Object { $_ })
    if (-not $stuck) { return }
    if ($Reboot -and $Reboot.Pending) { return } # Expected until the restart.
    New-UFFinding -Id 'CBS-PACKAGES-STUCK' -Severity Warning -Category 'ComponentStore' `
        -Title ("{0} servicing package(s) stuck pending or partly installed" -f $stuck.Count) `
        -Detail 'Packages are waiting on an operation that never finished, and no restart is pending to finish it.' `
        -Evidence @($stuck | Select-Object -First 6 | ForEach-Object { "$($_.State): $($_.PackageName)" }) -Recommends @('ManifestRepair') `
        -Advice @('Restart once. If they stay stuck, run the manifest repair; if that fails, a repair install (InPlaceRepair) clears them.')
}

function Test-UFHostsFacts {
    [CmdletBinding()]
    param([AllowNull()] $Hosts)
    if (-not $Hosts -or -not $Hosts.Entries) { return }
    New-UFFinding -Id 'HOSTS-BLOCK' -Severity Critical -Category 'Network' -Title 'The hosts file redirects Windows Update servers' `
        -Detail 'Privacy or "debloat" tools often add these lines. Windows Update cannot reach Microsoft while they are active.' `
        -Evidence @($Hosts.Entries | Select-Object -First 6 | ForEach-Object { "line $($_.Line): $($_.Text)" }) -Recommends @('HostsFile')
}

function Test-UFTlsFacts {
    [CmdletBinding()]
    param([AllowNull()] $Tls)
    if (-not $Tls) { return }
    $ev = @()
    $t12 = $Tls.'TLS 1.2'
    if ($t12 -and ($t12.Enabled -eq 0 -or $t12.DisabledByDefault -eq 1)) { $ev += ('SCHANNEL TLS 1.2 Client: Enabled={0} DisabledByDefault={1}' -f $t12.Enabled, $t12.DisabledByDefault) }
    $dsp = $Tls.WinHttpDefaultSecureProtocols
    if ($null -ne $dsp -and -not ($dsp -band 0x800) -and -not ($dsp -band 0x2000)) { $ev += ('WinHTTP DefaultSecureProtocols=0x{0:X} (no TLS 1.2 or 1.3)' -f [int] $dsp) }
    if ($ev) {
        New-UFFinding -Id 'TLS-OFF' -Severity Critical -Category 'Network' -Title 'TLS 1.2 is switched off for outgoing connections' `
            -Detail 'Windows Update needs TLS 1.2 or 1.3. A hardening script turned it off, which causes 0x80072EFE, 0x80072F8F and 0x80244022.' `
            -Evidence $ev -Recommends @('Tls')
    }
}

function Test-UFTaskFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Tasks)
    $off = @($Tasks | Where-Object { $_ -and $_.State -eq 'Disabled' -and ($script:UFKeyUpdateTasks -contains ($_.Path + $_.Name)) })
    if (-not $off) { return }
    New-UFFinding -Id 'TASKS-DISABLED' -Severity Warning -Category 'Services' -Title 'Update scan tasks are disabled' `
        -Detail 'Windows will not look for updates on its own while these tasks are off.' `
        -Evidence @($off | ForEach-Object { $_.Path + $_.Name }) -Recommends @('UpdateTasks')
}

function Test-UFServiceRegFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $ServiceReg)
    $bad = @($ServiceReg | Where-Object { $_ -and (Test-UFServiceRegistryBroken -State $_) })
    if (-not $bad) { return }
    New-UFFinding -Id 'SVC-REGISTRATION' -Severity Critical -Category 'Services' -Title 'Update services point at the wrong program' `
        -Detail 'The service registration (ImagePath or ServiceDll) was changed or damaged, so the service cannot start correctly.' `
        -Evidence @($bad | ForEach-Object { "$($_.Name): ImagePath=$($_.ImagePath) ServiceDll=$($_.ServiceDll)" }) -Recommends @('ServiceRegistry')
}

function Test-UFBootPartFacts {
    [CmdletBinding()]
    param([AllowNull()] $BootPart)
    if (-not $BootPart -or $null -eq $BootPart.FreeBytes) { return }
    if ($BootPart.FreeBytes -lt 15MB) {
        New-UFFinding -Id 'ESP-FULL' -Severity Warning -Category 'Disk' -Title ("The {0} partition is almost full ({1} free)" -f $BootPart.Kind, (Format-UFBytes $BootPart.FreeBytes)) `
            -Detail 'Updates that change boot files fail with 0x800F0922 when this partition has less than about 15 MB free.' `
            -Advice @('Remove unused font or language files from the EFI partition (mountvol S: /S, then look in S:\EFI\Microsoft\Boot\Fonts), or extend the partition.')
    }
}

function Test-UFSetupFacts {
    [CmdletBinding()]
    param([AllowNull()] $Setup)
    if (-not $Setup -or -not $Setup.Codes -or $Setup.Codes.Count -eq 0) { return }
    foreach ($k in $Setup.Codes.Keys) {
        $base = ($k -split ' - ')[0]
        $info = Get-UFErrorInfo -Code $base
        $ext = ''
        if ($k -match ' - (0x[0-9A-F]+)$') { $ext = ' ' + (Get-UFSetupPhase -Extended $Matches[1]) }
        New-UFFinding -Id ("SETUP-{0}" -f ($k -replace '[^0-9A-Fa-fx]', '')) -Severity Warning -Category 'Setup' `
            -Title ("Feature update failed: {0} {1}" -f $k, $info.Name) -Detail ($info.Cause + $ext) `
            -Evidence @($Setup.Samples | Select-Object -First 3) -Recommends @('SetupDiag') -Advice @($info.Advice) -Reference $info.Reference
    }
}

function Get-UFSetupPhase {
    <#
    .SYNOPSIS
    Decodes the phase in a setup extended code such as 0x4000D (the first digit is the phase).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Extended)
    $n = [Convert]::ToInt32(($Extended -replace '^0x', ''), 16)
    $phase = ($n -shr 16) -band 0xF
    $name = switch ($phase) { 1 { 'Down-level (still in the old Windows)' } 2 { 'Safe OS (WinPE)' } 3 { 'First boot' } 4 { 'Second boot' } 5 { 'Uninstall (rolling back)' } default { 'Unknown phase' } }
    "Failed during: $name."
}

function Test-UFPlatformFacts {
    [CmdletBinding()]
    param([AllowNull()] $Platform)
    if (-not $Platform) { return }
    $s = Test-UFSupportedPlatform -Platform $Platform
    if (-not $s.Supported) {
        New-UFFinding -Id 'PLATFORM-UNSUPPORTED' -Severity Critical -Category 'Tool' -Title $s.Reason
    }
}
