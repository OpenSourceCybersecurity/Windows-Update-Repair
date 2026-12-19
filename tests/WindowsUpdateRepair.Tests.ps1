# Pester 5 tests. The analyzers, planner, error catalog and parsers are pure, so these run on any OS.
# Run: Invoke-Pester ./tests

BeforeAll {
    $root = Join-Path (Split-Path -Parent $PSScriptRoot) 'src/WindowsUpdateRepair'
    $script:UFVersion = 'test'
    foreach ($f in 'Core', 'Platform', 'ErrorCodes', 'ErrorNames', 'Probes', 'Cbs', 'Source', 'Analyzers', 'Repairs', 'AdvancedRepairs', 'Blockers', 'Lifecycle', 'SecureBoot', 'Defender', 'Resources', 'Check', 'Wsus', 'LogBundle', 'Undo', 'Report') {
        . (Join-Path $root "Private/$f.ps1")
    }
    . (Join-Path $root 'Public/Public.ps1')
    $script:UFState.Quiet = $true

    function New-TestFacts {
        param([hashtable] $Override = @{})
        $facts = [ordered]@{
            Os       = [pscustomobject]@{ ComputerName = 'PC1'; Caption = 'Windows 11 Pro'; DisplayVersion = '24H2'; Build = '26100'; Ubr = 2605; UptimeDays = 2; IsAdmin = $true }
            Services = @(
                [pscustomobject]@{ Name = 'wuauserv'; Display = 'Windows Update'; Exists = $true; StartMode = 'Manual'; State = 'Running'; Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $true; Managed = $true }
                [pscustomobject]@{ Name = 'CryptSvc'; Display = 'Cryptographic Services'; Exists = $true; StartMode = 'Auto'; State = 'Running'; Expected = @('Auto'); Default = 'Auto'; Required = $true; Managed = $true }
            )
            Reboot   = [pscustomobject]@{ Pending = $false; Reasons = @(); PendingXmlExists = $false }
            Disk     = [pscustomobject]@{ Drive = 'C:'; FreeBytes = 80GB; SizeBytes = 256GB; SoftwareDistribution = 1GB; DownloadCache = 500MB; DataStoreBytes = 100MB }
            History  = [pscustomobject]@{ Available = $true; Items = @() }
            Events   = @()
            Policy   = [pscustomobject]@{ UsesWsus = $false; WUServer = $null; UseWUServer = $null; NoAutoUpdate = $null; DisableWUAccess = $null; SetDisableUXWUAccess = $null; DoNotConnectToWU = $null; RepairContentServerSource = $null; PauseUpdatesExpiry = $null }
            Time     = [pscustomobject]@{ SkewSeconds = 2; TimeSource = 'time.windows.com' }
            Store    = [pscustomobject]@{ DismHealth = 'Healthy'; DismExit = '0x00000000'; CbsMarkers = @() }
            Security = @()
            Recovery = [pscustomobject]@{ Available = $true; Enabled = $true }
            Network  = [pscustomobject]@{ Endpoints = @([pscustomobject]@{ Host = 'sls.update.microsoft.com'; Port = 443; Tcp = $true; Purpose = 'Service locator'; Error = $null; Addresses = @('1.2.3.4') }); WinHttpProxy = [pscustomobject]@{ Direct = $true; Server = $null; Bypass = $null } }
            ProbeErrors = @()
        }
        foreach ($k in $Override.Keys) { $facts[$k] = $Override[$k] }
        [pscustomobject]$facts
    }
}

Describe 'Error code normalisation' {
    It 'normalises <In> to <Out>' -ForEach @(
        @{ In = '0x800f081f'; Out = '0x800F081F' }
        @{ In = '800F081F'; Out = '0x800F081F' }
        @{ In = '-2146498529'; Out = '0x800F081F' }
        @{ In = '2148468767'; Out = '0x800F081F' }
        @{ In = '0x5'; Out = '0x00000005' }
    ) {
        ConvertTo-UFErrorCode -Code $In | Should -Be $Out
    }
    It 'rejects junk' {
        ConvertTo-UFErrorCode -Code 'hello' | Should -BeNullOrEmpty
    }
}

Describe 'Error catalog' {
    It 'knows 0x800F081F and recommends ManifestRepair' {
        $i = Get-UFErrorInfo -Code '0x800f081f'
        $i.Known | Should -BeTrue
        $i.Name | Should -Be 'CBS_E_SOURCE_MISSING'
        $i.Repairs | Should -Contain 'ManifestRepair'
    }
    It 'decodes unknown Windows Update agent codes by facility' {
        $i = Get-UFErrorInfo -Code '0x80249999'
        $i.Known | Should -BeFalse
        $i.Facility | Should -Be 'Windows Update'
        $i.Repairs | Should -Contain 'ResetComponents'
    }
    It 'labels setup codes' {
        (Get-UFErrorInfo -Code '0xC1900101').Facility | Should -Be 'Windows Setup'
    }
    It 'only recommends repairs that exist in the catalog' {
        $ids = (Get-UFRepairCatalog).Id
        foreach ($k in $script:UFErrorCodes.Keys) {
            foreach ($r in $script:UFErrorCodes[$k].Repairs) { $ids | Should -Contain $r -Because "$k recommends $r" }
        }
    }
    It 'stores every code in canonical form' {
        foreach ($k in $script:UFErrorCodes.Keys) { $k | Should -MatchExactly '^0x[0-9A-F]{8}$' }
    }
}

Describe 'Analysis' {
    It 'reports a healthy machine as Healthy with no repairs' {
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts)
        Get-UFVerdict -Findings $findings | Should -Be 'Healthy'
        (Get-UFRepairPlan -Findings $findings).Selected | Should -BeNullOrEmpty
    }
    It 'flags a disabled Windows Update service as critical and plans Services' {
        $svc = @([pscustomobject]@{ Name = 'wuauserv'; Display = 'Windows Update'; Exists = $true; StartMode = 'Disabled'; State = 'Stopped'; Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $true; Managed = $true })
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Services = $svc })
        ($findings | Where-Object Id -EQ 'SVC-DISABLED-wuauserv').Severity | Should -Be 'Critical'
        Get-UFVerdict -Findings $findings | Should -Be 'Broken'
        (Get-UFRepairPlan -Findings $findings).Selected.Id | Should -Contain 'Services'
    }
    It 'treats a disabled Medic service as information only' {
        $svc = @([pscustomobject]@{ Name = 'WaaSMedicSvc'; Display = 'Windows Update Medic Service'; Exists = $true; StartMode = 'Disabled'; State = 'Stopped'; Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $false; Managed = $false })
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Services = $svc })
        ($findings | Where-Object Id -EQ 'SVC-DISABLED-WaaSMedicSvc').Severity | Should -Be 'Info'
        Get-UFVerdict -Findings $findings | Should -Be 'Healthy'
        (Get-UFRepairPlan -Findings $findings).Selected | Should -BeNullOrEmpty
    }
    It 'turns failed history entries into error findings with repairs' {
        $hist = [pscustomobject]@{ Available = $true; Items = @(
                [pscustomobject]@{ Date = (Get-Date).AddDays(-1); Title = '2026-12 Cumulative Update (KB5050000)'; Result = 'Failed'; HResult = '0x80073712'; Kb = 'KB5050000' }
                [pscustomobject]@{ Date = (Get-Date).AddDays(-2); Title = '2026-12 Cumulative Update (KB5050000)'; Result = 'Failed'; HResult = '0x80073712'; Kb = 'KB5050000' }
            )
        }
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ History = $hist })
        $f = $findings | Where-Object Id -EQ 'ERR-0x80073712'
        $f | Should -Not -BeNullOrEmpty
        $f.Evidence[0] | Should -Match 'Seen 2 time'
        $plan = Get-UFRepairPlan -Findings $findings
        $plan.Selected.Id | Should -Contain 'ManifestRepair'
        $plan.Selected.Id | Should -Contain 'Sfc'
        $plan.Selected[-1].Id | Should -Be 'Rescan'
    }
    It 'ignores failures older than the window' {
        $hist = [pscustomobject]@{ Available = $true; Items = @([pscustomobject]@{ Date = (Get-Date).AddDays(-90); Title = 'Old'; Result = 'Failed'; HResult = '0x80070002' }) }
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ History = $hist }) -Days 30
        $findings | Where-Object Id -Like 'ERR-0x*' | Should -BeNullOrEmpty
    }
    It 'adds WinRE advice for 0x80070643 on a recovery update' {
        $hist = [pscustomobject]@{ Available = $true; Items = @([pscustomobject]@{ Date = (Get-Date); Title = 'Windows Recovery Environment update (KB5034441)'; Result = 'Failed'; HResult = '0x80070643' }) }
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ History = $hist }) | Where-Object Id -EQ 'ERR-0x80070643'
        ($f.Advice -join ' ') | Should -Match 'KB5028997'
    }
    It 'flags low disk space' {
        $disk = [pscustomobject]@{ Drive = 'C:'; FreeBytes = 3GB; SizeBytes = 64GB; DownloadCache = 2GB; DataStoreBytes = 50MB }
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Disk = $disk })
        ($findings | Where-Object Id -EQ 'DISK-CRITICAL') | Should -Not -BeNullOrEmpty
    }
    It 'flags clock skew' {
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Time = [pscustomobject]@{ SkewSeconds = -900; TimeSource = 'Local CMOS Clock' } })
        ($findings | Where-Object Id -EQ 'TIME-SKEW').Recommends | Should -Contain 'TimeSync'
    }
    It 'flags component store corruption' {
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Store = [pscustomobject]@{ DismHealth = 'Repairable'; DismExit = '0x00000000'; CbsMarkers = @() } })
        ($findings | Where-Object Id -EQ 'STORE-CORRUPT').Severity | Should -Be 'Critical'
    }
    It 'flags an unreachable WSUS server as critical' {
        $policy = [pscustomobject]@{ UsesWsus = $true; WUServer = 'http://wsus:8530'; UseWUServer = 1; NoAutoUpdate = $null; DisableWUAccess = $null; SetDisableUXWUAccess = $null; DoNotConnectToWU = 1; RepairContentServerSource = $null; PauseUpdatesExpiry = $null }
        $net = [pscustomobject]@{ Endpoints = @([pscustomobject]@{ Host = 'wsus'; Port = 8530; Tcp = $false; Purpose = 'WSUS server'; Error = 'TCP: timed out'; Addresses = @() }); WinHttpProxy = [pscustomobject]@{ Direct = $true } }
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Policy = $policy; Network = $net })
        ($findings | Where-Object Id -EQ 'NET-wsus').Severity | Should -Be 'Critical'
        ($findings | Where-Object Id -EQ 'POLICY-NO-REPAIR-SOURCE') | Should -Not -BeNullOrEmpty
    }
    It 'sorts findings worst first' {
        $svc = @([pscustomobject]@{ Name = 'wuauserv'; Display = 'Windows Update'; Exists = $true; StartMode = 'Disabled'; State = 'Stopped'; Expected = @('Manual'); Default = 'Manual'; Required = $true; Managed = $true })
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Services = $svc })
        $findings[0].Severity | Should -Be 'Critical'
        $findings[-1].Severity | Should -Be 'OK'
    }
}

Describe 'Repair plan' {
    BeforeAll {
        $script:findings = @(
            New-UFFinding -Id 'A' -Severity Critical -Category 'X' -Title 'Cache broken' -Recommends @('ResetComponents', 'BitsQueue')
            New-UFFinding -Id 'B' -Severity Critical -Category 'X' -Title 'Perms broken' -Recommends @('ServiceSecurity')
            New-UFFinding -Id 'C' -Severity Critical -Category 'X' -Title 'Store broken' -Recommends @('DismRestore', 'Sfc')
        )
    }
    It 'defers Deep repairs at Standard level' {
        $p = Get-UFRepairPlan -Findings $findings -Level Standard
        $p.Selected.Id | Should -Not -Contain 'ServiceSecurity'
        $p.Deferred.Id | Should -Contain 'ServiceSecurity'
    }
    It 'includes Deep repairs at Deep level' {
        (Get-UFRepairPlan -Findings $findings -Level Deep).Selected.Id | Should -Contain 'ServiceSecurity'
    }
    It 'drops BitsQueue when ResetComponents already covers it' {
        (Get-UFRepairPlan -Findings $findings).Selected.Id | Should -Not -Contain 'BitsQueue'
    }
    It 'orders DISM before SFC and Rescan last' {
        $ids = @((Get-UFRepairPlan -Findings $findings).Selected.Id)
        [array]::IndexOf($ids, 'DismRestore') | Should -BeLessThan ([array]::IndexOf($ids, 'Sfc'))
        $ids[-1] | Should -Be 'Rescan'
    }
    It 'holds non-Safe repairs while a restart is pending' {
        $p = Get-UFRepairPlan -Findings $findings -RebootPending
        $p.Selected.Id | Should -Not -Contain 'ResetComponents'
        ($p.Deferred | Where-Object Id -EQ 'ResetComponents').Why | Should -Match 'Restart'
    }
    It 'honours -Only exactly' {
        $ids = @((Get-UFRepairPlan -Only 'Sfc').Selected.Id)
        $ids | Should -Be @('Sfc', 'Rescan')
    }
    It 'honours -Exclude' {
        (Get-UFRepairPlan -Findings $findings -Exclude 'Sfc').Selected.Id | Should -Not -Contain 'Sfc'
    }
    It 'rejects unknown repair ids' {
        { Get-UFRepairPlan -Only 'Nope' } | Should -Throw '*Unknown repair*'
    }
    It '-All never includes manual repairs' {
        $ids = (Get-UFRepairPlan -All -Level Deep).Selected.Id
        $ids | Should -Not -Contain 'PolicyReset'
        $ids | Should -Not -Contain 'WsusIdentity'
        $ids | Should -Contain 'ResetComponents'
    }
    It 'has a unique order for every repair' {
        $c = Get-UFRepairCatalog
        ($c.Order | Select-Object -Unique).Count | Should -Be $c.Count
    }
    It 'has an implementation for every repair' {
        foreach ($r in Get-UFRepairCatalog) { Get-Command -Name ('Repair-UF' + $r.Id) -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because $r.Id }
    }
}

Describe 'Update blockers' {
    It 'flags hijacked update programs and offers to remove them, but only reports pop-up blocks' {
        $ifeo = @(
            [pscustomobject]@{ Exe = 'UsoClient.exe'; Key = 'HKLM\x\UsoClient.exe'; Debugger = 'C:\Windows\System32\systray.exe'; Core = $true }
            [pscustomobject]@{ Exe = 'MusNotification.exe'; Key = 'HKLM\x\MusNotification.exe'; Debugger = 'cmd /c exit'; Core = $false }
        )
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ Ifeo = $ifeo })
        ($f | Where-Object Id -EQ 'IFEO-HIJACK').Recommends | Should -Contain 'IfeoCleanup'
        ($f | Where-Object Id -EQ 'IFEO-HIJACK').Severity | Should -Be 'Critical'
        ($f | Where-Object Id -EQ 'IFEO-NOTIFY').Severity | Should -Be 'Info'
    }
    It 'recognises firewall rules that block Windows Update' {
        Test-UFFirewallRuleBlocksUpdates -Rule ([pscustomobject]@{ Name = 'r1'; DisplayName = 'Block svchost'; Program = '%SystemRoot%\System32\svchost.exe'; Service = 'Any' }) | Should -BeTrue
        Test-UFFirewallRuleBlocksUpdates -Rule ([pscustomobject]@{ Name = 'r2'; DisplayName = 'x'; Program = 'Any'; Service = 'wuauserv' }) | Should -BeTrue
        Test-UFFirewallRuleBlocksUpdates -Rule ([pscustomobject]@{ Name = 'r3'; DisplayName = 'x'; Program = 'C:\Windows\System32\UsoClient.exe'; Service = '' }) | Should -BeTrue
        Test-UFFirewallRuleBlocksUpdates -Rule ([pscustomobject]@{ Name = 'r4'; DisplayName = 'Block Windows Update (privacy tool)'; Program = 'Any'; Service = 'Any' }) | Should -BeTrue
        Test-UFFirewallRuleBlocksUpdates -Rule ([pscustomobject]@{ Name = 'r5'; DisplayName = 'Block game telemetry'; Program = 'C:\Games\x.exe'; Service = '' }) | Should -BeFalse
        Test-UFFirewallRuleBlocksUpdates -Rule ([pscustomobject]@{ Name = 'r6'; DisplayName = 'Block print spooler'; Program = '%SystemRoot%\System32\svchost.exe'; Service = 'Spooler' }) | Should -BeFalse
    }
    It 'only offers to change local firewall rules, not Group Policy ones' {
        $gpo = @([pscustomobject]@{ Name = 'g'; DisplayName = 'Block WU'; Program = 'Any'; Service = 'wuauserv'; Source = 'GroupPolicy' })
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ Firewall = $gpo }) | Where-Object Id -EQ 'FIREWALL-BLOCK'
        $f.Severity | Should -Be 'Critical'
        $f.Recommends | Should -BeNullOrEmpty
        $local = @([pscustomobject]@{ Name = 'l'; DisplayName = 'Block WU'; Program = 'Any'; Service = 'wuauserv'; Source = 'Local' })
        (Invoke-UFAnalysis -Facts (New-TestFacts @{ Firewall = $local }) | Where-Object Id -EQ 'FIREWALL-BLOCK').Recommends | Should -Contain 'FirewallRules'
    }
    It 'warns about a metered connection unless metered downloads are allowed' {
        (Invoke-UFAnalysis -Facts (New-TestFacts @{ Metered = [pscustomobject]@{ CostType = 'Fixed'; Profile = 'Phone'; AllowMetered = $null } }) | Where-Object Id -EQ 'NET-METERED').Severity | Should -Be 'Warning'
        (Invoke-UFAnalysis -Facts (New-TestFacts @{ Metered = [pscustomobject]@{ CostType = 'Fixed'; Profile = 'Phone'; AllowMetered = 1 } }) | Where-Object Id -EQ 'NET-METERED').Severity | Should -Be 'Info'
        Invoke-UFAnalysis -Facts (New-TestFacts @{ Metered = [pscustomobject]@{ CostType = 'Unrestricted'; Profile = 'Office'; AllowMetered = $null } }) | Where-Object Id -EQ 'NET-METERED' | Should -BeNullOrEmpty
    }
    It 'spots update servers that a DNS filter answers with 0.0.0.0' {
        $net = [pscustomobject]@{ Endpoints = @(
                [pscustomobject]@{ Host = 'sls.update.microsoft.com'; Port = 443; Tcp = $false; Purpose = 'Service locator'; Error = 'TCP: refused'; Addresses = @('0.0.0.0') }
                [pscustomobject]@{ Host = 'download.windowsupdate.com'; Port = 443; Tcp = $true; Purpose = 'Downloads'; Error = $null; Addresses = @('13.107.4.50') }
            ); WinHttpProxy = [pscustomobject]@{ Direct = $true; Server = $null; Bypass = $null }
        }
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ Network = $net })
        ($f | Where-Object Id -EQ 'NET-DNS-BLOCKED').Evidence | Should -Be 'sls.update.microsoft.com -> 0.0.0.0'
        $f | Where-Object Id -EQ 'NET-OK' | Should -BeNullOrEmpty
    }
}

Describe 'Install from the catalog' {
    It 'picks cumulative updates that keep failing and are not installed since' {
        $d = Get-Date
        $hist = [pscustomobject]@{ Available = $true; Items = @(
                [pscustomobject]@{ Date = $d.AddDays(-1); Title = '2026-12 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5135566)'; Result = 'Failed'; HResult = '0x80070002'; Kb = 'KB5135566' }
                [pscustomobject]@{ Date = $d.AddDays(-2); Title = '2026-12 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5135566)'; Result = 'Failed'; HResult = '0x80070002'; Kb = 'KB5135566' }
                [pscustomobject]@{ Date = $d.AddDays(-3); Title = '2026-11 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5130000)'; Result = 'Failed'; HResult = '0x800F0922'; Kb = 'KB5130000' }
                [pscustomobject]@{ Date = $d.AddDays(-4); Title = '2026-10 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5120000)'; Result = 'Failed'; HResult = '0x80240022'; Kb = 'KB5120000' }
                [pscustomobject]@{ Date = $d.AddDays(-6); Title = '2026-09 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5110000)'; Result = 'Failed'; HResult = '0x80073712'; Kb = 'KB5110000' }
                [pscustomobject]@{ Date = $d.AddDays(-5); Title = '2026-09 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5110000)'; Result = 'Succeeded'; HResult = '0x00000000'; Kb = 'KB5110000' }
                [pscustomobject]@{ Date = $d.AddDays(-1); Title = '2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11 (KB5136000)'; Result = 'Failed'; HResult = '0x80073712'; Kb = 'KB5136000' }
                [pscustomobject]@{ Date = $d.AddDays(-2); Title = '2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11 (KB5136000)'; Result = 'Failed'; HResult = '0x80073712'; Kb = 'KB5136000' }
            )
        }
        $c = Get-UFCatalogInstallCandidates -History $hist
        @($c.Kb) | Should -Be @('KB5135566', 'KB5130000')
        ($c | Where-Object Kb -EQ 'KB5135566').Failures | Should -Be 2
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ History = $hist }) | Where-Object Id -EQ 'CATALOG-KB5135566'
        $f.Recommends | Should -Contain 'CatalogInstall'
        $plan = Get-UFRepairPlan -Findings @($f)
        $ids = @($plan.Selected.Id)
        [array]::IndexOf($ids, 'ManifestRepair') | Should -BeLessThan ([array]::IndexOf($ids, 'CatalogInstall'))
    }
    It 'reads DISM /Add-Package results' {
        (ConvertFrom-UFAddPackageExit -ExitHex '0x00000000').Status | Should -Be 'Installed'
        (ConvertFrom-UFAddPackageExit -ExitHex '0x00000BC2').Reboot | Should -BeTrue
        (ConvertFrom-UFAddPackageExit -ExitHex '0x800f081e').Status | Should -Be 'NotApplicable'
        (ConvertFrom-UFAddPackageExit -ExitHex '0x80070BC9').Status | Should -Be 'NeedsRestart'
        (ConvertFrom-UFAddPackageExit -ExitHex '0x800F0922').Status | Should -Be 'Failed'
    }
}

Describe 'Servicing busy check' {
    It 'is idle when TiWorker is only loaded' {
        @(Test-UFServicingBusy -Snapshot ([pscustomobject]@{ Processes = @('TiWorker'); TiWorkerCpu = 0.2; SampleSeconds = 8; InstallerRunning = $false })).Count | Should -Be 0
    }
    It 'waits for a busy TiWorker, another DISM, a feature update or an MSI install' {
        $why = Test-UFServicingBusy -Snapshot ([pscustomobject]@{ Processes = @('TiWorker', 'DismHost', 'dism', 'SetupHost'); TiWorkerCpu = 6; SampleSeconds = 8; InstallerRunning = $true })
        $why | Should -Contain 'another DISM is running'
        $why | Should -Contain 'Windows is installing or servicing updates (TiWorker is busy)'
        $why | Should -Contain 'a Windows feature update or repair install is running'
        $why | Should -Contain 'a Windows Installer (MSI) install is in progress'
        @($why).Count | Should -Be 4
    }
}

Describe 'Parsers' {
    It 'decodes a WinHTTP proxy from the registry blob (same in every Windows language)' {
        $enc = [Text.Encoding]::ASCII
        $proxy = $enc.GetBytes('proxy.corp:8080'); $bypass = $enc.GetBytes('<local>;*.corp')
        $bytes = @([byte] 0x28, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0) + [BitConverter]::GetBytes([int] $proxy.Length) + $proxy + [BitConverter]::GetBytes([int] $bypass.Length) + $bypass
        $p = ConvertFrom-UFWinHttpSettings -Bytes ([byte[]] $bytes)
        $p.Direct | Should -BeFalse
        $p.Server | Should -Be 'proxy.corp:8080'
        $p.Bypass | Should -Be '<local>;*.corp'
    }
    It 'decodes direct access from the registry blob' {
        $bytes = [byte[]] @(0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        (ConvertFrom-UFWinHttpSettings -Bytes $bytes).Direct | Should -BeTrue
        (ConvertFrom-UFWinHttpSettings -Bytes ([byte[]] @())).Direct | Should -BeTrue
    }
    It 'reads WinRE state from ReAgent.xml' {
        ConvertFrom-UFReAgentXml -Text '<WindowsRE version="2.0"><WinreBCD id="{4d1e2f3a-0000-11ef-9a5b-000d3a1b2c3d}"/></WindowsRE>' | Should -BeTrue
        ConvertFrom-UFReAgentXml -Text '<WindowsRE version="2.0"><WinreBCD id="{00000000-0000-0000-0000-000000000000}"/></WindowsRE>' | Should -BeFalse
        ConvertFrom-UFReAgentXml -Text '' | Should -BeNullOrEmpty
    }
    It 'reads the SFC outcome from CBS.log [SR] lines' {
        $since = [datetime] '2026-12-19 01:00:00'
        $clean = @('2026-12-19 01:05:00, Info                  CSI    00000100 [SR] Verify complete', '2026-12-19 01:05:01, Info                  CSI    00000101 [SR] Repairing 0 components')
        $fixed = @('2026-12-19 01:05:00, Info                  CSI    00000100 [SR] Repairing corrupted file \??\C:\WINDOWS\System32\x.dll from store')
        $bad = @('2026-12-19 01:05:00, Info                  CSI    00000100 [SR] Cannot repair member file [l:10]"x.dll" of Foo, version 10.0.26100.1')
        $old = @('2026-12-18 09:00:00, Info                  CSI    00000100 [SR] Cannot repair member file [l:10]"x.dll"')
        ConvertFrom-UFSfcCbs -Lines $clean -Since $since | Should -Be 'Clean'
        ConvertFrom-UFSfcCbs -Lines $fixed -Since $since | Should -Be 'Repaired'
        ConvertFrom-UFSfcCbs -Lines $bad -Since $since | Should -Be 'Unfixed'
        ConvertFrom-UFSfcCbs -Lines ($old + $clean) -Since $since | Should -Be 'Clean'
    }
    It 'reads DISM health states' {
        ConvertFrom-UFDismHealth -Text 'No component store corruption detected.' | Should -Be 'Healthy'
        ConvertFrom-UFDismHealth -Text 'The component store is repairable.' | Should -Be 'Repairable'
        ConvertFrom-UFDismHealth -Text 'The component store cannot be repaired.' | Should -Be 'NotRepairable'
        ConvertFrom-UFDismHealth -Text 'Error: 87' -ExitCode 87 | Should -Be 'Error'
    }
    It 'converts DISM sources' {
        ConvertTo-UFDismSource -Source 'D:\sources\install.wim:6' | Should -Be 'WIM:D:\sources\install.wim:6'
        ConvertTo-UFDismSource -Source 'D:\sources\install.esd' | Should -Be 'ESD:D:\sources\install.esd:1'
        ConvertTo-UFDismSource -Source 'WIM:E:\x.wim:2' | Should -Be 'WIM:E:\x.wim:2'
        ConvertTo-UFDismSource -Source '\\server\share\winsxs' | Should -Be '\\server\share\winsxs'
    }
    It 'finds CBS corruption markers and de-duplicates them' {
        $lines = @(
            '2026-12-18 10:00:00, Info  CSI    00000001 CSI Payload Corrupt  amd64_foo\bar.dll'
            '2026-12-18 10:00:01, Info  CSI    00000001 CSI Payload Corrupt  amd64_foo\bar.dll'
            '2026-12-18 10:00:02, Info  CBS    Nothing to see'
        )
        @(Find-UFCbsCorruption -Lines $lines).Count | Should -Be 1
    }
    It 'ignores summary counters that say zero (seen on a healthy Server 2025 runner)' {
        $lines = @(
            '2026-12-19 03:20:00, Info                  CBS    	CSI Payload Corruption:	0'
            '2026-12-19 03:20:00, Info                  CBS    Count of times corruption detected: 0'
        )
        @(Find-UFCbsCorruption -Lines $lines).Count | Should -Be 0
    }
    It 'trusts the latest finished scan over older marker lines' {
        $damage = ConvertFrom-UFCbsLog -Lines @('Checking System Update Readiness.', 'Summary:', 'Operation result: 0x00000000', 'Total Detected Corruption: 0')
        $store = [pscustomobject]@{ DismHealth = 'Healthy'; DismExit = '0x00000000'; CbsMarkers = @('CSI Payload Corrupt amd64_old\x.dll'); Damage = $damage }
        Invoke-UFAnalysis -Facts (New-TestFacts @{ Store = $store }) | Where-Object Id -EQ 'STORE-CBS-MARKERS' | Should -BeNullOrEmpty
    }
}

Describe 'HTML report' {
    It 'escapes untrusted text' {
        $facts = New-TestFacts
        $f = @(New-UFFinding -Id 'X' -Severity Warning -Category 'T' -Title '<script>alert(1)</script>')
        $r = New-UFReport -Facts $facts -Findings $f
        $html = ConvertTo-UFHtml -Report $r
        $html | Should -Not -Match '<script>alert'
        $html | Should -Match '&lt;script&gt;'
    }
}

Describe 'Supported platforms' {
    It 'accepts <Name>' -ForEach @(
        @{ Name = 'Windows 11 21H2'; Build = 22000; Type = 'Client' }
        @{ Name = 'Windows 11 24H2'; Build = 26100; Type = 'Client' }
        @{ Name = 'Windows Server 2022'; Build = 20348; Type = 'Server' }
        @{ Name = 'Windows Server 2025 Core'; Build = 26100; Type = 'Server Core' }
    ) {
        (Test-UFSupportedPlatform -Platform ([pscustomobject]@{ Build = $Build; InstallType = $Type })).Supported | Should -BeTrue
    }
    It 'refuses <Name>' -ForEach @(
        @{ Name = 'Windows 10 22H2'; Build = 19045; Type = 'Client' }
        @{ Name = 'Windows Server 2019'; Build = 17763; Type = 'Server' }
        @{ Name = 'Windows Server 2016'; Build = 14393; Type = 'Server' }
    ) {
        $r = Test-UFSupportedPlatform -Platform ([pscustomobject]@{ Build = $Build; InstallType = $Type })
        $r.Supported | Should -BeFalse
        $r.Reason | Should -Match 'Windows 11 and Windows Server 2022'
    }
}

Describe 'CBS.log manifest analysis' {
    BeforeAll {
        $script:cbs = @(
            '2026-12-01 10:00:00, Info  CBS    Checking System Update Readiness.'
            '2026-12-01 10:00:00, Info  CBS    (p)	CSI Payload Corrupt	(n)	amd64_microsoft-windows-old_31bf3856ad364e35_10.0.26100.1000_none_aaaa\old.dll'
            '2026-12-18 09:00:00, Info  CBS    Store corruption, manifest missing for package: Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2605.1.11'
            '2026-12-18 10:00:00, Info  CBS    Checking System Update Readiness.'
            '2026-12-18 10:05:00, Info  CBS    (p)	CSI Manifest Corrupt	(n)		wow64_microsoft-windows-audio-volumecontrol_31bf3856ad364e35_10.0.26100.2605_none_0123456789abcdef'
            '2026-12-18 10:05:00, Info  CBS    Repair failed: Missing replacement manifest.'
            '2026-12-18 10:05:01, Info  CBS    (p)	CSI Payload Corrupt	(n)		amd64_microsoft-windows-e..-modernappmgmtcsp_31bf3856ad364e35_10.0.26100.2605_none_1111\EnterpriseModernAppMgmtCSP.dll'
            '2026-12-18 10:05:01, Info  CBS    (Fixed)'
            '2026-12-18 10:05:02, Info  CBS    (p)	CBS MUM Missing	(n)		Package_for_KB5048667~31bf3856ad364e35~amd64~~26100.2605.1.11'
            '2026-12-18 10:05:02, Info  CBS    Repair failed: Missing replacement mum/cat pair.'
            '2026-12-18 10:06:00, Info  CBS    Summary:'
            '2026-12-18 10:06:00, Info  CBS    Operation: Detect and Repair'
            '2026-12-18 10:06:00, Info  CBS    Operation result: 0x800f081f'
            '2026-12-18 10:06:00, Info  CBS    Total Detected Corruption:	3'
            '2026-12-18 10:06:00, Info  CBS    	CSI Manifest Corruption:	1'
            '2026-12-18 10:06:00, Info  CBS    	CSI Payload Corruption:	1'
            '2026-12-18 10:06:00, Info  CBS    Total Repaired Corruption:	1'
        )
        $script:parsed = ConvertFrom-UFCbsLog -Lines $cbs
    }
    It 'reads only the latest scan for corruption entries' {
        $parsed.Entries.Identity | Should -Not -Contain 'amd64_microsoft-windows-old_31bf3856ad364e35_10.0.26100.1000_none_aaaa\old.dll'
    }
    It 'finds a corrupt manifest with its build and UBR' {
        $m = $parsed.Entries | Where-Object Kind -EQ 'ManifestCorrupt'
        $m.Build | Should -Be 26100
        $m.Ubr | Should -Be 2605
        $m.Arch | Should -Be 'wow64'
        $m.RepairFailed | Should -Match 'Missing replacement manifest'
        $m.Fixed | Should -BeFalse
    }
    It 'marks fixed payloads as fixed' {
        ($parsed.Entries | Where-Object Kind -EQ 'PayloadCorrupt').Fixed | Should -BeTrue
    }
    It 'finds a missing MUM and pulls the KB out of the package name' {
        $m = $parsed.Entries | Where-Object Kind -EQ 'MumMissing'
        $m.Kb | Should -Be 'KB5048667'
        $m.Ubr | Should -Be 2605
    }
    It 'finds packages whose manifest is missing (0x800F0831)' {
        $m = $parsed.Entries | Where-Object Kind -EQ 'PackageManifestMissing'
        $m.Identity | Should -Match 'RollupFix'
        $m.Build | Should -Be 26100
        $m.Ubr | Should -Be 2605
    }
    It 'reads the repair summary' {
        $parsed.Summary.OperationResult | Should -Be '0x800F081F'
        $parsed.Summary.TotalDetected | Should -Be 3
        $parsed.Summary.TotalRepaired | Should -Be 1
    }
    It 'counts only unfixed items as remaining' {
        @($parsed.Unfixed).Count | Should -Be 3
    }
    It 'reads the exact layout from Microsoft''s article, where (Fixed) follows (w) on the same line' {
        $lines = @(
            'Checking System Update Readiness.'
            '    (p)      CSI Payload Corrupt              (n)           amd64_microsoft-windows-a..modernappmanagement_31bf3856ad364e35_10.0.19045.3636_none_23b3b3ece690d77b\EnterpriseModernAppMgmtCSP.dll'
            '       (p)    CBS MUM Missing                         (n)                 Microsoft-Windows-Client-Features-Package~31bf3856ad364e35~amd64~~10.0.19045.4291'
            '       (p)    CSI Manifest Corrupt             (w)    (Fixed)       wow64_microsoft-windows-audio-mmecore-acm_31bf3856ad364e35_10.0.19045.1_none_a12b40f4b4c7b751'
            '    (p)      CSI Manifest Corrupt          (n)                    wow64_microsoft-windows-audio-volumecontrol_31bf3856ad364e35_10.0.19045.3636_none_4514b27cf12f35d5'
        )
        $p = ConvertFrom-UFCbsLog -Lines $lines
        @($p.Entries).Count | Should -Be 4
        $fixed = $p.Entries | Where-Object Fixed
        @($fixed).Count | Should -Be 1
        $fixed.Identity | Should -Be 'wow64_microsoft-windows-audio-mmecore-acm_31bf3856ad364e35_10.0.19045.1_none_a12b40f4b4c7b751'
        ($p.Entries | Where-Object Kind -EQ 'MumMissing').Fixed | Should -BeFalse
        ($p.Entries | Where-Object Kind -EQ 'MumMissing').Ubr | Should -Be 4291
    }
    It 'reads Server 2025 lines with no flag column, and a later (w) (Fixed) line for the same item' {
        $lines = @(
            '2026-08-20 01:10:00, Info                  CBS    Checking System Update Readiness.'
            '2026-08-20 01:20:27, Info                  CBS    (p)	CSI Payload Corrupt			amd64_microsoft-windows-t..enseserver-tlsbrand_31bf3856ad364e35_10.0.26100.32230_none_0f1e2d3c4b5a6978\tls_branding_config.xml'
            '2026-08-20 01:20:27, Info                  CBS    (p)	CSI Payload Corrupt			amd64_microsoft-windows-t..enseserver-lrwizdll_31bf3856ad364e35_10.0.26100.32230_none_8796a5b4c3d2e1f0\lrwizdll.dll'
            '2026-08-20 01:20:27, Info                  CBS    (p)	CSI Payload Corrupt	(w)	(Fixed)	amd64_microsoft-windows-t..enseserver-tlsbrand_31bf3856ad364e35_10.0.26100.32230_none_0f1e2d3c4b5a6978\tls_branding_config.xml'
            '2026-08-20 01:20:27, Info                  CBS    (p)	CSI Payload Corrupt			amd64_microsoft-windows-t..enseserver-lrwizdll_31bf3856ad364e35_10.0.26100.32230_none_8796a5b4c3d2e1f0\lrwizdll.dll'
            '2026-08-20 01:20:27, Info                  CBS    Repair failed: Missing replacement payload.'
        )
        $p = ConvertFrom-UFCbsLog -Lines $lines
        @($p.Entries).Count | Should -Be 2
        @($p.Unfixed).Count | Should -Be 1
        $p.Unfixed[0].Identity | Should -Match 'lrwizdll\.dll$'
        $p.Unfixed[0].RepairFailed | Should -Match 'Missing replacement payload'
        $p.Unfixed[0].Build | Should -Be 26100
        $p.Unfixed[0].Ubr | Should -Be 32230
        $p.Unfixed[0].Time | Should -Be ([datetime] '2026-08-20 01:20:27')
    }
    It 'reads single-spaced lines without a flag column' {
        $p = ConvertFrom-UFCbsLog -Lines @('(p) CSI Payload Corrupt amd64_microsoft-windows-x_31bf3856ad364e35_10.0.22631.4602_none_1\x.dll', '(p) CBS MUM Missing Microsoft-Windows-Foo-Package~31bf3856ad364e35~amd64~~10.0.22631.4602')
        ($p.Entries | Where-Object Kind -EQ 'PayloadCorrupt').Identity | Should -Be 'amd64_microsoft-windows-x_31bf3856ad364e35_10.0.22631.4602_none_1\x.dll'
        ($p.Entries | Where-Object Kind -EQ 'MumMissing').Identity | Should -Be 'Microsoft-Windows-Foo-Package~31bf3856ad364e35~amd64~~10.0.22631.4602'
    }
    It 'raises findings and plans ManifestRepair instead of plain DISM' {
        $store = [pscustomobject]@{ DismHealth = 'Repairable'; DismExit = '0x00000000'; CbsMarkers = @(); Damage = $parsed }
        $findings = Invoke-UFAnalysis -Facts (New-TestFacts @{ Store = $store })
        $findings.Id | Should -Contain 'CBS-MANIFEST-CORRUPT'
        $findings.Id | Should -Contain 'CBS-PACKAGE-MANIFEST-MISSING'
        $plan = Get-UFRepairPlan -Findings $findings
        $plan.Selected.Id | Should -Contain 'ManifestRepair'
        $plan.Selected.Id | Should -Not -Contain 'DismRestore'
    }
}

Describe 'Repair sources' {
    It 'maps build and UBR to a KB from a release information page' {
        $html = '<table><tr><td>LTSC</td><td>2026-12 B</td><td>2026-12-08</td><td>26100.34029</td><td><a href="https://support.microsoft.com/help/5134635">KB5134635</a></td></tr>' +
        '<tr><td>LTSC</td><td>2026-12 B</td><td>2026-12-08</td><td>20348.6016</td><td><a href="https://support.microsoft.com/help/5133464">KB5133464</a></td></tr></table>'
        $rows = ConvertFrom-UFReleaseInfo -Html $html
        ($rows | Where-Object { $_.Build -eq 20348 -and $_.Ubr -eq 6016 }).Kb | Should -Be 'KB5133464'
        ($rows | Where-Object { $_.Build -eq 26100 }).Kb | Should -Be 'KB5134635'
    }
    It 'parses catalog search results and picks the right product' {
        $html = @'
<a id='11111111-2222-3333-4444-555555555555_link' href="javascript:void(0);" onclick='goToDetails("11111111-2222-3333-4444-555555555555");'>
 2026-12 Cumulative Update for Windows 11, version 24H2 for arm64-based Systems (KB5135566)
</a>
<a id='aaaaaaaa-2222-3333-4444-555555555555_link' href="javascript:void(0);" onclick='goToDetails("aaaaaaaa-2222-3333-4444-555555555555");'>
 2026-12 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5135566)
</a>
<a id='bbbbbbbb-2222-3333-4444-555555555555_link' href="javascript:void(0);">2026-12 Dynamic Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5135566)</a>
'@
        $rows = ConvertFrom-UFCatalogSearch -Html $html
        @($rows).Count | Should -Be 3
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64').UpdateId | Should -Be 'aaaaaaaa-2222-3333-4444-555555555555'
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'ARM64').UpdateId | Should -Be '11111111-2222-3333-4444-555555555555'
        Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' -Server | Should -BeNullOrEmpty
    }
    It 'reads every file URL from the download dialog, including checkpoints' {
        $html = "downloadInformation[0].files[0].url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows11.0-kb5135566-x64_abc.msu';" +
        "downloadInformation[0].files[1].url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/updt/2024/09/windows11.0-kb5043080-x64_def.msu';"
        $u = ConvertFrom-UFCatalogDialog -Html $html
        @($u).Count | Should -Be 2
        $u[1] | Should -Match 'kb5043080'
    }
    It 'finds the update that shipped a component version even when it is not an exact release' {
        $rows = @(
            [pscustomobject]@{ Build = 26100; Ubr = 1742; Kb = 'KB5043080' }
            [pscustomobject]@{ Build = 26100; Ubr = 2605; Kb = 'KB5048667' }
            [pscustomobject]@{ Build = 26100; Ubr = 2894; Kb = 'KB5050009' }
            [pscustomobject]@{ Build = 20348; Ubr = 2900; Kb = 'KB5099999' }
        )
        (Select-UFReleaseRow -Rows $rows -Build 26100 -Ubr 2605).Kb | Should -Be 'KB5048667'
        Select-UFReleaseRow -Rows $rows -Build 26100 -Ubr 2700 | Should -BeNullOrEmpty
        (Select-UFReleaseRow -Rows $rows -Build 26100 -Ubr 2700 -Mode AtLeast).Kb | Should -Be 'KB5050009'
        (Select-UFReleaseRow -Rows $rows -Build 26100 -Ubr 2700 -Mode AtMost).Kb | Should -Be 'KB5048667'
        Select-UFReleaseRow -Rows $rows -Build 26100 -Ubr 3000 -Mode AtLeast | Should -BeNullOrEmpty
    }
    It 'still finds the update when the catalog answers in another language (seen from a runner in Japan)' {
        # Japanese text built from escapes so this file stays ASCII.
        $lcu = [regex]::Unescape('\u30d9\u30fc\u30b9 \u30b7\u30b9\u30c6\u30e0\u7528\u306e\u7d2f\u7a4d\u66f4\u65b0\u30d7\u30ed\u30b0\u30e9\u30e0')
        $dyn = [regex]::Unescape('\u30d9\u30fc\u30b9 \u30b7\u30b9\u30c6\u30e0\u7528\u306e\u52d5\u7684\u7d2f\u7a4d\u66f4\u65b0\u30d7\u30ed\u30b0\u30e9\u30e0')
        $rows = @(
            [pscustomobject]@{ UpdateId = 'd'; Title = "2026-12 Microsoft server operating system version 24H2 x64 $dyn (KB5143580) (26100.34034)" }
            [pscustomobject]@{ UpdateId = 'j'; Title = "2026-12 Microsoft server operating system version 24H2 x64 $lcu (KB5143580) (26100.34034)" }
            [pscustomobject]@{ UpdateId = 'a'; Title = "2026-12 Microsoft server operating system version 24H2 ARM64 $lcu (KB5143580) (26100.34034)" }
        )
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' -Server -DisplayVersion '24H2').UpdateId | Should -Be 'j'
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'ARM64' -Server).UpdateId | Should -Be 'a'
        Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' | Should -BeNullOrEmpty
    }
    It 'still finds the update when the catalog answers in Dutch and glues the architecture to a word' {
        # Exact title the Server 2025 runner got from the catalog in December 2026 ("voorx64").
        $rows = @(
            [pscustomobject]@{ UpdateId = 'n'; Title = '2026-12- Cumulatieve update voor op Microsoft server operating system version 24H2 voorx64 gebaseerde systemen (KB5143580) (26100.34034)' }
            [pscustomobject]@{ UpdateId = 'r'; Title = '2026-12- Cumulatieve update voor op Microsoft server operating system version 24H2 voorarm64 gebaseerde systemen (KB5143580) (26100.34034)' }
        )
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' -Server -DisplayVersion '24H2').UpdateId | Should -Be 'n'
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'ARM64' -Server).UpdateId | Should -Be 'r'
        Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' | Should -BeNullOrEmpty
    }
    It 'prefers the catalog row for the installed version when one KB serves two' {
        $rows = @(
            [pscustomobject]@{ UpdateId = 'a'; Title = '2026-12 Cumulative Update for Windows 11, version 25H2 for x64-based Systems (KB5135566)' }
            [pscustomobject]@{ UpdateId = 'b'; Title = '2026-12 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5135566)' }
        )
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' -DisplayVersion '24H2').UpdateId | Should -Be 'b'
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64' -DisplayVersion '25H2').UpdateId | Should -Be 'a'
        (Select-UFCatalogUpdate -Rows $rows -Architecture 'AMD64').UpdateId | Should -Be 'a'
    }
    It 'asks for enough free space to download and unpack an update' {
        Get-UFSpaceNeeded -DownloadBytes 3GB | Should -Be (14GB)
        Get-UFSpaceNeeded -DownloadBytes 0 | Should -Be (10GB)
    }
    It 'picks the update itself, not its checkpoint, for DISM /Add-Package' {
        $files = @('C:\w\KB5135566\windows11.0-kb5043080-x64_def.msu', 'C:\w\KB5135566\windows11.0-kb5135566-x64_abc.msu')
        Select-UFLcuFile -Files $files -Kb 'KB5135566' | Should -Be 'C:\w\KB5135566\windows11.0-kb5135566-x64_abc.msu'
        Select-UFLcuFile -Files @('C:\x\only.msu') -Kb 'KB1' | Should -Be 'C:\x\only.msu'
        Select-UFLcuFile -Files @('C:\x\kb51355660-x64.msu') -Kb 'KB5135566' | Should -Be 'C:\x\kb51355660-x64.msu'
    }
}

Describe 'Extra checks' {
    It 'finds hosts entries that block update servers' {
        $h = ConvertFrom-UFHosts -Lines @('# comment', '127.0.0.1 localhost', '0.0.0.0 download.windowsupdate.com', '0.0.0.0 fe2.update.microsoft.com # privacy tool', '# 0.0.0.0 ctldl.windowsupdate.com')
        @($h).Count | Should -Be 2
        $h[0].Line | Should -Be 3
    }
    It 'flags TLS 1.2 switched off' {
        $tls = [pscustomobject]@{ 'TLS 1.2' = [pscustomobject]@{ Enabled = 0; DisabledByDefault = 1 }; 'TLS 1.3' = [pscustomobject]@{ Enabled = $null; DisabledByDefault = $null }; WinHttpDefaultSecureProtocols = 0x80 }
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ Tls = $tls }) | Where-Object Id -EQ 'TLS-OFF'
        $f.Recommends | Should -Contain 'Tls'
        @($f.Evidence).Count | Should -Be 2
    }
    It 'spots a broken service registration' {
        $bad = [pscustomobject]@{ Name = 'wuauserv'; KeyExists = $true; ImagePath = '%systemroot%\system32\svchost.exe -k netsvcs -p'; ServiceDll = 'C:\evil\wuaueng2.dll'; ServiceDllExists = $true; ExpectedGroup = 'netsvcs'; ExpectedDll = 'wuaueng.dll'; ExpectedExe = $null }
        $good = [pscustomobject]@{ Name = 'wuauserv'; KeyExists = $true; ImagePath = '%systemroot%\system32\svchost.exe -k netsvcs -p'; ServiceDll = '%systemroot%\system32\wuaueng.dll'; ServiceDllExists = $true; ExpectedGroup = 'netsvcs'; ExpectedDll = 'wuaueng.dll'; ExpectedExe = $null }
        Test-UFServiceRegistryBroken -State $bad | Should -BeTrue
        Test-UFServiceRegistryBroken -State $good | Should -BeFalse
    }
    It 'suggests hiding a driver update that keeps failing' {
        $hist = [pscustomobject]@{ Available = $true; Items = @(
                [pscustomobject]@{ Date = (Get-Date); Title = 'Intel - Display - 31.0.101'; Result = 'Failed'; HResult = '0x80070103' }
                [pscustomobject]@{ Date = (Get-Date).AddDays(-1); Title = 'Intel - Display - 31.0.101'; Result = 'Failed'; HResult = '0x80070103' }
            )
        }
        @(Get-UFHideCandidates -History $hist).Count | Should -Be 1
        (Get-UFRepairPlan -Findings (Invoke-UFAnalysis -Facts (New-TestFacts @{ History = $hist }))).Selected.Id | Should -Contain 'HideUpdate'
    }
    It 'decodes setup extended codes' {
        $p = ConvertFrom-UFSetupLog -Lines @('2026-12-01 Error SP Operation failed: 0xC1900101 - 0x4000D')
        $p.Codes.Keys | Should -Contain '0xC1900101 - 0x4000D'
        Get-UFSetupPhase -Extended '0x4000D' | Should -Match 'Second boot'
    }
    It 'ignores the harmless errors of a healthy installation log (seen on Server 2022)' {
        $lines = @(
            '2026-12-14 02:46:01, Error                        [setup.exe] Winre not found'
            '2026-12-14 02:46:01, Error                        [setup.exe] winreFindOemWinRe failed: 0x2'
            '2026-12-14 02:46:01, Error                        [setup.exe] FindWinReSourceImageAndPartition Error 0X2 while searching for OEM winre.wim'
            '2026-12-14 02:46:02, Error                        SP     Failed to open key; hr = 0x80070002'
        )
        $p = ConvertFrom-UFSetupLog -Lines $lines -Strict
        $p.Codes.Count | Should -Be 0
        $p.Samples | Should -BeNullOrEmpty
        (ConvertFrom-UFSetupLog -Lines $lines).Codes.Keys | Should -Contain '0x80070002'
        (ConvertFrom-UFSetupLog -Lines @('2026-12-14 Error SP Setup failed: 0xC1900208') -Strict).Codes.Keys | Should -Contain '0xC1900208'
    }
    It 'treats "do not connect" without WSUS as information only' {
        $policy = [pscustomobject]@{ UsesWsus = $false; WUServer = $null; UseWUServer = $null; NoAutoUpdate = $null; DisableWUAccess = $null; SetDisableUXWUAccess = $null; DoNotConnectToWU = 1; RepairContentServerSource = $null; PauseUpdatesExpiry = $null }
        $f = Invoke-UFAnalysis -Facts (New-TestFacts @{ Policy = $policy }) | Where-Object Id -EQ 'POLICY-DNC-NO-WSUS'
        $f.Severity | Should -Be 'Info'
        $f.Recommends | Should -BeNullOrEmpty
    }
}

Describe 'Full error coverage' {
    It 'names every Windows Update agent code in the table' {
        (Get-UFErrorInfo -Code '0x8024800C').Name | Should -Be 'WU_E_DS_LOCKTIMEOUTEXPIRED'
        (Get-UFErrorInfo -Code '0x8024800C').Repairs | Should -Contain 'ResetComponents'
    }
    It 'sends servicing codes to ManifestRepair' {
        (Get-UFErrorInfo -Code '0x800F0983').Repairs | Should -Contain 'ManifestRepair'
        (Get-UFErrorInfo -Code '0x800F0831').Repairs | Should -Contain 'ManifestRepair'
        (Get-UFErrorInfo -Code '0x800736CC').Repairs | Should -Contain 'ManifestRepair'
    }
    It 'gives driver codes the hide repair' {
        (Get-UFErrorInfo -Code '0x8024C008').Repairs | Should -Contain 'HideUpdate'
    }
    It 'gives any setup code SetupDiag' {
        (Get-UFErrorInfo -Code '0xC1900204').Repairs | Should -Contain 'SetupDiag'
    }
    It 'decodes BITS HTTP and Delivery Optimization facilities' {
        (Get-UFErrorInfo -Code '0x80190194').Facility | Should -Be 'BITS (HTTP)'
        (Get-UFErrorInfo -Code '0x80D02002').Name | Should -Be 'DO_E_DOWNLOAD_NO_PROGRESS'
    }
    It 'parses every line of the name table' {
        $lines = @($script:UFErrorNameText -split "`r?`n" | Where-Object { $_.Trim() })
        $script:UFErrorNames.Count | Should -Be $lines.Count
    }
    It 'only recommends repairs that exist, in every range rule' {
        $ids = (Get-UFRepairCatalog).Id
        foreach ($r in $script:UFErrorRanges) { foreach ($x in $r.Repairs) { $ids | Should -Contain $x -Because $r.Prefix } }
    }
}

Describe 'Service start values' {
    It 'maps registry start values to sc.exe words' {
        @(0..4 | ForEach-Object { ConvertTo-UFScStartMode -Start $_ }) | Should -Be @('boot', 'system', 'auto', 'demand', 'disabled')
        { ConvertTo-UFScStartMode -Start 7 } | Should -Throw
    }
}

Describe 'Error text from exception chains' {
    It 'keeps every distinct message and the Win32 code' {
        $w = New-Object System.ComponentModel.Win32Exception 1058
        $inner = New-Object System.InvalidOperationException ("Cannot start service BITS on computer '.'."), $w
        $outer = New-Object System.Exception ("Service 'BITS' cannot be started."), $inner
        $t = Get-UFExceptionText -Exception $outer
        $t | Should -Match "^Service 'BITS' cannot be started\. -> Cannot start service BITS"
        $t | Should -Match 'Win32 error 1058'
        Get-UFExceptionText -Exception $null | Should -Be ''
    }
}

Describe 'WSUS bypass' {
    It 'switches off WSUS, and the Internet block that comes with it, only on a WSUS client' {
        Get-UFWsusBypassPlan -Policy ([pscustomobject]@{ UseWUServer = $null; DoNotConnectToWU = 1 }) | Should -BeNullOrEmpty
        Get-UFWsusBypassPlan -Policy ([pscustomobject]@{ UseWUServer = 0; DoNotConnectToWU = $null }) | Should -BeNullOrEmpty
        $p = @(Get-UFWsusBypassPlan -Policy ([pscustomobject]@{ UseWUServer = 1; WUServer = 'http://wsus:8530'; DoNotConnectToWU = $null }))
        $p.Count | Should -Be 1
        $p[0].Name | Should -Be 'UseWUServer'
        $p[0].Key | Should -Be 'AU'
        $p[0].Current | Should -Be 1
        $p[0].Bypass | Should -Be 0
        $p = @(Get-UFWsusBypassPlan -Policy ([pscustomobject]@{ UseWUServer = 1; WUServer = 'http://wsus:8530'; DoNotConnectToWU = 1 }))
        @($p.Name) | Should -Be @('UseWUServer', 'DoNotConnectToWindowsUpdateInternetLocations')
    }
    It 'accepts the policy key itself (an empty sub key) for DoNotConnectToWindowsUpdateInternetLocations' {
        # The CI machines failed here: a mandatory [string] refused '' and the bypass could not lift or restore it.
        foreach ($v in @(Get-UFWsusBypassPlan -Policy ([pscustomobject]@{ UseWUServer = 1; DoNotConnectToWU = 1 }))) {
            if ($v.Key) { continue }
            { Set-UFPolicyDword -Key $v.Key -Name $v.Name -Value $v.Bypass -WhatIf } | Should -Not -Throw
        }
        $restored = '{"Values":[{"Key":"","Name":"DoNotConnectToWindowsUpdateInternetLocations","Current":1,"Bypass":0}]}' | ConvertFrom-Json
        { Set-UFPolicyDword -Key ([string] $restored.Values[0].Key) -Name $restored.Values[0].Name -Value $restored.Values[0].Current -WhatIf } | Should -Not -Throw
    }
    It 'switches WSUS back when the action fails, and bypasses only once when nested' {
        $fake = @{ Enabled = 0; Restored = 0; ActiveInside = $null }
        # No param block: the stubs take -Confirm:$false and -State into $args.
        function Enable-UFWsusBypass { $fake.Enabled++; [pscustomobject]@{ Values = @() } }
        function Restore-UFWsusBypass { $fake.Restored++ }
        { Invoke-UFWithWsusBypass -Bypass -Action { $fake.ActiveInside = $script:UFWsusBypassActive; throw 'install failed' } } | Should -Throw
        $fake.Enabled | Should -Be 1
        $fake.Restored | Should -Be 1
        $fake.ActiveInside | Should -Be $true
        $script:UFWsusBypassActive | Should -Be $false
        $out = Invoke-UFWithWsusBypass -Bypass -Action { Invoke-UFWithWsusBypass -Bypass -Action { 'inner' } }
        $out | Should -Be 'inner'
        $fake.Enabled | Should -Be 2
        $fake.Restored | Should -Be 2
        Invoke-UFWithWsusBypass -Action { 'plain' } | Should -Be 'plain'
        $fake.Enabled | Should -Be 2
    }
}

Describe 'Defender update failures' {
    It 'reads the HRESULT from MpCmdRun output, whose exit code is only 2' {
        $out = "Signature update started . . .`r`nService Version: 4.18.26110.10`r`nERROR: Signature Update failed with hr: 0x80070652"
        Get-UFMpUpdateCode -Text $out | Should -Be '0x80070652'
        Get-UFMpUpdateCode -Text 'Update failed: 0x8024402c' | Should -Be '0x8024402C'
        Get-UFMpUpdateCode -Text 'failed with -2147023278' | Should -Be '0x80070652'
        Get-UFMpUpdateCode -Text 'Signature update started . . .' | Should -BeNullOrEmpty
        Get-UFMpUpdateCode -Text $null | Should -BeNullOrEmpty
    }
}

Describe 'Pending restart details' {
    It 'counts files in PendingFileRenameOperations, not half entries' {
        Get-UFPendingRenameCount -Value @('\??\C:\a.tmp') | Should -Be 1
        Get-UFPendingRenameCount -Value @('\??\C:\a.tmp', '', '\??\C:\b.tmp', '!\??\C:\c.tmp') | Should -Be 2
        Get-UFPendingRenameCount -Value @() | Should -Be 0
    }
}

Describe 'Static checks over the source' {
    BeforeAll {
        $repo = Split-Path -Parent $PSScriptRoot
        $script:SrcFiles = @(Get-ChildItem -Path (Join-Path $repo 'src') -Recurse -Include '*.ps1', '*.psm1') +
            @(Get-Item -LiteralPath (Join-Path $repo 'WindowsUpdateRepair.ps1')) +
            @(Get-ChildItem -Path (Join-Path $repo 'tests/ci'), (Join-Path $repo 'tools') -Filter '*.ps1')
        $script:Defs = @{}
        $script:Parsed = @()
        foreach ($f in $script:SrcFiles) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref] $null, [ref] $null)
            $script:Parsed += , @($f.Name, $ast)
            foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $names = @()
                if ($fn.Body.ParamBlock) { $names += @($fn.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
                if ($fn.Parameters) { $names += @($fn.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
                $script:Defs[$fn.Name] = $names
            }
        }
        $script:CommonParams = 'Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm', 'ProgressAction'
    }
    It 'calls only tool functions that exist' {
        $bad = @(foreach ($p in $script:Parsed) {
                foreach ($c in $p[1].FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                    $n = $c.GetCommandName()
                    if ($n -match '^[A-Za-z]+-UF[A-Za-z]+$' -and -not $script:Defs.ContainsKey($n)) { '{0}:{1} {2}' -f $p[0], $c.Extent.StartLineNumber, $n }
                }
            })
        $bad | Should -BeNullOrEmpty
    }
    It 'passes only parameters that the called tool function defines' {
        $bad = @(foreach ($p in $script:Parsed) {
                foreach ($c in $p[1].FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                    $n = $c.GetCommandName()
                    if (-not $n -or -not $script:Defs.ContainsKey($n)) { continue }
                    foreach ($el in @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] })) {
                        $m = @(@($script:Defs[$n]) + $script:CommonParams | Where-Object { $_ -like ($el.ParameterName + '*') })
                        if ($m.Count -eq 0 -or ($m.Count -gt 1 -and $m -notcontains $el.ParameterName)) { '{0}:{1} {2} -{3}' -f $p[0], $el.Extent.StartLineNumber, $n, $el.ParameterName }
                    }
                }
            })
        $bad | Should -BeNullOrEmpty
    }
    It 'never counts into an outer variable from a step action, which runs in its own scope' {
        # "$ok++" inside Invoke-UFStep -Action { } changes a copy, so "Re-enabled 0 of 1" was printed after a success.
        $bad = @(foreach ($p in $script:Parsed) {
                foreach ($c in $p[1].FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Invoke-UFStep' }, $true)) {
                    foreach ($sb in @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.ScriptBlockExpressionAst] })) {
                        $local = @($sb.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and $args[0].Operator -eq 'Equals' -and $args[0].Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
                                ForEach-Object { $_.Left.VariablePath.UserPath })
                        $changes = @($sb.FindAll({
                                    $n = $args[0]
                                    ($n -is [System.Management.Automation.Language.UnaryExpressionAst] -and $n.TokenKind -match 'PlusPlus|MinusMinus' -and $n.Child -is [System.Management.Automation.Language.VariableExpressionAst]) -or
                                    ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Operator -ne 'Equals' -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst])
                                }, $true))
                        foreach ($ch in $changes) {
                            $v = if ($ch -is [System.Management.Automation.Language.UnaryExpressionAst]) { $ch.Child } else { $ch.Left }
                            if ($v.VariablePath.IsUnqualified -and $local -notcontains $v.VariablePath.UserPath) { '{0}:{1} {2}' -f $p[0], $ch.Extent.StartLineNumber, $ch.Extent.Text }
                        }
                    }
                }
            })
        $bad | Should -BeNullOrEmpty
    }
    It 'recommends only repairs that exist, in every analyzer' {
        $ids = @((Get-UFRepairCatalog).Id)
        $bad = @(foreach ($p in $script:Parsed) {
                foreach ($c in $p[1].FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'New-UFFinding' }, $true)) {
                    $els = @($c.CommandElements)
                    for ($i = 0; $i -lt $els.Count - 1; $i++) {
                        if ($els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $els[$i].ParameterName -eq 'Recommends') {
                            foreach ($s in $els[$i + 1].FindAll({ $args[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $args[0].StringConstantType -ne 'BareWord' }, $true)) {
                                if ($ids -notcontains $s.Value) { '{0}:{1} {2}' -f $p[0], $s.Extent.StartLineNumber, $s.Value }
                            }
                        }
                    }
                }
            })
        $bad | Should -BeNullOrEmpty
    }
}

Describe 'End of servicing' {
    It 'reports <Name> as <Expect> on <Today>' -ForEach @(
        @{ Name = '23H2 Pro'; Platform = @{ Build = 22631; DisplayVersion = '23H2'; EditionId = 'Professional'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = 'OS-EOS' }
        @{ Name = '23H2 Enterprise'; Platform = @{ Build = 22631; DisplayVersion = '23H2'; EditionId = 'Enterprise'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = 'OS-EOS' }
        @{ Name = '23H2 Enterprise early'; Platform = @{ Build = 22631; DisplayVersion = '23H2'; EditionId = 'Enterprise'; InstallType = 'Client' }; Today = '2026-09-01'; Expect = 'OS-EOS-SOON' }
        @{ Name = '24H2 Home'; Platform = @{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'Core'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = 'OS-EOS' }
        @{ Name = '24H2 Education'; Platform = @{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'Education'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = '' }
        @{ Name = '24H2 Pro Education'; Platform = @{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'ProfessionalEducation'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = 'OS-EOS' }
        @{ Name = '25H2 Pro'; Platform = @{ Build = 26200; DisplayVersion = '25H2'; EditionId = 'Professional'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = '' }
        @{ Name = 'LTSC 2024'; Platform = @{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'EnterpriseS'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = '' }
        @{ Name = 'Server 2022'; Platform = @{ Build = 20348; DisplayVersion = '21H2'; EditionId = 'ServerDatacenter'; InstallType = 'Server' }; Today = '2026-12-19'; Expect = '' }
        @{ Name = 'Server 23H2'; Platform = @{ Build = 25398; DisplayVersion = '23H2'; EditionId = 'ServerDatacenter'; InstallType = 'Server Core' }; Today = '2026-12-19'; Expect = 'OS-EOS' }
        @{ Name = 'Server 2025'; Platform = @{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'ServerStandard'; InstallType = 'Server' }; Today = '2026-12-19'; Expect = '' }
        @{ Name = 'future build'; Platform = @{ Build = 29999; DisplayVersion = '27H2'; EditionId = 'Professional'; InstallType = 'Client' }; Today = '2026-12-19'; Expect = '' }
    ) {
        $f = @(Test-UFLifecycleFacts -Platform ([pscustomobject] $Platform) -Today ([datetime] $Today))
        if ($Expect) { $f.Id | Should -Be $Expect } else { $f | Should -BeNullOrEmpty }
    }
    It 'falls back to the build when DisplayVersion is missing' {
        $l = Get-UFLifecycle -Platform ([pscustomobject]@{ Build = 22000; DisplayVersion = $null; EditionId = 'Professional'; InstallType = 'Client' }) -Today ([datetime] '2026-12-19')
        $l.Known | Should -BeTrue
        $l.Expired | Should -BeTrue
        $l.End | Should -Be '2023-10-10'
    }
    It 'maps multi-session to the Enterprise timeline' {
        Get-UFServicingTrack -EditionId 'ServerRdsh' -InstallType 'Client' | Should -Be 'Enterprise'
        Get-UFServicingTrack -EditionId 'IoTEnterpriseS' | Should -Be 'IoTLtsc'
        Get-UFServicingTrack -EditionId 'ProfessionalWorkstation' | Should -Be 'HomePro'
    }
    It 'is part of the full analysis' {
        $facts = New-TestFacts -Override @{ Platform = [pscustomobject]@{ Build = 22631; Ubr = 6000; InstallType = 'Client'; EditionId = 'Professional'; DisplayVersion = '23H2'; Architecture = 'AMD64' } }
        (Invoke-UFAnalysis -Facts $facts).Id | Should -Contain 'OS-EOS'
    }
}

Describe 'Feature update holds' {
    It 'turns RedReason tokens into plain words' {
        $r = ConvertFrom-UFRedReason -RedReason 'TPM UEFISecureBoot CpuFms'
        $r | Should -Contain 'TPM 2.0 missing or off'
        $r | Should -Contain 'processor is not on the supported list'
        ConvertFrom-UFRedReason -RedReason 'None' | Should -BeNullOrEmpty
        ConvertFrom-UFRedReason -RedReason '' | Should -BeNullOrEmpty
    }
    It 'reports a safeguard hold on a newer target' {
        $i = [pscustomobject]@{ Target = 'GE25H2'; GatedBlockId = '56318982'; GatedBlockReason = ''; RedReason = 'None'; UpgEx = 'Yellow'; DestBuildNum = '26200'; SystemDriveTooFull = '0' }
        $f = @(Test-UFUpgradeFacts -Indicators @($i) -Platform ([pscustomobject]@{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'Enterprise'; InstallType = 'Client' }) -Today ([datetime] '2026-12-19'))
        $f.Count | Should -Be 1
        $f[0].Id | Should -Be 'FEATURE-SAFEGUARD-GE25H2'
        $f[0].Severity | Should -Be 'Info'
        $f[0].Evidence[0] | Should -Match '56318982'
    }
    It 'warns when the running version is already out of support' {
        $i = [pscustomobject]@{ Target = 'GE25H2'; GatedBlockId = 'None'; GatedBlockReason = ''; RedReason = 'TPM CpuFms'; UpgEx = 'Red'; DestBuildNum = '26200'; SystemDriveTooFull = '1' }
        $f = @(Test-UFUpgradeFacts -Indicators @($i) -Platform ([pscustomobject]@{ Build = 22631; DisplayVersion = '23H2'; EditionId = 'Professional'; InstallType = 'Client' }) -Today ([datetime] '2026-12-19'))
        $f.Count | Should -Be 1
        $f[0].Id | Should -Be 'FEATURE-HW-BLOCK-GE25H2'
        $f[0].Severity | Should -Be 'Warning'
        $f[0].Detail | Should -Match 'TPM 2.0'
        $f[0].Detail | Should -Match 'free space'
    }
    It 'ignores stale targets at or below the running build, and clean ones' {
        $old = [pscustomobject]@{ Target = 'NI23H2'; GatedBlockId = '41332279'; GatedBlockReason = ''; RedReason = 'TPM'; UpgEx = 'Red'; DestBuildNum = '22631'; SystemDriveTooFull = '0' }
        $clean = [pscustomobject]@{ Target = 'GE25H2'; GatedBlockId = 'None'; GatedBlockReason = 'None'; RedReason = 'None'; UpgEx = 'Green'; DestBuildNum = '26200'; SystemDriveTooFull = '0' }
        Test-UFUpgradeFacts -Indicators @($old, $clean) -Platform ([pscustomobject]@{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'Enterprise'; InstallType = 'Client' }) | Should -BeNullOrEmpty
    }
}

Describe 'Secure Boot certificate updates' {
    BeforeAll {
        function New-SbState {
            param($Enabled = $true, $Status = $null, $Err = $null, $ErrorEvent = $null, [object[]] $Events = @())
            [pscustomobject]@{ Enabled = $Enabled; Reason = ''; Status = $Status; Error = $Err; ErrorEvent = $ErrorEvent; Capable = $null; AvailableUpdates = $null; AvailableUpdatesPolicy = $null; Events = $Events }
        }
        function New-SbEvent { param([int] $Id, [int] $DaysAgo) [pscustomobject]@{ Id = $Id; Time = (Get-Date).AddDays(-$DaysAgo); Message = '' } }
    }
    It 'says nothing when Secure Boot is off or the update is done' {
        Test-UFSecureBootFacts -SecureBoot (New-SbState -Enabled $false) | Should -BeNullOrEmpty
        Test-UFSecureBootFacts -SecureBoot (New-SbState -Status 'Updated') | Should -BeNullOrEmpty
        Test-UFSecureBootFacts -SecureBoot (New-SbState -Events @((New-SbEvent 1801 9), (New-SbEvent 1808 2))) | Should -BeNullOrEmpty
    }
    It 'flags a device that has not started' {
        $f = Test-UFSecureBootFacts -SecureBoot (New-SbState -Status 'NotStarted')
        $f.Id | Should -Be 'SECUREBOOT-CERT-PENDING'
        $f.Recommends | Should -Contain 'SecureBootCerts'
    }
    It 'treats firmware errors as blocked, with no repair to retry' {
        $f = Test-UFSecureBootFacts -SecureBoot (New-SbState -Status 'InProgress' -Events @(New-SbEvent 1795 1))
        $f.Id | Should -Be 'SECUREBOOT-CERT-BLOCKED'
        $f.Recommends | Should -BeNullOrEmpty
        ($f.Advice -join ' ') | Should -Match 'firmware'
    }
    It 'treats a BitLocker block as blocked and says how to get past it' {
        $f = Test-UFSecureBootFacts -SecureBoot (New-SbState -Events @(New-SbEvent 1032 1))
        $f.Id | Should -Be 'SECUREBOOT-CERT-BLOCKED'
        ($f.Advice -join ' ') | Should -Match 'Suspend-BitLocker'
    }
    It 'offers the repair when the update fails in a way Windows can retry' {
        $f = Test-UFSecureBootFacts -SecureBoot (New-SbState -Status 'InProgress' -Err 2147942402 -ErrorEvent 1796)
        $f.Id | Should -Be 'SECUREBOOT-CERT-FAILED'
        $f.Evidence | Should -Contain 'Error: 0x80070002'
        $f.Recommends | Should -Contain 'SecureBootCerts'
    }
    It 'asks for a restart when one is pending' {
        (Test-UFSecureBootFacts -SecureBoot (New-SbState -Status 'InProgress')).Id | Should -Be 'SECUREBOOT-CERT-RESTART'
        (Test-UFSecureBootFacts -SecureBoot (New-SbState -Events @(New-SbEvent 1800 1))).Id | Should -Be 'SECUREBOOT-CERT-RESTART'
    }
    It 'notices a failure after an earlier success' {
        (Get-UFSecureBootVerdict -SecureBoot (New-SbState -Status 'Updated' -Events @((New-SbEvent 1808 9), (New-SbEvent 1796 1)))).State | Should -Be 'Failing'
    }
    It 'keeps the repair opt-in only' {
        $r = Get-UFRepairCatalog | Where-Object Id -EQ 'SecureBootCerts'
        $r.Manual | Should -BeTrue
        $r.Reversible | Should -BeFalse
        (Get-UFRepairPlan -Findings @() -All -Level Deep).Selected.Id | Should -Not -Contain 'SecureBootCerts'
    }
}

Describe 'Microsoft Defender update failures' {
    BeforeAll {
        function New-H { param([string] $Title, [string] $Result, [int] $DaysAgo, [string] $Code = '0x80070643') [pscustomobject]@{ Date = (Get-Date).AddDays(-$DaysAgo); Title = $Title; Operation = 'Install'; Result = $Result; HResult = $Code; Kb = $null } }
        $script:Sig = 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.1234.0) - Current Channel (Broad)'
    }
    It 'finds recent failures with no later success' {
        $h = [pscustomobject]@{ Available = $true; Items = @((New-H $script:Sig 'Failed' 1), (New-H $script:Sig 'Failed' 3 '0x80240022'), (New-H $script:Sig 'Succeeded' 10)) }
        $f = Test-UFDefenderFacts -History $h
        $f.Id | Should -Be 'DEFENDER-UPDATE'
        $f.Recommends | Should -Contain 'DefenderUpdate'
        $f.Detail | Should -Match '0x80240022'
    }
    It 'stays quiet once a later Defender update succeeded' {
        $h = [pscustomobject]@{ Available = $true; Items = @((New-H $script:Sig 'Failed' 3), (New-H $script:Sig 'Succeeded' 1)) }
        Test-UFDefenderFacts -History $h | Should -BeNullOrEmpty
    }
    It 'ignores old failures and other updates' {
        $h = [pscustomobject]@{ Available = $true; Items = @((New-H $script:Sig 'Failed' 60), (New-H '2026-12 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5070000)' 'Failed' 1)) }
        Test-UFDefenderFacts -History $h | Should -BeNullOrEmpty
    }
    It 'also covers the antimalware platform update' {
        $h = [pscustomobject]@{ Available = $true; Items = @(New-H 'Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.25110.5)' 'Failed' 2) }
        (Test-UFDefenderFacts -History $h).Id | Should -Be 'DEFENDER-UPDATE'
    }
}

Describe 'Memory and page file' {
    BeforeAll {
        function New-Mem {
            param([bool] $Auto = $false, [int64] $PfMB = 0, [int64] $Ram = 8GB, [int64] $FreeCommit = 6GB)
            [pscustomobject]@{
                TotalPhysicalBytes = $Ram; FreePhysicalBytes = 2GB; CommitLimitBytes = $Ram + $PfMB * 1MB; FreeCommitBytes = $FreeCommit; AutomaticPageFile = $Auto
                PageFiles = @(if ($PfMB) { [pscustomobject]@{ Name = 'C:\pagefile.sys'; AllocatedMB = $PfMB; CurrentMB = 10 } })
                Settings = @()
            }
        }
    }
    It 'flags a page file that is turned off' {
        $f = Test-UFMemoryFacts -Memory (New-Mem)
        $f.Id | Should -Be 'MEM-NO-PAGEFILE'
        $f.Recommends | Should -Contain 'PageFile'
    }
    It 'flags a tiny fixed page file on a small machine only' {
        (Test-UFMemoryFacts -Memory (New-Mem -PfMB 256)).Id | Should -Be 'MEM-SMALL-PAGEFILE'
        Test-UFMemoryFacts -Memory (New-Mem -PfMB 256 -Ram 32GB) | Should -BeNullOrEmpty
    }
    It 'says nothing when Windows manages the page file' {
        Test-UFMemoryFacts -Memory (New-Mem -Auto $true -PfMB 4096) | Should -BeNullOrEmpty
    }
    It 'warns when committable memory is nearly gone' {
        (Test-UFMemoryFacts -Memory (New-Mem -Auto $true -PfMB 4096 -FreeCommit 200MB)).Id | Should -Be 'MEM-COMMIT-LOW'
    }
    It 'sends out-of-memory codes to the page file repair' {
        (Get-UFErrorInfo -Code '0x8007000E').Repairs | Should -Contain 'PageFile'
        (Get-UFErrorInfo -Code '0x800705AF').Repairs | Should -Contain 'PageFile'
    }
}

Describe 'Version pinning and deferral policies' {
    BeforeAll {
        $script:Pro23 = [pscustomobject]@{ Build = 22631; DisplayVersion = '23H2'; EditionId = 'Professional'; InstallType = 'Client' }
        $script:Ent24 = [pscustomobject]@{ Build = 26100; DisplayVersion = '24H2'; EditionId = 'Enterprise'; InstallType = 'Client' }
    }
    It 'warns about a pin to an out-of-support version' {
        $f = Test-UFTargetVersionFacts -Policy ([pscustomobject]@{ TargetReleaseVersion = '23H2'; TargetReleaseVersionOn = 1; TargetProductVersion = 'Windows 11' }) -Platform $script:Pro23 -Today ([datetime] '2026-12-19')
        $f.Id | Should -Be 'POLICY-PIN-EOS'
        $f.Severity | Should -Be 'Warning'
    }
    It 'reports a pin to a supported version as information' {
        $f = Test-UFTargetVersionFacts -Policy ([pscustomobject]@{ TargetReleaseVersion = '24H2'; TargetReleaseVersionOn = 1; TargetProductVersion = 'Windows 11' }) -Platform $script:Ent24 -Today ([datetime] '2026-12-19')
        $f.Id | Should -Be 'POLICY-PIN'
    }
    It 'ignores a version value whose switch is off' {
        Test-UFTargetVersionFacts -Policy ([pscustomobject]@{ TargetReleaseVersion = '23H2'; TargetReleaseVersionOn = 0 }) -Platform $script:Pro23 -Today ([datetime] '2026-12-19') | Should -BeNullOrEmpty
    }
    It 'flags a Windows 10 product version on Windows 11' {
        (Test-UFTargetVersionFacts -Policy ([pscustomobject]@{ TargetProductVersion = 'Windows 10' }) -Platform $script:Ent24).Id | Should -Be 'POLICY-PIN-WIN10'
    }
    It 'explains deferrals' {
        $ids = (Test-UFTargetVersionFacts -Policy ([pscustomobject]@{ DeferQualityUpdatesDays = 14; DeferFeatureUpdatesDays = 365 }) -Platform $script:Ent24).Id
        $ids | Should -Contain 'POLICY-DEFER-QUALITY'
        $ids | Should -Contain 'POLICY-DEFER-FEATURE'
    }
}

Describe 'Enablement-package releases share one servicing branch' {
    BeforeAll {
        $script:Rel = @(
            [pscustomobject]@{ Build = 26200; Ubr = 10251; Kb = 'KB5143579'; Type = '2026-12 B' }
            [pscustomobject]@{ Build = 26100; Ubr = 10251; Kb = 'KB5143579'; Type = '2026-12 B' }
            [pscustomobject]@{ Build = 26200; Ubr = 9900; Kb = 'KB5140001'; Type = '2026-11 B' }
            [pscustomobject]@{ Build = 22631; Ubr = 6200; Kb = 'KB5050002'; Type = '2025-11 B' }
            [pscustomobject]@{ Build = 22621; Ubr = 6000; Kb = 'KB5050001'; Type = '2025-10 B' }
        )
    }
    It 'treats 24H2/25H2 and 22H2/23H2 as siblings, and nothing else' {
        Test-UFSameServicing -Build 26200 -Other 26100 | Should -BeTrue
        Test-UFSameServicing -Build 22631 -Other 22621 | Should -BeTrue
        Test-UFSameServicing -Build 26100 -Other 26100 | Should -BeTrue
        Test-UFSameServicing -Build 26100 -Other 22631 | Should -BeFalse
        Test-UFSameServicing -Build 20348 -Other 26100 | Should -BeFalse
    }
    It 'finds the KB for a 10.0.26100 component on a 25H2 PC' {
        (Select-UFReleaseRowAny -Rows $script:Rel -Build 26100 -Ubr 10251 -Mode AtLeast).Kb | Should -Be 'KB5143579'
    }
    It 'falls back to the sibling when the component build has no rows any more' {
        (Select-UFReleaseRowAny -Rows $script:Rel -Build 22621 -Ubr 6200 -Mode AtMost).Kb | Should -Be 'KB5050002'
    }
    It 'prefers an exact sibling match over a nearby row of the same build' {
        $rows = @($script:Rel | Where-Object { -not ($_.Build -eq 26100 -and $_.Ubr -eq 10251) }) + [pscustomobject]@{ Build = 26100; Ubr = 9000; Kb = 'KB5139999'; Type = '2026-10 B' }
        (Select-UFReleaseRow -Rows $rows -Build 26100 -Ubr 10251 -Mode AtMost).Kb | Should -Be 'KB5139999'
        (Select-UFReleaseRowAny -Rows $rows -Build 26100 -Ubr 10251 -Mode AtMost).Kb | Should -Be 'KB5143579'
    }
}

Describe 'Opt-in repairs' {
    It 'never runs an opt-in repair just because a finding suggests it, at any level' {
        $f = New-UFFinding -Id 'SECUREBOOT-CERT-PENDING' -Severity Warning -Category 'Secure Boot' -Title 'x' -Recommends @('SecureBootCerts', 'PolicyReset', 'WsusIdentity')
        foreach ($lvl in 'Standard', 'Deep') {
            $plan = Get-UFRepairPlan -Findings @($f) -Level $lvl
            $plan.Selected.Id | Should -Not -Contain 'SecureBootCerts'
            $plan.Selected.Id | Should -Not -Contain 'WsusIdentity'
            $plan.Selected.Id | Should -Not -Contain 'PolicyReset'
            ($plan.Deferred | Where-Object Id -EQ 'SecureBootCerts').Why | Should -Match '-Only SecureBootCerts'
        }
    }
    It 'runs it when named with -Only' {
        (Get-UFRepairPlan -Only @('SecureBootCerts') -Level Standard).Selected.Id | Should -Contain 'SecureBootCerts'
    }
}

Describe 'Undo after a partial failure' {
    It 'keeps the run open, and a second undo retries only what failed' {
        $root = Join-Path ([IO.Path]::GetTempPath()) ('wur-undo-' + [guid]::NewGuid().ToString('N'))
        $runDir = Join-Path $root 'runs/20261219-010101'
        New-Item -ItemType Directory -Path $runDir -Force | Out-Null
        @{ RunId = '20261219-010101'; Changes = @(
                @{ Type = 'Fake'; RepairId = 'A'; Name = 'first' }
                @{ Type = 'Fake'; RepairId = 'B'; Name = 'second' }
            ) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $runDir 'undo-manifest.json')
        # Stand-ins for the parts that need Windows; PowerShell resolves these from the caller's scope.
        function Assert-UFSupportedPlatform { }
        function Test-UFIsAdmin { $true }
        function Get-UFDataRoot { $root }
        $fake = @{ Calls = New-Object System.Collections.ArrayList; FailSecond = $true }
        function Invoke-UFUndoChange { param($Change) [void] $fake.Calls.Add($Change.Name); if ($Change.Name -eq 'second' -and $fake.FailSecond) { throw 'locked' }; "put back $($Change.Name)" }
        try {
            $r1 = @(Undo-WindowsUpdateRepair -Force)
            ($r1 | Where-Object RepairId -EQ 'B').Status | Should -Be 'Failed'
            ($r1 | Where-Object RepairId -EQ 'A').Status | Should -Be 'Done'
            (Get-UFRunList -Root $root)[0].Undone | Should -BeFalse
            $fake.Calls.Clear()
            $fake.FailSecond = $false
            $r2 = @(Undo-WindowsUpdateRepair -Force)
            @($fake.Calls) | Should -Be @('second')
            ($r2 | Where-Object RepairId -EQ 'A').Status | Should -Be 'Skipped'
            (Get-UFRunList -Root $root)[0].Undone | Should -BeTrue
        } finally {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Check: missing updates and why they are not installing' {
    BeforeAll {
        function New-Missing { param([string] $Title, [string] $Kb, [bool] $Downloaded = $false) [pscustomobject]@{ Title = $Title; Kb = $Kb; UpdateId = [guid]::NewGuid().ToString(); Classification = 'Security Updates'; Severity = 'Critical'; SizeMB = 900; Downloaded = $Downloaded; Driver = $false; Released = (Get-Date).AddDays(-5) } }
        function New-Hist { param([string] $Title, [string] $Kb, [string] $Result, [int] $DaysAgo, [string] $Code = '0x800F0922') [pscustomobject]@{ Date = (Get-Date).AddDays(-$DaysAgo); Title = $Title; Operation = 'Install'; Result = $Result; HResult = $Code; Kb = $Kb } }
        $script:Cu = '2026-12 Cumulative Update for Windows 11, version 25H2 for x64-based Systems (KB5143579)'
        $script:Net = '2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 25H2 for x64 (KB5070001)'
        $script:Drv = 'Realtek Semiconductor Corp. - Extension - 10.0.26100.1'
    }
    It 'explains a missing update that keeps failing with its last code' {
        $h = [pscustomobject]@{ Available = $true; Items = @((New-Hist $script:Cu 'KB5143579' 'Failed' 1), (New-Hist $script:Cu 'KB5143579' 'Failed' 3 '0x800F081F')) }
        $c = @(Resolve-UFMissingUpdateCause -Missing @(New-Missing $script:Cu 'KB5143579') -History $h)
        $c[0].Status | Should -Be 'Failing'
        $c[0].Failures | Should -Be 2
        $c[0].LastCode | Should -Be '0x800F0922'
        $c[0].Why | Should -Match '^0x800F0922'
        $c[0].Repairs | Should -Not -BeNullOrEmpty
    }
    It 'ignores failures from before the last success' {
        $h = [pscustomobject]@{ Available = $true; Items = @((New-Hist $script:Cu 'KB5143579' 'Failed' 9), (New-Hist $script:Cu 'KB5143579' 'Succeeded' 5 '0x00000000')) }
        (Resolve-UFMissingUpdateCause -Missing @(New-Missing $script:Cu 'KB5143579') -History $h).Status | Should -Be 'NotTried'
    }
    It 'names what holds back an update that has not failed' {
        $f = @(New-UFFinding -Id 'POLICY-PAUSED' -Severity Warning -Category 'Policy' -Title 'Paused')
        $c = Resolve-UFMissingUpdateCause -Missing @(New-Missing $script:Net 'KB5070001') -History $null -Findings $f
        $c.Status | Should -Be 'NotTried'
        $c.Why | Should -Match 'paused'
        $pending = @(New-UFFinding -Id 'REBOOT-PENDING' -Severity Warning -Category 'Reboot' -Title 'Restart'), $f[0]
        (Resolve-UFMissingUpdateCause -Missing @(New-Missing $script:Net 'KB5070001' $true) -Findings $pending).Why | Should -Match 'restart is pending'
    }
    It 'matches updates without a KB by title' {
        $h = [pscustomobject]@{ Available = $true; Items = @(New-Hist $script:Drv $null 'Failed' 2 '0x80070103') }
        (Resolve-UFMissingUpdateCause -Missing @(New-Missing $script:Drv $null) -History $h).Status | Should -Be 'Failing'
    }
    It 'turns a failed search into a critical finding with repairs' {
        $f = Get-UFCheckFindings -Missing ([pscustomobject]@{ Ok = $false; Code = '0x8024402C'; Error = 'proxy'; Updates = @() })
        $f.Id | Should -Be 'CHECK-SCAN-FAILED'
        $f.Severity | Should -Be 'Critical'
        $f.Recommends | Should -Not -BeNullOrEmpty
    }
    It 'turns each failing missing update into a finding the planner uses' {
        $h = [pscustomobject]@{ Available = $true; Items = @(New-Hist $script:Cu 'KB5143579' 'Failed' 1 '0x800F081F') }
        $causes = @(Resolve-UFMissingUpdateCause -Missing @(New-Missing $script:Cu 'KB5143579') -History $h)
        $f = @(Get-UFCheckFindings -Missing ([pscustomobject]@{ Ok = $true; Updates = @() }) -Causes $causes)
        $f[0].Id | Should -Be 'MISSING-KB5143579'
        (Get-UFRepairPlan -Findings $f).Selected.Id | Should -Contain 'ManifestRepair'
    }
    It 'reports each update as installed, restart needed, still failing or still missing' {
        $before = @(
            [pscustomobject]@{ Title = $script:Cu; Kb = 'KB5143579'; Status = 'Failing'; Why = 'x' }
            [pscustomobject]@{ Title = $script:Net; Kb = 'KB5070001'; Status = 'NotTried'; Why = 'y' }
            [pscustomobject]@{ Title = $script:Drv; Kb = $null; Status = 'Failing'; Why = 'z' }
            [pscustomobject]@{ Title = 'Some other update (KB5000001)'; Kb = 'KB5000001'; Status = 'NotTried'; Why = 'w' }
        )
        $installs = @(
            [pscustomobject]@{ Title = $script:Cu; Result = 'Succeeded'; HResult = '0x00000000'; RebootRequired = $true }
            [pscustomobject]@{ Title = $script:Net; Result = 'Succeeded'; HResult = '0x00000000'; RebootRequired = $false }
            [pscustomobject]@{ Title = $script:Drv; Result = 'Failed'; HResult = '0x80070103'; RebootRequired = $false }
        )
        $after = [pscustomobject]@{ Ok = $true; Updates = @([pscustomobject]@{ Title = $script:Drv; Kb = $null }, [pscustomobject]@{ Title = 'Some other update (KB5000001)'; Kb = 'KB5000001' }) }
        $o = @(Merge-UFCheckOutcome -Before $before -Installs $installs -After $after)
        ($o | Where-Object Kb -EQ 'KB5143579').Outcome | Should -Be 'InstalledRestart'
        ($o | Where-Object Kb -EQ 'KB5070001').Outcome | Should -Be 'Installed'
        ($o | Where-Object Title -EQ $script:Drv).Outcome | Should -Be 'StillFailing'
        ($o | Where-Object Title -EQ $script:Drv).Why | Should -Match '^0x80070103'
        ($o | Where-Object Kb -EQ 'KB5000001').Outcome | Should -Be 'StillMissing'
        $o.Count | Should -Be 4
    }
    It 'reports updates the first search could not list, once the repairs fixed the search' {
        $installs = @(
            [pscustomobject]@{ Title = $script:Cu; Result = 'Succeeded'; HResult = '0x00000000'; RebootRequired = $true }
            [pscustomobject]@{ Title = $script:Net; Result = 'Failed'; HResult = '0x80070643'; RebootRequired = $false }
        )
        $after = [pscustomobject]@{ Ok = $true; Updates = @(
                [pscustomobject]@{ Title = $script:Net; Kb = 'KB5070001' }
                [pscustomobject]@{ Title = 'Next update (KB5000002)'; Kb = 'KB5000002' }) }
        $o = @(Merge-UFCheckOutcome -Before @() -Installs $installs -After $after)
        $o.Count | Should -Be 3
        ($o | Where-Object Kb -EQ 'KB5143579').Outcome | Should -Be 'InstalledRestart'
        ($o | Where-Object Kb -EQ 'KB5070001').Outcome | Should -Be 'StillFailing'
        ($o | Where-Object Kb -EQ 'KB5070001').Why | Should -Match '^0x80070643'
        ($o | Where-Object Kb -EQ 'KB5000002').Outcome | Should -Be 'StillMissing'
        @($o | ForEach-Object Before | Select-Object -Unique) | Should -Be @('Unknown')
    }
    It 'suggests the catalog for a cumulative update and hiding for a driver that are still failing' {
        $o = @(
            [pscustomobject]@{ Title = $script:Cu; Kb = 'KB5143579'; Outcome = 'StillFailing' }
            [pscustomobject]@{ Title = $script:Drv; Kb = $null; Outcome = 'StillFailing' }
        )
        $n = @(Get-UFCheckNextSteps -Outcome $o)
        ($n -join ' ') | Should -Match '-CatalogKB KB5143579'
        ($n -join ' ') | Should -Match '-HideKB'
        ($n -join ' ') | Should -Match '-Level Deep'
        Get-UFCheckNextSteps -Outcome @([pscustomobject]@{ Title = 'x'; Kb = 'KB1'; Outcome = 'Installed' }) | Should -BeNullOrEmpty
    }
}
