# Pester 5 tests. The analyzers, planner, error catalog and parsers are pure, so these run on any OS.
# Run: Invoke-Pester ./tests

BeforeAll {
    $root = Join-Path (Split-Path -Parent $PSScriptRoot) 'src/WindowsUpdateRepair'
    $script:UFVersion = 'test'
    foreach ($f in 'Core', 'ErrorCodes', 'Probes', 'Analyzers', 'Repairs', 'Undo', 'Report') {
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
    It 'knows 0x800F081F and recommends DismRestore' {
        $i = Get-UFErrorInfo -Code '0x800f081f'
        $i.Known | Should -BeTrue
        $i.Name | Should -Be 'CBS_E_SOURCE_MISSING'
        $i.Repairs | Should -Contain 'DismRestore'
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
        $plan.Selected.Id | Should -Contain 'DismRestore'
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

Describe 'Parsers' {
    It 'parses a WinHTTP proxy' {
        $t = "Current WinHTTP proxy settings:`r`n`r`n    Proxy Server(s) :  proxy.corp:8080`r`n    Bypass List     :  <local>;*.corp`r`n"
        $p = ConvertFrom-UFWinHttpProxy -Text $t
        $p.Direct | Should -BeFalse
        $p.Server | Should -Be 'proxy.corp:8080'
        $p.Bypass | Should -Be '<local>;*.corp'
    }
    It 'parses direct access' {
        (ConvertFrom-UFWinHttpProxy -Text "Current WinHTTP proxy settings:`r`n`r`n    Direct access (no proxy server).").Direct | Should -BeTrue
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
