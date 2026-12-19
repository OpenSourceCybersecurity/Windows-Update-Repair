# Public commands of the WindowsUpdateRepair module.

function Test-WindowsUpdateHealth {
    <#
    .SYNOPSIS
    Diagnoses Windows Update on this computer. Read-only.
    .DESCRIPTION
    Checks update services, pending restarts, disk space, recent failure codes (from update history and event logs),
    component store health (DISM CheckHealth and CBS.log), Windows Update policy and WSUS, network reachability of
    update servers, the WinHTTP proxy, clock skew and security software. Returns a report with findings and a verdict.
    .EXAMPLE
    Test-WindowsUpdateHealth | Format-List Verdict, Findings
    .EXAMPLE
    Test-WindowsUpdateHealth -SkipNetwork -ReportPath C:\Temp\wu
    #>
    [CmdletBinding()]
    param(
        [switch] $SkipNetwork,
        [switch] $SkipDism,
        [ValidateRange(1, 365)] [int] $Days = 30,
        [string] $ReportPath,
        [switch] $Quiet
    )
    [void] (Assert-UFSupportedPlatform)
    $prevQuiet = $script:UFState.Quiet
    $script:UFState.Quiet = [bool] $Quiet
    try {
        $facts = Get-UFFacts -SkipNetwork:$SkipNetwork -SkipDism:$SkipDism -Days $Days
        $findings = Invoke-UFAnalysis -Facts $facts -Days $Days
        $report = New-UFReport -Facts $facts -Findings $findings
        if ($ReportPath) {
            $files = Save-UFReport -Report $report -Directory $ReportPath -BaseName ('diagnosis-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date).ToString('yyyyMMdd-HHmmss'))
            $report | Add-Member -NotePropertyName ReportFiles -NotePropertyValue $files
        }
        $report
    } finally {
        $script:UFState.Quiet = $prevQuiet
    }
}

function Repair-WindowsUpdate {
    <#
    .SYNOPSIS
    Diagnoses Windows Update, then runs the repairs the findings call for, verifies, and writes a before/after report.
    .DESCRIPTION
    Repairs are tiered: Safe (no data moved), Standard (resets caches and repairs the component store; default),
    and Deep (service permissions, WinHTTP proxy, policy, NTFS transaction log). Reversible changes are recorded
    so Undo-WindowsUpdateRepair can put them back. Use -DryRun to see exactly what would happen.
    .EXAMPLE
    Repair-WindowsUpdate -DryRun
    .EXAMPLE
    Repair-WindowsUpdate -Level Deep -Source 'D:\sources\install.wim:6' -Force
    .EXAMPLE
    Repair-WindowsUpdate -Only ResetComponents,DismRestore
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [ValidateSet('Safe', 'Standard', 'Deep')] [string] $Level = 'Standard',
        [string[]] $Only = @(),
        [string[]] $Exclude = @(),
        [switch] $All,
        [string] $Source,
        [switch] $DryRun,
        [switch] $IgnorePendingReboot,
        [switch] $NoRestorePoint,
        [switch] $NoVerify,
        [switch] $SkipNetwork,
        [switch] $Force,
        [string] $ReportPath,
        [switch] $NoDownload,
        [string[]] $HideKB = @(),
        [string[]] $CatalogKB = @(),
        # Used by Invoke-WindowsUpdateCheck: reuse its diagnosis and add the findings from its update search.
        $Facts,
        [object[]] $ExtraFindings = @()
    )
    [void] (Assert-UFSupportedPlatform)
    if (-not (Test-UFIsAdmin)) { throw 'Repairs need administrator rights. Start PowerShell with "Run as administrator".' }
    if ($WhatIfPreference) { $DryRun = $true }
    if (-not $DryRun) { Resume-UFWsusAfterCrash }
    if ($Source) {
        $srcPath = $Source -replace '^(?i)(wim|esd):', '' -replace ':\d+$', ''
        if (-not (Test-Path -LiteralPath $srcPath)) { throw "Repair source not found: $srcPath" }
    }
    $HideKB = @($HideKB | ForEach-Object { if ($_ -match '^\d+$') { "KB$_" } else { $_.ToUpperInvariant() } })
    $CatalogKB = @($CatalogKB | ForEach-Object { if ($_ -match '^\d+$') { "KB$_" } else { $_.ToUpperInvariant() } })
    if (-not $Only) {
        if ($HideKB) { $Only += 'HideUpdate' }
        if ($CatalogKB) { $Only += 'CatalogInstall' }
    }

    $runDir = Initialize-UFRun
    $script:UFDryRun = [bool] $DryRun
    $started = Get-Date
    try {
        if ($Facts) {
            $facts = $Facts
            $findings = Join-UFFindings -Findings @(Invoke-UFAnalysis -Facts $facts) -Extra $ExtraFindings
            $before = New-UFReport -Facts $facts -Findings $findings
        } else {
            Write-UFLog -Level Step -Message 'Diagnosing before repair'
            $facts = Get-UFFacts -SkipNetwork:$SkipNetwork
            $findings = Join-UFFindings -Findings @(Invoke-UFAnalysis -Facts $facts) -Extra $ExtraFindings
            $before = New-UFReport -Facts $facts -Findings $findings
            Write-UFSummary -Report $before
        }

        $rebootPending = ($facts.Reboot -and $facts.Reboot.Pending -and -not $IgnorePendingReboot)
        $plan = Get-UFRepairPlan -Findings $findings -Level $Level -Only $Only -Exclude $Exclude -All:$All -RebootPending:$rebootPending
        # A caller that passes -Facts (the check) has already shown the summary and this same plan.
        if (-not $Facts) { Write-UFPlan -Plan $plan }
        if (-not $Source -and ($plan.Selected.Id -contains 'DismRestore') -and ($findings | Where-Object { $_.Id -eq 'POLICY-NO-REPAIR-SOURCE' })) {
            Write-UFLog -Level Warn -Message 'This WSUS client cannot download DISM repair files. Without -Source, DismRestore will likely fail with 0x800F081F.'
        }

        $results = New-Object System.Collections.ArrayList
        $context = @{ Source = $Source; RebootNeeded = $false; Scan = $null; Facts = $facts; NoDownload = [bool] $NoDownload; HideKb = $HideKB; CatalogKb = $CatalogKB }
        $realRepairs = @($plan.Selected | Where-Object { $_.Id -ne 'Rescan' })
        if (-not $realRepairs) {
            Write-UFLog -Level Ok -Message 'Nothing to repair at this level.'
        } else {
            $go = $DryRun -or $Force -or $PSCmdlet.ShouldProcess($env:COMPUTERNAME, ("Run {0} repair(s): {1}" -f $realRepairs.Count, (($realRepairs.Id) -join ', ')))
            if (-not $go) {
                Write-UFLog -Level Warn -Message 'Cancelled. Nothing was changed.'
                return $before
            }
            if (-not $DryRun -and -not $NoRestorePoint -and ($realRepairs | Where-Object { $_.Level -ne 'Safe' })) {
                New-UFRestorePoint
            }
            foreach ($r in $plan.Selected) {
                $t0 = Get-Date
                Write-UFLog -Level Step -Message ("{0} ({1})" -f $r.Name, $r.Id)
                $status = 'Done'; $msg = ''
                try {
                    if (-not $DryRun -and $script:UFServicingRepairs -contains $r.Id) { Wait-UFServicingIdle }
                    $msg = [string] (Invoke-UFRepairById -Id $r.Id -Context $context | Select-Object -Last 1)
                    if ($DryRun) { $status = 'DryRun' }
                    Write-UFLog -Level Ok -Message $msg
                } catch {
                    $status = 'Failed'; $msg = $_.Exception.Message
                    Write-UFLog -Level Error -Message $msg
                }
                [void] $results.Add([pscustomobject]@{ Id = $r.Id; Name = $r.Name; Status = $status; Message = $msg; Seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) })
            }
        }

        $after = $before
        if (-not $DryRun -and $realRepairs -and -not $NoVerify) {
            Write-UFLog -Level Step -Message 'Diagnosing after repair'
            $prevQuiet = $script:UFState.Quiet
            $script:UFState.Quiet = $true
            try {
                # Re-check the component store whenever a repair touched servicing (ManifestRepair, CatalogInstall and
                # the others, not only DismRestore), so the after-verdict reflects it.
                $touchedStore = @($realRepairs.Id | Where-Object { $script:UFServicingRepairs -contains $_ }).Count -gt 0
                $f2 = Get-UFFacts -SkipNetwork:$SkipNetwork -SkipDism:(-not $touchedStore)
                $after = New-UFReport -Facts $f2 -Findings (Invoke-UFAnalysis -Facts $f2)
            } finally { $script:UFState.Quiet = $prevQuiet }
        }
        $after = $after | Select-Object *
        $after | Add-Member -NotePropertyName VerdictBefore -NotePropertyValue $before.Verdict -Force
        $after | Add-Member -NotePropertyName Repairs -NotePropertyValue @($results) -Force
        $after | Add-Member -NotePropertyName Plan -NotePropertyValue $plan -Force
        $after | Add-Member -NotePropertyName RunId -NotePropertyValue $script:UFState.RunId -Force
        $after | Add-Member -NotePropertyName RunFolder -NotePropertyValue $runDir -Force
        $after | Add-Member -NotePropertyName RebootNeeded -NotePropertyValue ([bool] ($context.RebootNeeded -or ($plan.Selected | Where-Object { $_.Reboot }))) -Force
        $after | Add-Member -NotePropertyName DryRun -NotePropertyValue ([bool] $DryRun) -Force
        $details = [ordered]@{}
        foreach ($k in 'ManifestFound', 'ManifestRemaining', 'SetupDiag') { if ($context.ContainsKey($k)) { $details[$k] = $context[$k] } }
        $after | Add-Member -NotePropertyName RepairDetails -NotePropertyValue ([pscustomobject]$details) -Force

        $outDir = $runDir
        if ($ReportPath) { $outDir = $ReportPath }
        $files = Save-UFReport -Report $after -Directory $outDir -BaseName 'repair-report'
        $after | Add-Member -NotePropertyName ReportFiles -NotePropertyValue $files -Force

        $failed = @($results | Where-Object { $_.Status -eq 'Failed' })
        Write-Host ''
        if ($DryRun) {
            Write-UFLog -Level Info -Message 'Dry run finished. Nothing was changed.'
        } elseif ($realRepairs) {
            Write-UFLog -Level Info -Message ("Verdict before: {0}. After: {1}." -f $before.Verdict, $after.Verdict)
            if ($failed) { Write-UFLog -Level Warn -Message ("{0} repair(s) failed; see the report." -f $failed.Count) }
            if ($after.RebootNeeded) { Write-UFLog -Level Warn -Message 'Restart the computer to finish the repairs.' }
            Write-UFLog -Level Info -Message ("Undo: Undo-WindowsUpdateRepair -RunId {0}" -f $script:UFState.RunId)
        }
        Write-UFLog -Level Info -Message ("Report: {0}" -f $files.Html)
        Write-UFLog -Level Debug -Message ("Run took {0:N0}s" -f ((Get-Date) - $started).TotalSeconds)
        $after
    } finally {
        $script:UFDryRun = $false
        Dismount-UFIsos
    }
}

function Undo-WindowsUpdateRepair {
    <#
    .SYNOPSIS
    Reverses the recorded changes of a repair run (the latest one by default).
    .DESCRIPTION
    Puts back renamed folders, moved BITS files, service start modes and permissions, exported registry keys and
    the WinHTTP proxy. One-way repairs (DISM, SFC, cache cleanup, time sync) cannot be undone and are not recorded.
    .EXAMPLE
    Undo-WindowsUpdateRepair -List
    .EXAMPLE
    Undo-WindowsUpdateRepair -RunId 20261219-021300 -DryRun
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string] $RunId,
        [switch] $List,
        [switch] $DryRun,
        [switch] $Force
    )
    [void] (Assert-UFSupportedPlatform)
    $runs = @(Get-UFRunList)
    if ($List) { return $runs }
    if (-not (Test-UFIsAdmin)) { throw 'Undo needs administrator rights.' }
    $run = $null
    if ($RunId) { $run = $runs | Where-Object { $_.RunId -eq $RunId } | Select-Object -First 1 }
    else { $run = $runs | Where-Object { $_.Changes -gt 0 -and -not $_.Undone } | Select-Object -First 1 }
    if (-not $run) { throw 'No matching repair run with recorded changes. Use -List to see runs.' }
    $manifestPath = Join-Path $run.Path 'undo-manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $changes = @($manifest.Changes)
    [array]::Reverse($changes)
    if (-not $changes) { Write-UFLog -Level Info -Message 'That run recorded no reversible changes.'; return }
    if ($WhatIfPreference) { $DryRun = $true }
    if (-not $DryRun -and -not $Force -and -not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, ("Undo {0} change(s) from run {1}" -f $changes.Count, $run.RunId))) { return }
    if (-not $DryRun) { Resume-UFWsusAfterCrash }
    $script:UFState.LogFile = Join-Path $run.Path 'undo.log'
    $script:UFDryRun = [bool] $DryRun
    $out = New-Object System.Collections.ArrayList
    try {
        foreach ($c in $changes) {
            # A change put back by an earlier, partly failed undo is not put back twice.
            if ($c.PSObject.Properties['UndoneUtc']) {
                [void] $out.Add([pscustomobject]@{ Type = $c.Type; RepairId = $c.RepairId; Status = 'Skipped'; Message = 'Already put back by an earlier undo.' })
                continue
            }
            try {
                $m = Invoke-UFUndoChange -Change $c
                Write-UFLog -Level Ok -Message $m
                if (-not $DryRun) { $c | Add-Member -NotePropertyName UndoneUtc -NotePropertyValue (Get-Date).ToUniversalTime().ToString('o') -Force }
                [void] $out.Add([pscustomobject]@{ Type = $c.Type; RepairId = $c.RepairId; Status = $(if ($DryRun) { 'DryRun' } else { 'Done' }); Message = $m })
            } catch {
                Write-UFLog -Level Error -Message $_.Exception.Message
                [void] $out.Add([pscustomobject]@{ Type = $c.Type; RepairId = $c.RepairId; Status = 'Failed'; Message = $_.Exception.Message })
            }
        }
        if (-not $DryRun) {
            # The run counts as undone only when every change is back, so a plain -Undo retries what failed.
            if (-not @($out | Where-Object Status -EQ 'Failed')) {
                $manifest | Add-Member -NotePropertyName UndoneUtc -NotePropertyValue (Get-Date).ToUniversalTime().ToString('o') -Force
            } else {
                Write-UFLog -Level Warn -Message ("Some changes could not be put back. Fix the cause and run -Undo again; only those are retried.")
            }
            $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
        }
    } finally {
        $script:UFDryRun = $false
    }
    @($out)
}

function Export-WindowsUpdateLogBundle {
    <#
    .SYNOPSIS
    Collects Windows Update, servicing and setup logs, event logs, configuration and a diagnosis into one zip.
    .DESCRIPTION
    For escalating to Microsoft support, a vendor or a colleague. Nothing is uploaded. The logs include the computer
    name and may include user names in paths; review before sharing. Returns the zip path.
    .EXAMPLE
    Export-WindowsUpdateLogBundle -Path C:\Temp
    #>
    [CmdletBinding()]
    param([string] $Path, [ValidateRange(1, 365)] [int] $Days = 30, [switch] $SkipDiagnosis)
    [void] (Assert-UFSupportedPlatform)
    New-UFLogBundle -Directory $Path -Days $Days -SkipDiagnosis:$SkipDiagnosis
}

function Get-WindowsUpdateErrorInfo {
    <#
    .SYNOPSIS
    Explains a Windows Update, servicing, BITS, network or setup error code and lists the repairs for it.
    .EXAMPLE
    Get-WindowsUpdateErrorInfo 0x800f081f
    .EXAMPLE
    '0x80070005', -2145124329 | Get-WindowsUpdateErrorInfo
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline, Position = 0)] [string[]] $Code)
    process { foreach ($c in $Code) { Get-UFErrorInfo -Code $c } }
}

function Get-WindowsUpdateRepairCatalog {
    <#
    .SYNOPSIS
    Lists every repair, its level, and whether it can be undone.
    #>
    [CmdletBinding()]
    param()
    Get-UFRepairCatalog | Select-Object Id, Level, Name, Reversible, Reboot, Minutes, Manual, Description
}

function Install-PendingWindowsUpdate {
    <#
    .SYNOPSIS
    Searches, downloads and installs available updates through the Windows Update Agent, with per-update results.
    .DESCRIPTION
    Uses the machine's configured source (Windows Update or WSUS). -BypassWsus installs from Microsoft instead:
    WSUS is switched off for the install and switched back afterwards, even if the install fails. Does not restart
    the computer; tells you if a restart is needed. Run locally: the Windows Update Agent refuses downloads and
    installs over PowerShell remoting.
    .EXAMPLE
    Install-PendingWindowsUpdate -KB KB5048685
    .EXAMPLE
    Install-PendingWindowsUpdate -BypassWsus -KB KB5048685
    .EXAMPLE
    Install-PendingWindowsUpdate -IncludeDrivers -DryRun
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string[]] $KB = @(),
        [switch] $IncludeDrivers,
        [switch] $DryRun,
        [switch] $BypassWsus,
        [switch] $Force
    )
    [void] (Assert-UFSupportedPlatform)
    if (-not (Test-UFIsAdmin)) { throw 'Installing updates needs administrator rights.' }
    $dry = [bool] ($DryRun -or $WhatIfPreference)
    if (-not $dry) { Resume-UFWsusAfterCrash }
    $cmdlet = $PSCmdlet
    # A dry run only asks Microsoft directly; a real run switches WSUS off for the install and back on after.
    Invoke-UFWithWsusBypass -Bypass:($BypassWsus -and -not $dry) -Action {
        $criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
        if ($IncludeDrivers) { $criteria = 'IsInstalled=0 and IsHidden=0' }
        Write-UFLog -Level Step -Message 'Searching for updates'
        $scan = Invoke-UFUpdateScan -Criteria $criteria -WindowsUpdate:$BypassWsus
        if (-not $scan.Ok) {
            $info = Get-UFErrorInfo -Code $scan.Code
            $hint = ''
            if (-not $BypassWsus -and (Get-UFPolicyState).UseWUServer -eq 1) { $hint = ', or add -BypassWsus to install from Microsoft instead of WSUS' }
            throw ("Update search failed: {0} {1}. {2} Run Repair-WindowsUpdate first{3}." -f $scan.Code, $info.Name, $info.Cause, $hint)
        }
        $wanted = New-Object -ComObject 'Microsoft.Update.UpdateColl'
        $list = New-Object System.Collections.ArrayList
        foreach ($u in $scan.Updates) {
            $kbs = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
            if ($KB -and -not ($kbs | Where-Object { $KB -contains $_ })) { continue }
            if (-not $u.EulaAccepted) { if (-not $DryRun) { $u.AcceptEula() } }
            [void] $wanted.Add($u)
            [void] $list.Add([pscustomobject]@{ Title = $u.Title; KB = ($kbs -join ','); SizeMB = [math]::Round($u.MaxDownloadSize / 1MB, 1) })
        }
        if ($wanted.Count -eq 0) { Write-UFLog -Level Ok -Message 'No matching updates to install.'; return @() }
        foreach ($l in $list) { Write-UFLog -Level Info -Message ("{0} ({1} MB)" -f $l.Title, $l.SizeMB) }
        if ($dry) { Write-UFLog -Level Info -Message ('[dry run] would install {0} update(s).' -f $wanted.Count); return @($list) }
        if (-not $Force -and -not $cmdlet.ShouldProcess($env:COMPUTERNAME, ("Install {0} update(s)" -f $wanted.Count))) { return }
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $session.ClientApplicationID = 'OS Windows Update Repair'
        Write-UFLog -Level Step -Message 'Downloading'
        $dl = $session.CreateUpdateDownloader()
        $dl.Updates = $wanted
        $dlRes = $dl.Download()
        Write-UFLog -Level Step -Message 'Installing'
        $inst = $session.CreateUpdateInstaller()
        $inst.Updates = $wanted
        $res = $inst.Install()
        $out = for ($i = 0; $i -lt $wanted.Count; $i++) {
            $ur = $res.GetUpdateResult($i)
            $status = switch ([int] $ur.ResultCode) { 2 { 'Succeeded' } 3 { 'SucceededWithErrors' } 4 { 'Failed' } 5 { 'Aborted' } default { 'Unknown' } }
            $code = ConvertTo-UFHex -Value $ur.HResult
            $lvl = if ($status -like 'Succeeded*') { 'Ok' } else { 'Error' }
            Write-UFLog -Level $lvl -Message ("{0}: {1} {2}" -f $wanted.Item($i).Title, $status, $(if ($code -ne '0x00000000') { $code } else { '' }))
            [pscustomobject]@{ Title = $wanted.Item($i).Title; Result = $status; HResult = $code; DownloadResult = [int] $dlRes.ResultCode; RebootRequired = [bool] $ur.RebootRequired }
        }
        if ($res.RebootRequired) { Write-UFLog -Level Warn -Message 'Restart the computer to finish installing.' }
        @($out)
    }
}

function Invoke-WindowsUpdateCheck {
    <#
    .SYNOPSIS
    Finds the updates this PC is missing, works out why each one is not installing, repairs those causes,
    installs the updates and shows what is left.
    .DESCRIPTION
    1. Searches Windows Update (or WSUS) for applicable updates that are not installed. A failing search is the
       first cause to fix.
    2. Diagnoses the PC and matches each missing update to its install history: failing (with the error code and
       its meaning), downloaded and waiting, or not tried yet and what is holding it.
    3. Plans repairs from those causes and the diagnosis, asks once, and runs them (undo works as usual).
    4. Installs the missing updates, searches again, and reports each one as installed, installed pending a
       restart, still failing (with the new code), or still waiting, with next steps.
    Never restarts the computer. -DryRun stops after step 3's plan and changes nothing.
    -BypassWsus searches and installs from Microsoft instead of WSUS. WSUS is switched off only while searching and
    installing and switched back after each, even on failure; a dry run asks Microsoft without changing anything.
    .EXAMPLE
    Invoke-WindowsUpdateCheck -DryRun
    .EXAMPLE
    Invoke-WindowsUpdateCheck -BypassWsus -Force
    .EXAMPLE
    Invoke-WindowsUpdateCheck -Level Deep -Force
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [ValidateSet('Safe', 'Standard', 'Deep')] [string] $Level = 'Standard',
        [string] $Source,
        [switch] $IncludeDrivers,
        [switch] $NoInstall,
        [switch] $DryRun,
        [switch] $IgnorePendingReboot,
        [switch] $NoRestorePoint,
        [switch] $NoDownload,
        [switch] $SkipNetwork,
        [switch] $BypassWsus,
        [switch] $Force,
        [string] $ReportPath
    )
    [void] (Assert-UFSupportedPlatform)
    if ($WhatIfPreference) { $DryRun = $true }
    if (-not $DryRun -and -not (Test-UFIsAdmin)) { throw 'Repairing and installing updates needs administrator rights. Add -DryRun to only look.' }
    if (-not $DryRun) { Resume-UFWsusAfterCrash }

    if ($BypassWsus) {
        $msg = if ($DryRun) { 'Asking Microsoft directly instead of WSUS (a dry run does not change the WSUS settings).' } else { 'Asking Microsoft directly instead of WSUS for the search and the install; WSUS is switched back after each.' }
        Write-UFLog -Level Info -Message $msg
    }
    Write-UFLog -Level Step -Message 'Looking for missing updates'
    # Assigned from the output: a variable set inside the action would stay in the action's scope.
    $missing = Invoke-UFWithWsusBypass -Bypass:($BypassWsus -and -not $DryRun) -Action {
        Get-UFMissingUpdates -IncludeDrivers:$IncludeDrivers -WindowsUpdate:$BypassWsus
    } | Select-Object -Last 1
    Write-UFLog -Level Step -Message 'Working out why they are not installing'
    $facts = Get-UFFacts -SkipNetwork:$SkipNetwork
    $base = @(Invoke-UFAnalysis -Facts $facts)
    $causes = @(Resolve-UFMissingUpdateCause -Missing $missing.Updates -History $facts.History -Findings $base)
    $extra = @(Get-UFCheckFindings -Missing $missing -Causes $causes)
    $findings = Join-UFFindings -Findings $base -Extra $extra
    $report = New-UFReport -Facts $facts -Findings $findings
    Write-UFSummary -Report $report
    Write-UFMissingUpdates -Missing $missing -Causes $causes
    $rebootPending = [bool] ($facts.Reboot -and $facts.Reboot.Pending -and -not $IgnorePendingReboot)
    $plan = Get-UFRepairPlan -Findings $findings -Level $Level -RebootPending:$rebootPending
    Write-UFPlan -Plan $plan
    $realRepairs = @($plan.Selected | Where-Object { $_.Id -ne 'Rescan' })
    $count = @($missing.Updates).Count

    $repair = $null
    $installs = @()
    $after = $null
    $outcome = @($causes | ForEach-Object { [pscustomobject]@{ Title = $_.Title; Kb = $_.Kb; Before = $_.Status; Outcome = 'NotRun'; Why = $_.Why } })
    $stopped = $null
    if ($DryRun) {
        $stopped = 'Dry run: nothing was changed. Run without -DryRun to repair and install.'
    } elseif (-not $realRepairs -and $missing.Ok -and $count -eq 0) {
        $stopped = 'This PC is up to date and nothing needs repairing.'
    } else {
        $what = @()
        if ($realRepairs) { $what += ('run {0} repair(s)' -f $realRepairs.Count) }
        if (-not $NoInstall -and ($count -or -not $missing.Ok)) { $what += 'install the missing updates' }
        if (-not $what) {
            $stopped = 'Nothing to repair, and -NoInstall leaves installing the missing updates to Windows Update.'
        } elseif (-not $Force -and -not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, ($what -join ' and '))) {
            $stopped = 'Cancelled. Nothing was changed.'
        }
    }
    if ($stopped) {
        Write-UFLog -Level Info -Message $stopped
    } else {
        if ($realRepairs) {
            $p = @{ Level = $Level; Facts = $facts; ExtraFindings = $extra; IgnorePendingReboot = $IgnorePendingReboot
                NoRestorePoint = $NoRestorePoint; NoDownload = $NoDownload; SkipNetwork = $SkipNetwork; Force = $true }
            if ($Source) { $p.Source = $Source }
            if ($ReportPath) { $p.ReportPath = $ReportPath }
            $repair = Repair-WindowsUpdate @p
        }
        if (-not $NoInstall) {
            Write-UFLog -Level Step -Message 'Installing the missing updates'
            $res = Invoke-UFWithWsusBypass -Bypass:$BypassWsus -Action {
                $rows = @()
                try {
                    $rows = @(Install-PendingWindowsUpdate -IncludeDrivers:$IncludeDrivers -BypassWsus:$BypassWsus -Force)
                } catch {
                    Write-UFLog -Level Error -Message $_.Exception.Message
                }
                Write-UFLog -Level Step -Message 'Searching again'
                [pscustomobject]@{ Installs = $rows; After = (Get-UFMissingUpdates -IncludeDrivers:$IncludeDrivers -WindowsUpdate:$BypassWsus) }
            } | Select-Object -Last 1
            $installs = @($res.Installs | Where-Object { $_ })
            $after = $res.After
            $outcome = @(Merge-UFCheckOutcome -Before $causes -Installs $installs -After $after)
        }
    }

    # Console result per update, and what to try next.
    if ($outcome -and -not $DryRun -and -not $NoInstall -and -not ($stopped)) {
        Write-Host ''
        Write-Host '  Result:' -ForegroundColor White
        foreach ($o in $outcome) {
            $color = switch ($o.Outcome) { 'Installed' { 'Green' } 'InstalledRestart' { 'Green' } 'StillFailing' { 'Red' } default { 'Yellow' } }
            $label = if ($o.Kb) { $o.Kb } else { '-' }
            Write-Host ('   {0,-10} {1,-16} {2}' -f $label, $o.Outcome, $o.Title) -ForegroundColor $color
            if ($o.Outcome -notlike 'Installed*') { Write-Host ('              {0}' -f $o.Why) -ForegroundColor Gray }
        }
        if ($after -and -not $after.Ok) { Write-Host ('  Windows Update still cannot search for updates ({0}).' -f $after.Code) -ForegroundColor Red }
        $next = @(Get-UFCheckNextSteps -Outcome $outcome -Level $Level)
        if ($next) {
            Write-Host '  Next:' -ForegroundColor White
            foreach ($n in $next) { Write-Host ('   - {0}' -f $n) -ForegroundColor DarkYellow }
        }
        if (@($outcome | Where-Object Outcome -EQ 'InstalledRestart')) { Write-UFLog -Level Warn -Message 'Restart the computer to finish installing.' }
        Write-Host ''
    }

    $report | Add-Member -NotePropertyName Updates -NotePropertyValue @($outcome) -Force
    $report | Add-Member -NotePropertyName ScanCode -NotePropertyValue $missing.Code -Force
    if ($after) { $report | Add-Member -NotePropertyName ScanCodeAfter -NotePropertyValue $after.Code -Force }
    $report | Add-Member -NotePropertyName Plan -NotePropertyValue $plan -Force
    $report | Add-Member -NotePropertyName DryRun -NotePropertyValue ([bool] $DryRun) -Force
    $report | Add-Member -NotePropertyName BypassWsus -NotePropertyValue ([bool] $BypassWsus) -Force
    if ($repair) {
        $report | Add-Member -NotePropertyName Repairs -NotePropertyValue @($repair.Repairs) -Force
        $report | Add-Member -NotePropertyName VerdictBefore -NotePropertyValue $report.Verdict -Force
        $report | Add-Member -NotePropertyName RunId -NotePropertyValue $repair.RunId -Force
        $report.Verdict = $repair.Verdict
    }
    $report | Add-Member -NotePropertyName Installs -NotePropertyValue @($installs) -Force
    $report | Add-Member -NotePropertyName StillMissing -NotePropertyValue @($outcome | Where-Object { $_.Outcome -eq 'StillFailing' -or $_.Outcome -eq 'StillMissing' -or ($_.Outcome -eq 'NotRun' -and -not $DryRun) }).Count -Force
    # A chosen folder gets a fixed name (like repair-report.json); the default folder keeps every check.
    if ($ReportPath) {
        $files = Save-UFReport -Report $report -Directory $ReportPath -BaseName 'check-report'
    } else {
        $dir = Join-Path (Get-UFDataRoot) 'reports'
        $files = Save-UFReport -Report $report -Directory $dir -BaseName ('check-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date).ToString('yyyyMMdd-HHmmss'))
    }
    $report | Add-Member -NotePropertyName ReportFiles -NotePropertyValue $files -Force
    Write-UFLog -Level Info -Message ("Report: {0}" -f $files.Html)
    $report
}

function Invoke-WindowsUpdateFleet {
    <#
    .SYNOPSIS
    Runs the diagnosis (or repairs) on many computers over PowerShell remoting and collects one summary.
    .DESCRIPTION
    Sends the module code to each computer for the run, so nothing needs installing there. Each computer writes
    its usual run folder; this command returns one row per computer and saves a combined JSON and CSV.
    .EXAMPLE
    Invoke-WindowsUpdateFleet -ComputerName (Get-Content .\servers.txt) -ReportPath C:\Reports\wu
    .EXAMPLE
    Invoke-WindowsUpdateFleet -ComputerName PC1,PC2 -Repair -Level Safe -Force
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)] [string[]] $ComputerName,
        [pscredential] $Credential,
        [switch] $Repair,
        [ValidateSet('Safe', 'Standard', 'Deep')] [string] $Level = 'Standard',
        [switch] $DryRun,
        [switch] $Force,
        [switch] $SkipNetwork,
        [int] $ThrottleLimit = 16,
        [string] $ReportPath = (Join-Path (Get-Location) ('wu-fleet-' + (Get-Date).ToString('yyyyMMdd-HHmmss')))
    )
    if ($Repair -and -not $DryRun -and -not $Force -and -not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "Run Windows Update repairs at level $Level")) { return }
    $code = Get-UFModuleSource
    $remote = {
        param($ModuleCode, $DoRepair, $RepairLevel, $IsDryRun, $NoNet)
        $m = New-Module -Name WindowsUpdateRepairRemote -ScriptBlock ([scriptblock]::Create($ModuleCode))
        Import-Module $m -DisableNameChecking
        try {
            if ($DoRepair) {
                $r = Repair-WindowsUpdate -Level $RepairLevel -DryRun:$IsDryRun -Force -SkipNetwork:$NoNet -Confirm:$false 6>$null
            } else {
                $r = Test-WindowsUpdateHealth -Quiet -SkipNetwork:$NoNet
            }
            $r | ConvertTo-Json -Depth 8 -Compress
        } catch {
            @{ Verdict = 'Unsupported'; Findings = @(); Error = $_.Exception.Message } | ConvertTo-Json -Compress
        }
    }
    $icm = @{ ComputerName = $ComputerName; ScriptBlock = $remote; ArgumentList = @($code, [bool] $Repair, $Level, [bool] $DryRun, [bool] $SkipNetwork); ThrottleLimit = $ThrottleLimit; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors' }
    if ($Credential) { $icm.Credential = $Credential }
    $raw = Invoke-Command @icm
    New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null
    $rows = New-Object System.Collections.ArrayList
    foreach ($item in $raw) {
        $pc = $item.PSComputerName
        try {
            $rep = ([string] $item) | ConvertFrom-Json
            ([string] $item) | Set-Content -LiteralPath (Join-Path $ReportPath "$pc.json") -Encoding UTF8
            $top = @($rep.Findings | Where-Object { $_.Severity -eq 'Critical' } | Select-Object -First 3 | ForEach-Object { $_.Title })
            [void] $rows.Add([pscustomobject]@{
                    ComputerName = $pc; Reachable = $true; Verdict = $rep.Verdict
                    VerdictBefore = $(if ($rep.PSObject.Properties['VerdictBefore']) { $rep.VerdictBefore } else { $null })
                    Critical = @($rep.Findings | Where-Object { $_.Severity -eq 'Critical' }).Count
                    Warnings = @($rep.Findings | Where-Object { $_.Severity -eq 'Warning' }).Count
                    TopIssues = ($top -join ' | '); Error = $(if ($rep.PSObject.Properties['Error']) { $rep.Error } else { $null }) })
        } catch {
            [void] $rows.Add([pscustomobject]@{ ComputerName = $pc; Reachable = $true; Verdict = 'Unknown'; VerdictBefore = $null; Critical = $null; Warnings = $null; TopIssues = $null; Error = "Bad result: $_" })
        }
    }
    foreach ($e in $remoteErrors) {
        $pc = $e.TargetObject
        if (-not $pc -and $e.OriginInfo) { $pc = $e.OriginInfo.PSComputerName }
        if ($rows | Where-Object { $_.ComputerName -eq $pc }) { continue }
        [void] $rows.Add([pscustomobject]@{ ComputerName = $pc; Reachable = $false; Verdict = 'Unreachable'; VerdictBefore = $null; Critical = $null; Warnings = $null; TopIssues = $null; Error = $e.Exception.Message })
    }
    $rows | Export-Csv -LiteralPath (Join-Path $ReportPath 'fleet-summary.csv') -NoTypeInformation -Encoding UTF8
    Write-UFLog -Level Info -Message ("Fleet results saved to {0}" -f $ReportPath)
    @($rows | Sort-Object @{ Expression = { switch ($_.Verdict) { 'Broken' { 0 } 'Unreachable' { 1 } 'Degraded' { 2 } default { 3 } } } }, ComputerName)
}

# ---------------------------------------------------------------- helpers used by the public commands

function Assert-UFWindows {
    [CmdletBinding()]
    param()
    if (-not (Test-UFIsWindows)) { throw 'This command runs on Windows only.' }
}

function New-UFReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Facts, [AllowEmptyCollection()] [object[]] $Findings = @())
    [pscustomobject]@{
        PSTypeName     = 'UpdateFixer.Report'
        Tool           = 'OS Windows Update Repair'
        Version        = $script:UFVersion
        ComputerName   = $env:COMPUTERNAME
        GeneratedUtc   = (Get-Date).ToUniversalTime().ToString('o')
        GeneratedLocal = (Get-Date).ToString('yyyy-MM-dd HH:mm')
        Verdict        = Get-UFVerdict -Findings $Findings
        Os             = $Facts.Os
        Findings       = @($Findings)
        Facts          = $Facts
    }
}

function New-UFRestorePoint {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Checkpoint-Computer -ErrorAction SilentlyContinue)) { return }
    try {
        Checkpoint-Computer -Description ("Windows Update Repair {0}" -f $script:UFState.RunId) -RestorePointType MODIFY_SETTINGS -ErrorAction Stop -WarningAction SilentlyContinue
        Write-UFLog -Level Ok -Message 'System restore point created.'
    } catch {
        Write-UFLog -Level Info -Message ("No restore point ({0}). Continuing; reversible changes are still recorded for undo." -f $_.Exception.Message)
    }
}

function Get-UFModuleSource {
    [CmdletBinding()]
    param()
    $parts = @("`$script:UFVersion = '$script:UFVersion'")
    foreach ($f in $script:UFSourceFiles) { $parts += [System.IO.File]::ReadAllText($f) }
    $parts += 'Export-ModuleMember -Function Test-WindowsUpdateHealth, Repair-WindowsUpdate'
    $parts -join "`n`n"
}
