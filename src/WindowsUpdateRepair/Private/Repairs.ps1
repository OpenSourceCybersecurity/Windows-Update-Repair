# Repair catalog and implementations.
# Every change that can be reversed is recorded in the run's undo manifest *before* the next step runs.
# In dry-run mode no repair touches the system; each step logs what it would do.

$script:UFDryRun = $false

$script:UFDefaultServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPDTLOCRRC;;;PU)'

$script:UFRepairCatalog = @(
    [pscustomobject]@{ Id = 'Services';         Order = 10; Level = 'Safe';     Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Fix update service start modes'
        Description = 'Re-enables disabled update services (Windows Update, BITS, Cryptographic Services, Windows Installer, Modules Installer, Orchestrator, Delivery Optimization) with their Windows default start modes, then starts the core ones.' }
    [pscustomobject]@{ Id = 'TimeSync';         Order = 20; Level = 'Safe';     Manual = $false; Reversible = $false; Reboot = $false; Minutes = 1
        Name = 'Resynchronise the clock'
        Description = 'Starts Windows Time and forces a resync. On non-domain machines with no working source it points at time.windows.com.' }
    [pscustomobject]@{ Id = 'WinHttpProxy';     Order = 25; Level = 'Deep';     Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Reset the WinHTTP proxy'
        Description = 'Saves the machine-wide WinHTTP proxy and resets it to direct access. Only do this if the network does not require that proxy.' }
    [pscustomobject]@{ Id = 'ServiceSecurity';  Order = 30; Level = 'Deep';     Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Reset service permissions'
        Description = 'Saves and resets the security descriptors of the BITS and Windows Update services to the Windows defaults (fixes access denied when starting them).' }
    [pscustomobject]@{ Id = 'BitsQueue';        Order = 40; Level = 'Safe';     Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Clear the BITS job queue'
        Description = 'Cancels all BITS transfers and moves the BITS queue database aside.' }
    [pscustomobject]@{ Id = 'WsusIdentity';     Order = 45; Level = 'Standard'; Manual = $true;  Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Reset WSUS client identity'
        Description = 'Saves and removes SusClientId and related values so the machine registers with WSUS as new. Fixes cloned machines that share one WSUS identity.' }
    [pscustomobject]@{ Id = 'PolicyReset';      Order = 46; Level = 'Deep';     Manual = $true;  Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Clear local Windows Update policy'
        Description = 'Exports and deletes HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate. Domain Group Policy will write it again at the next refresh.' }
    [pscustomobject]@{ Id = 'ResetComponents';  Order = 50; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 3
        Name = 'Reset Windows Update components'
        Description = 'Stops the update services, renames SoftwareDistribution and catroot2 (kept as backups), clears the BITS queue and starts the services again. Update history in Settings starts empty afterwards.' }
    [pscustomobject]@{ Id = 'FreeSpace';        Order = 55; Level = 'Standard'; Manual = $false; Reversible = $false; Reboot = $false; Minutes = 3
        Name = 'Free disk space'
        Description = 'Empties the Windows Update download cache and the Delivery Optimization cache. Both re-download on demand.' }
    [pscustomobject]@{ Id = 'TxfReset';         Order = 58; Level = 'Deep';     Manual = $false; Reversible = $false; Reboot = $true;  Minutes = 1
        Name = 'Reset the NTFS transaction log'
        Description = 'Sets the system drive transaction log to reset at next boot (fsutil resource setautoreset). Needs a restart.' }
    [pscustomobject]@{ Id = 'DismRestore';      Order = 60; Level = 'Standard'; Manual = $false; Reversible = $false; Reboot = $false; Minutes = 30
        Name = 'Repair the component store (DISM)'
        Description = 'Runs DISM /RestoreHealth, using Windows Update or the -Source you give for replacement files.' }
    [pscustomobject]@{ Id = 'Sfc';              Order = 70; Level = 'Standard'; Manual = $false; Reversible = $false; Reboot = $false; Minutes = 20
        Name = 'Repair system files (SFC)'
        Description = 'Runs sfc /scannow after the component store is healthy.' }
    [pscustomobject]@{ Id = 'ComponentCleanup'; Order = 80; Level = 'Standard'; Manual = $false; Reversible = $false; Reboot = $false; Minutes = 20
        Name = 'Clean up superseded components'
        Description = 'Runs DISM /StartComponentCleanup (without /ResetBase, so installed updates can still be uninstalled).' }
    [pscustomobject]@{ Id = 'Rescan';           Order = 99; Level = 'Safe';     Manual = $false; Reversible = $false; Reboot = $false; Minutes = 5
        Name = 'Verify with an update scan'
        Description = 'Asks the Windows Update Agent for applicable updates to confirm it works end to end.' }
)

$script:UFLevelRank = @{ Safe = 1; Standard = 2; Deep = 3 }

function Get-UFRepairCatalog {
    [CmdletBinding()]
    param()
    $script:UFRepairCatalog
}

function Get-UFRepairPlan {
    <#
    .SYNOPSIS
    Chooses repairs from findings (or an explicit list), filters them by level, and orders them safely.
    .OUTPUTS
    An object with Selected (to run) and Deferred (needs a higher -Level) repair lists.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Findings = @(),
        [ValidateSet('Safe', 'Standard', 'Deep')] [string] $Level = 'Standard',
        [string[]] $Only = @(),
        [string[]] $Exclude = @(),
        [switch] $All,
        [switch] $NoRescan,
        [switch] $RebootPending
    )
    $catalog = @{}
    foreach ($r in $script:UFRepairCatalog) { $catalog[$r.Id] = $r }
    foreach ($id in @($Only) + @($Exclude)) {
        if ($id -and -not $catalog.ContainsKey($id)) { throw ("Unknown repair '{0}'. Known repairs: {1}" -f $id, (($script:UFRepairCatalog.Id) -join ', ')) }
    }
    $reasons = @{}
    if ($Only) {
        foreach ($id in $Only) { $reasons[$id] = @('Requested with -Only') }
    } elseif ($All) {
        foreach ($r in $script:UFRepairCatalog) { if (-not $r.Manual -and $r.Id -ne 'Rescan') { $reasons[$r.Id] = @('Requested with -All') } }
    } else {
        foreach ($f in $Findings) {
            if ($f.Severity -eq 'OK') { continue }
            foreach ($id in $f.Recommends) {
                if (-not $id -or -not $catalog.ContainsKey($id)) { continue }
                if (-not $reasons.ContainsKey($id)) { $reasons[$id] = @() }
                $reasons[$id] += $f.Title
            }
        }
    }
    foreach ($id in $Exclude) { [void] $reasons.Remove($id) }
    # ResetComponents already clears the BITS queue.
    if ($reasons.ContainsKey('ResetComponents') -and $reasons.ContainsKey('BitsQueue') -and -not $Only) { [void] $reasons.Remove('BitsQueue') }
    # ManifestRepair runs DISM itself, with better sources.
    if ($reasons.ContainsKey('ManifestRepair') -and $reasons.ContainsKey('DismRestore') -and -not $Only) {
        $reasons['ManifestRepair'] = @($reasons['ManifestRepair']) + @($reasons['DismRestore'])
        [void] $reasons.Remove('DismRestore')
    }

    $maxRank = $script:UFLevelRank[$Level]
    $selected = New-Object System.Collections.ArrayList
    $deferred = New-Object System.Collections.ArrayList
    foreach ($id in $reasons.Keys) {
        $r = $catalog[$id]
        $item = [pscustomobject]@{ Id = $r.Id; Name = $r.Name; Level = $r.Level; Order = $r.Order; Reversible = $r.Reversible
            Reboot = $r.Reboot; Minutes = $r.Minutes; Description = $r.Description; Because = @($reasons[$id] | Select-Object -Unique) }
        $tooDeep = $script:UFLevelRank[$r.Level] -gt $maxRank -and -not $Only
        $heldForReboot = $RebootPending -and $r.Level -ne 'Safe' -and -not $Only
        # Opt-in repairs are suggested by findings but only ever run when named with -Only.
        $optIn = $r.Manual -and -not $Only
        if ($optIn) {
            $item | Add-Member -NotePropertyName Why -NotePropertyValue ("Opt-in only: run with -Only {0}" -f $r.Id)
            [void] $deferred.Add($item)
        } elseif ($tooDeep) {
            $item | Add-Member -NotePropertyName Why -NotePropertyValue ("Needs -Level {0}" -f $r.Level)
            [void] $deferred.Add($item)
        } elseif ($heldForReboot) {
            $item | Add-Member -NotePropertyName Why -NotePropertyValue 'Restart first (a restart is pending), or pass -IgnorePendingReboot'
            [void] $deferred.Add($item)
        } else {
            [void] $selected.Add($item)
        }
    }
    if ($selected.Count -gt 0 -and -not $NoRescan -and -not ($selected | Where-Object { $_.Id -eq 'Rescan' })) {
        $r = $catalog['Rescan']
        [void] $selected.Add([pscustomobject]@{ Id = $r.Id; Name = $r.Name; Level = $r.Level; Order = $r.Order; Reversible = $false
                Reboot = $false; Minutes = $r.Minutes; Description = $r.Description; Because = @('Verifies the repairs') })
    }
    [pscustomobject]@{
        Level    = $Level
        Selected = @($selected | Sort-Object Order)
        Deferred = @($deferred | Sort-Object Order)
    }
}

# ---------------------------------------------------------------- step helpers

function Invoke-UFStep {
    <#
    .SYNOPSIS
    Runs one change, or logs it in dry-run mode.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Description, [Parameter(Mandatory)] [scriptblock] $Action)
    if ($script:UFDryRun) {
        Write-UFLog -Level Info -Message ("[dry run] would {0}" -f $Description)
        return $null
    }
    Write-UFLog -Level Debug -Message ("Doing: {0}" -f $Description)
    & $Action
}

function Stop-UFService {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name, [int] $TimeoutSec = 90)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -eq 'Stopped') { return $true }
    Invoke-UFStep -Description "stop service $Name" -Action {
        try { Stop-Service -Name $Name -Force -ErrorAction Stop -WarningAction SilentlyContinue } catch { Write-UFLog -Level Debug -Message "Stop-Service $Name : $_" }
        $deadline = (Get-Date).AddSeconds($TimeoutSec)
        while ((Get-Date) -lt $deadline) {
            $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
            if (-not $s -or $s.Status -eq 'Stopped') { return }
            Start-Sleep -Milliseconds 500
        }
        # Stuck in "stopping" (seen with CryptSvc right after a Defender update). The usual fix is
        # taskkill /f /fi "services eq <name>"; do that only when the host process runs this service alone.
        $stuckPid = Get-UFServiceSoleHostPid -Name $Name
        if ($stuckPid) {
            Write-UFLog -Level Warn -Message ("{0} is stuck stopping; ending its own host process ({1})." -f $Name, $stuckPid)
            Stop-Process -Id $stuckPid -Force -ErrorAction SilentlyContinue
            $deadline = (Get-Date).AddSeconds(20)
            while ((Get-Date) -lt $deadline) {
                $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
                if (-not $s -or $s.Status -eq 'Stopped') { return }
                Start-Sleep -Milliseconds 500
            }
        }
        throw "Service $Name did not stop within $TimeoutSec seconds. Restart the computer and try again."
    }
    return $true
}

function Get-UFServiceSoleHostPid {
    <#
    .SYNOPSIS
    The process id hosting a service, but only if no other running service shares that process.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name)
    try {
        $w = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Name) -ErrorAction Stop
        if (-not $w -or [int] $w.ProcessId -le 0) { return $null }
        $shared = @(Get-CimInstance -ClassName Win32_Service -Filter ("ProcessId={0}" -f [int] $w.ProcessId) -ErrorAction Stop)
        if ($shared.Count -ne 1) {
            Write-UFLog -Level Info -Message ("{0} shares its process with {1}; not ending it." -f $Name, (($shared | Where-Object Name -NE $Name | ForEach-Object Name) -join ', '))
            return $null
        }
        $proc = Get-Process -Id ([int] $w.ProcessId) -ErrorAction Stop
        if ($proc.ProcessName -ne 'svchost') { return $null }
        return [int] $w.ProcessId
    } catch {
        Write-UFLog -Level Debug -Message ("Host process of {0}: {1}" -f $Name, $_.Exception.Message)
        return $null
    }
}

function Start-UFService {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    if ($svc.StartType -eq 'Disabled') { Write-UFLog -Level Warn -Message "$Name is disabled; not starting it."; return }
    if ($svc.Status -eq 'Running') { return }
    Invoke-UFStep -Description "start service $Name" -Action {
        # A service that was stopped a moment ago can refuse to start while it finishes stopping; retry briefly.
        $resynced = $false
        for ($i = 1; $i -le 4; $i++) {
            try {
                Start-Service -Name $Name -ErrorAction Stop -WarningAction SilentlyContinue
                return
            } catch {
                $why = Get-UFExceptionText -Exception $_.Exception
                # 1058 "disabled" while the service is not set to Disabled: the SCM and the registry disagree (a
                # start value written straight to the registry, by this tool before or by another one). Set the
                # registry's value again through the SCM once, which makes them agree, then retry.
                if (-not $resynced -and $why -match 'Win32 error 1058') {
                    $resynced = $true
                    $reg = Get-UFRegistryValue -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $Name) -Name 'Start'
                    if ($null -ne $reg -and [int] $reg -ne 4) {
                        Write-UFLog -Level Info -Message ("{0} reports disabled (1058) but is set to start value {1}; setting it again through the Service Control Manager." -f $Name, $reg)
                        try { Set-UFServiceStartValue -Name $Name -Start ([int] $reg) -Confirm:$false; $i-- ; continue } catch { Write-UFLog -Level Debug -Message ("Resync of {0}: {1}" -f $Name, $_.Exception.Message) }
                    }
                }
                if ($i -eq 4) {
                    Write-UFLog -Level Warn -Message ("Could not start {0}: {1}{2}" -f $Name, $why, (Get-UFServiceStartError -Name $Name))
                    return
                }
                Write-UFLog -Level Debug -Message ("Start {0}, attempt {1}: {2}" -f $Name, $i, $why)
                Start-Sleep -Seconds (2 * $i)
            }
        }
    }
}

function ConvertTo-UFScStartMode {
    <#
    .SYNOPSIS
    The sc.exe start= word for a registry Start value. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [int] $Start)
    switch ($Start) { 0 { 'boot' } 1 { 'system' } 2 { 'auto' } 3 { 'demand' } 4 { 'disabled' } default { throw "Unknown service start value $Start" } }
}

function Set-UFServiceStartValue {
    <#
    .SYNOPSIS
    Sets a service's start type through the Service Control Manager (sc.exe config), so the running SCM and the
    registry agree. Writing only the registry Start value left BITS refusing to start with error 1058 ("disabled")
    on every CI machine while the SCM still reported it as automatic. Falls back to the registry where the SCM
    refuses the change.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [int] $Start)
    if (-not $PSCmdlet.ShouldProcess($Name, "Set start value $Start")) { return }
    $mode = ConvertTo-UFScStartMode -Start $Start
    $r = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('config', $Name, 'start=', $mode) -TimeoutSec 30
    if ($r.ExitCode -eq 0) { return }
    Write-UFLog -Level Debug -Message ("sc config {0} start= {1} failed ({2}): {3}; writing the registry value instead" -f $Name, $mode, $r.ExitCode, ($r.Output + $r.Error).Trim())
    Set-ItemProperty -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $Name) -Name 'Start' -Value $Start -Type DWord -ErrorAction Stop
}

function Get-UFExceptionText {
    <#
    .SYNOPSIS
    Every distinct message in an exception chain, with the Win32 code where there is one. "Cannot start service
    BITS" alone hides the reason, which sits two inner exceptions down. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] [System.Exception] $Exception)
    $parts = New-Object System.Collections.ArrayList
    $e = $Exception
    $depth = 0
    while ($e -and $depth -lt 6) {
        $m = ([string] $e.Message).Trim()
        if ($e -is [System.ComponentModel.Win32Exception]) { $m = '{0} (Win32 error {1})' -f $m, $e.NativeErrorCode }
        if ($m -and -not ($parts | Where-Object { $_ -eq $m })) { [void] $parts.Add($m) }
        $e = $e.InnerException
        $depth++
    }
    ($parts -join ' -> ')
}

function Get-UFServiceStartError {
    <#
    .SYNOPSIS
    After Start-Service failed for good: what sc.exe says when it starts the service, and the start type the
    Service Control Manager has (which can differ from the registry until a restart).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name)
    $out = ''
    try {
        $r = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('start', $Name) -TimeoutSec 60
        $text = (($r.Output + ' ' + $r.Error) -replace '\s+', ' ').Trim()
        if ($text -match '(?i)FAILED\s+(\d+):\s*(.+)$') { $out += ('; sc start: error {0}: {1}' -f $Matches[1], $Matches[2].Trim()) }
        elseif ($r.ExitCode -eq 0) { $out += '; sc start then started it' }
        $q = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('qc', $Name) -TimeoutSec 30
        if ($q.Output -match '(?im)START_TYPE\s*:\s*\d+\s+(\S+)') { $out += ('; start type: {0}' -f $Matches[1]) }
    } catch {
        Write-UFLog -Level Debug -Message ("sc.exe diagnostics for {0}: {1}" -f $Name, $_.Exception.Message)
    }
    $out
}

function Get-UFBackupDir {
    [CmdletBinding()]
    param()
    $d = Join-Path $script:UFState.RunDir 'backup'
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $d
}

function Rename-UFFolderAside {
    <#
    .SYNOPSIS
    Renames a folder to <name>.bak-<runid> and records it for undo.
    .DESCRIPTION
    Update folders are often held open for a few seconds after their services stop (worker processes exit late, or a
    trigger restarts a service). The rename is retried with the services stopped again between tries. If the folder
    itself stays locked, its contents are moved into the backup folder instead, which resets the cache just the same.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $RepairId,
        [string[]] $Services = @(),
        [int] $Attempts = 6
    )
    if (-not (Test-Path -LiteralPath $Path)) { Write-UFLog -Level Info -Message "$Path does not exist; nothing to rename."; return }
    $leaf = Split-Path -Leaf $Path
    $newName = "{0}.bak-{1}" -f $leaf, $script:UFState.RunId
    $parent = Split-Path -Parent $Path
    $backup = Join-Path $parent $newName
    Invoke-UFStep -Description ("rename {0} to {1}" -f $Path, $newName) -Action {
        $lastError = $null
        for ($i = 1; $i -le $Attempts; $i++) {
            try {
                Rename-Item -LiteralPath $Path -NewName $newName -ErrorAction Stop
                Add-UFChange -Type 'FolderRename' -RepairId $RepairId -Data @{ Original = $Path; Backup = $backup; Services = $Services }
                Write-UFLog -Level Ok -Message ("Renamed {0} to {1}" -f $Path, $newName)
                return
            } catch {
                $lastError = $_.Exception.Message
                Write-UFLog -Level Debug -Message ("Rename attempt {0} of {1} failed: {2}" -f $i, $Attempts, $lastError)
                foreach ($s in $Services) { try { [void] (Stop-UFService -Name $s -TimeoutSec 20) } catch { Write-UFLog -Level Debug -Message "$_" } }
                Start-Sleep -Seconds ([math]::Min(2 * $i, 6))
            }
        }
        Write-UFLog -Level Info -Message ("{0} stays locked ({1}). Moving its contents aside instead." -f $Path, $lastError)
        Write-UFLog -Level Debug -Message ("Lock context: {0}" -f (Get-UFLockContext))
        New-Item -ItemType Directory -Path $backup -Force | Out-Null
        Add-UFChange -Type 'FolderMove' -RepairId $RepairId -Data @{ Original = $Path; Backup = $backup; Services = $Services }
        $moved = 0
        $stuck = @()
        foreach ($child in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)) {
            try {
                Move-Item -LiteralPath $child.FullName -Destination $backup -Force -ErrorAction Stop
                $moved++
            } catch {
                $stuck += $child.Name
            }
        }
        if ($stuck) {
            if ($moved -eq 0) { throw ("Could not reset {0}: it and everything in it are locked ({1}). Restart the computer and run again." -f $Path, $lastError) }
            Write-UFLog -Level Warn -Message ("Moved {0} item(s) from {1}; still locked: {2}" -f $moved, $Path, ($stuck -join ', '))
        } else {
            Write-UFLog -Level Ok -Message ("Moved the contents of {0} to {1}" -f $Path, $newName)
        }
    }
}

function Get-UFLockContext {
    <#
    .SYNOPSIS
    Describes which update services and worker processes are running, to explain a locked folder in the log.
    #>
    [CmdletBinding()]
    param()
    $svc = @(Get-Service -Name wuauserv, BITS, CryptSvc, UsoSvc, DoSvc, TrustedInstaller, WaaSMedicSvc -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -ne 'Stopped' } | ForEach-Object { "$($_.Name)=$($_.Status)" })
    $proc = @(Get-Process -Name MoUsoCoreWorker, TiWorker, WaaSMedicAgent, UsoClient, wuauclt, SIHClient -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)#$($_.Id)" })
    "services: {0}; processes: {1}" -f ($(if ($svc) { $svc -join ', ' } else { 'none' })), ($(if ($proc) { $proc -join ', ' } else { 'none' }))
}

function Suspend-UFServiceStart {
    <#
    .SYNOPSIS
    Disables services for the length of a reset so triggers can't restart them mid-way. Returns what to restore.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string[]] $Name, [Parameter(Mandatory)] [string] $RepairId)
    $saved = @()
    foreach ($n in $Name) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
        $start = Get-UFRegistryValue -Path $key -Name 'Start'
        if ($null -eq $start -or $start -eq 4) { continue }
        Invoke-UFStep -Description "hold $n disabled during the reset" -Action {
            Add-UFChange -Type 'ServiceStart' -RepairId $RepairId -Data @{ Name = $n; Start = $start; DelayedAutostart = (Get-UFRegistryValue -Path $key -Name 'DelayedAutostart') }
            Set-UFServiceStartValue -Name $n -Start 4 -Confirm:$false
        }
        $saved += [pscustomobject]@{ Name = $n; Key = $key; Start = $start }
    }
    $saved
}

function Resume-UFServiceStart {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Saved = @())
    foreach ($s in $Saved) {
        Invoke-UFStep -Description ("restore {0} start value {1}" -f $s.Name, $s.Start) -Action {
            try { Set-UFServiceStartValue -Name $s.Name -Start ([int] $s.Start) -Confirm:$false }
            catch { Write-UFLog -Level Error -Message ("Could not restore the start mode of {0}: {1}. Run Undo-WindowsUpdateRepair to fix it." -f $s.Name, $_.Exception.Message) }
        }
    }
}

function Export-UFRegistryKey {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Key, [Parameter(Mandatory)] [string] $RepairId, [Parameter(Mandatory)] [string] $FileName)
    $file = Join-Path (Get-UFBackupDir) $FileName
    $r = Invoke-UFNative -FilePath 'reg.exe' -ArgumentList @('export', $Key, $file, '/y') -TimeoutSec 60
    if ($r.ExitCode -ne 0) { throw ("reg export {0} failed: {1}" -f $Key, ($r.Error + $r.Output).Trim()) }
    Add-UFChange -Type 'RegistryExport' -RepairId $RepairId -Data @{ Key = $Key; File = $file }
    $file
}

# Repairs that drive the servicing stack; they wait for other servicing work to finish first.
$script:UFServicingRepairs = @('DismRestore', 'ManifestRepair', 'Sfc', 'ComponentCleanup', 'InPlaceRepair', 'CatalogInstall')

function Get-UFServicingSnapshot {
    <#
    .SYNOPSIS
    What else is using the servicing stack right now: other DISM, update or setup processes, a Windows Installer
    transaction, and how much CPU the servicing worker (TiWorker) used over a short sample.
    #>
    [CmdletBinding()]
    param([int] $SampleSeconds = 8)
    $names = 'dism', 'DismHost', 'wusa', 'SetupHost', 'TiWorker'
    $procs = @(Get-Process -Name $names -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID })
    $tiCpu = 0.0
    $ti = @($procs | Where-Object { $_.ProcessName -eq 'TiWorker' })
    if ($ti) {
        $before = ($ti | ForEach-Object { try { $_.TotalProcessorTime.TotalSeconds } catch { 0 } } | Measure-Object -Sum).Sum
        Start-Sleep -Seconds $SampleSeconds
        $after = (@(Get-Process -Name TiWorker -ErrorAction SilentlyContinue) | ForEach-Object { try { $_.TotalProcessorTime.TotalSeconds } catch { 0 } } | Measure-Object -Sum).Sum
        $tiCpu = [math]::Max(0, $after - $before)
    }
    [pscustomobject]@{
        Processes        = @($procs | ForEach-Object { $_.ProcessName } | Sort-Object -Unique)
        TiWorkerCpu      = $tiCpu
        SampleSeconds    = $SampleSeconds
        InstallerRunning = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress')
    }
}

function Test-UFServicingBusy {
    <#
    .SYNOPSIS
    Turns a servicing snapshot into the reasons servicing is busy (empty when idle). An idle TiWorker that is
    merely still loaded does not count. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Snapshot)
    $why = @()
    foreach ($p in @($Snapshot.Processes)) {
        switch ($p) {
            'dism' { $why += 'another DISM is running' }
            'DismHost' { $why += 'another DISM is running' }
            'wusa' { $why += 'an update package is being installed (wusa)' }
            'SetupHost' { $why += 'a Windows feature update or repair install is running' }
        }
    }
    if ($Snapshot.TiWorkerCpu -ge [math]::Max(1, $Snapshot.SampleSeconds * 0.15)) { $why += 'Windows is installing or servicing updates (TiWorker is busy)' }
    if ($Snapshot.InstallerRunning) { $why += 'a Windows Installer (MSI) install is in progress' }
    @($why | Select-Object -Unique)
}

function Wait-UFServicingIdle {
    <#
    .SYNOPSIS
    Waits (up to -TimeoutMinutes) until nothing else is using the servicing stack, so repairs do not collide
    with an update that is installing. Throws if it stays busy.
    #>
    [CmdletBinding()]
    param([int] $TimeoutMinutes = 30)
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $told = $false
    while ($true) {
        $why = @(Test-UFServicingBusy -Snapshot (Get-UFServicingSnapshot))
        if (-not $why) {
            if ($told) { Write-UFLog -Level Ok -Message 'Servicing is idle now; continuing.' }
            return
        }
        if ((Get-Date) -gt $deadline) {
            throw ("Servicing stayed busy for {0} minutes ({1}). Let it finish or restart, then run again." -f $TimeoutMinutes, ($why -join '; '))
        }
        if (-not $told) { Write-UFLog -Level Info -Message ("Waiting for other servicing work to finish: {0}." -f ($why -join '; ')); $told = $true }
        Start-Sleep -Seconds 20
    }
}

function Invoke-UFDism {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string[]] $Arguments, [int] $TimeoutSec = 7200)
    $r = Invoke-UFNative -FilePath 'dism.exe' -ArgumentList (@('/Online', '/English', '/NoRestart') + $Arguments) -TimeoutSec $TimeoutSec
    $logLine = ($r.Output -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 3) -join ' | '
    Write-UFLog -Level Debug -Message ("DISM exit {0}: {1}" -f $r.ExitHex, $logLine)
    $r
}

function ConvertTo-UFDismSource {
    <#
    .SYNOPSIS
    Turns "D:\sources\install.wim:1", "D:\sources\install.esd:3" or a folder into DISM /Source syntax.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Source)
    if ($Source -match '^(?i)(wim|esd):') { return $Source }
    if ($Source -match '^(.+\.(wim|esd))(?::(\d+))?$') {
        $kind = $Matches[2].ToUpperInvariant()
        $idx = 1
        if ($Matches[3]) { $idx = [int] $Matches[3] }
        return ('{0}:{1}:{2}' -f $kind, $Matches[1], $idx)
    }
    return $Source
}

# ---------------------------------------------------------------- repairs

function Repair-UFServices {
    [CmdletBinding()]
    param([hashtable] $Context)
    $changed = 0
    foreach ($spec in ($script:UFServiceSpec | Where-Object { $_.Managed })) {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $spec.Name) -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        if ($spec.Expected -contains $svc.StartMode) { continue }
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $spec.Name
        $oldStart = Get-UFRegistryValue -Path $key -Name 'Start'
        $oldDelayed = Get-UFRegistryValue -Path $key -Name 'DelayedAutostart'
        $mode = 'demand'
        if ($spec.Default -eq 'Auto') { $mode = 'auto' }
        if ($spec.Name -in @('UsoSvc', 'DoSvc')) { $mode = 'delayed-auto' }
        Invoke-UFStep -Description ("set {0} start mode from {1} to {2}" -f $spec.Name, $svc.StartMode, $mode) -Action {
            Add-UFChange -Type 'ServiceStart' -RepairId 'Services' -Data @{ Name = $spec.Name; Start = $oldStart; DelayedAutostart = $oldDelayed }
            $r = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('config', $spec.Name, 'start=', $mode) -TimeoutSec 30
            if ($r.ExitCode -ne 0) { throw ("sc config {0} failed ({1}): {2}" -f $spec.Name, $r.ExitCode, $r.Output.Trim()) }
            Write-UFLog -Level Ok -Message ("{0} start mode set to {1}" -f $spec.Name, $mode)
        }
        $changed++
    }
    foreach ($n in @('CryptSvc', 'BITS', 'wuauserv')) { Start-UFService -Name $n }
    if ($changed -eq 0) { return 'Start modes were already correct; core services started.' }
    return ('Fixed {0} service start mode(s).' -f $changed)
}

function Repair-UFTimeSync {
    [CmdletBinding()]
    param([hashtable] $Context)
    $cfg = Invoke-UFNative -FilePath 'w32tm.exe' -ArgumentList @('/query', '/configuration') -TimeoutSec 30
    $cfgFile = Join-Path (Get-UFBackupDir) 'w32tm-configuration.txt'
    if (-not $script:UFDryRun) { Set-Content -LiteralPath $cfgFile -Value $cfg.Output -Encoding UTF8 }
    $w32 = Get-Service -Name W32Time -ErrorAction SilentlyContinue
    if ($w32 -and $w32.StartType -eq 'Disabled') {
        Invoke-UFStep -Description 'set Windows Time to manual start' -Action { [void] (Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('config', 'W32Time', 'start=', 'demand')) }
    }
    Start-UFService -Name W32Time
    $result = Invoke-UFStep -Description 'force a time resync' -Action { Invoke-UFNative -FilePath 'w32tm.exe' -ArgumentList @('/resync', '/force') -TimeoutSec 60 }
    if ($script:UFDryRun) { return 'Would resync the clock.' }
    if ($result.ExitCode -eq 0) { return 'Clock resynchronised.' }
    $domain = $false
    try { $domain = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { Write-Verbose "$_" }
    if ($domain) {
        throw ('Resync failed on a domain member ({0}). Check that a domain controller is reachable; the time source was left alone.' -f $result.Output.Trim())
    }
    Write-UFLog -Level Info -Message 'Resync failed; pointing Windows Time at time.windows.com.'
    [void] (Invoke-UFNative -FilePath 'w32tm.exe' -ArgumentList @('/config', '/manualpeerlist:time.windows.com,0x9', '/syncfromflags:manual', '/update') -TimeoutSec 30)
    $again = Invoke-UFNative -FilePath 'w32tm.exe' -ArgumentList @('/resync', '/force') -TimeoutSec 60
    if ($again.ExitCode -ne 0) { throw ("Time resync still failing: {0}" -f $again.Output.Trim()) }
    return 'Clock resynchronised against time.windows.com (previous configuration saved).'
}

function Repair-UFBitsQueue {
    [CmdletBinding()]
    param([hashtable] $Context, [switch] $LeaveStopped)
    [void] (Stop-UFService -Name BITS)
    $dir = Join-Path $env:ALLUSERSPROFILE 'Microsoft\Network\Downloader'
    if (Test-Path -LiteralPath $dir) {
        $files = @(Get-ChildItem -LiteralPath $dir -Force -File -ErrorAction SilentlyContinue)
        if ($files) {
            $dest = Join-Path (Get-UFBackupDir) 'bits-downloader'
            Invoke-UFStep -Description ("move {0} BITS queue file(s) from {1} to the run backup" -f $files.Count, $dir) -Action {
                New-Item -ItemType Directory -Path $dest -Force | Out-Null
                foreach ($f in $files) { Move-Item -LiteralPath $f.FullName -Destination $dest -Force -ErrorAction Stop }
                Add-UFChange -Type 'FolderMove' -RepairId 'BitsQueue' -Data @{ Original = $dir; Backup = $dest; Services = @('BITS') }
            }
        }
    }
    if (-not $LeaveStopped) { Start-UFService -Name BITS }
    'BITS queue cleared.'
}

function Repair-UFResetComponents {
    [CmdletBinding()]
    param([hashtable] $Context)
    $cryptStuck = $null
    # Helpers first, best effort: some builds refuse to stop them, and they don't own the folders we rename.
    foreach ($s in @('UsoSvc', 'DoSvc', 'msiserver')) {
        try { [void] (Stop-UFService -Name $s -TimeoutSec 30) } catch { Write-UFLog -Level Info -Message ("{0} did not stop; continuing." -f $s) }
    }
    $held = @()
    try {
        # Triggers restart Windows Update and BITS within seconds; hold them disabled until the folders are swapped.
        $held = @(Suspend-UFServiceStart -Name @('wuauserv', 'BITS') -RepairId 'ResetComponents')
        foreach ($s in @('wuauserv', 'BITS')) { [void] (Stop-UFService -Name $s) }
        # catroot2 belongs to CryptSvc alone. If it will not stop, still reset the update cache and say so.
        try { [void] (Stop-UFService -Name 'CryptSvc') } catch { $cryptStuck = $_.Exception.Message }
        Rename-UFFolderAside -Path (Join-Path $env:windir 'SoftwareDistribution') -RepairId 'ResetComponents' -Services @('wuauserv', 'BITS', 'UsoSvc', 'DoSvc')
        if (-not $cryptStuck) {
            Rename-UFFolderAside -Path (Join-Path $env:windir 'System32\catroot2') -RepairId 'ResetComponents' -Services @('CryptSvc')
        } else {
            Write-UFLog -Level Warn -Message ("Left catroot2 in place: {0}" -f $cryptStuck)
        }
        [void] (Repair-UFBitsQueue -Context $Context -LeaveStopped)
    } finally {
        Resume-UFServiceStart -Saved $held
        # Always bring services back, even if a step failed.
        foreach ($s in @('CryptSvc', 'BITS', 'wuauserv', 'UsoSvc', 'DoSvc')) { Start-UFService -Name $s }
    }
    if ($cryptStuck) { return 'Update cache reset (old copy kept for undo). The catalog database (catroot2) was left as is because Cryptographic Services would not stop; restart and run ResetComponents again to reset it too.' }
    'Update cache and catalog database reset (old copies kept for undo).'
}

function Repair-UFFreeSpace {
    [CmdletBinding()]
    param([hashtable] $Context)
    $before = $null
    try { $before = (Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive)).FreeSpace } catch { Write-Verbose "$_" }
    $dl = Join-Path $env:windir 'SoftwareDistribution\Download'
    if (Test-Path -LiteralPath $dl) {
        [void] (Stop-UFService -Name wuauserv)
        [void] (Stop-UFService -Name BITS)
        try {
            $size = Get-UFFolderSize -Path $dl
            Invoke-UFStep -Description ("empty the update download cache ({0})" -f (Format-UFBytes $size)) -Action {
                Get-ChildItem -LiteralPath $dl -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }
        } finally {
            Start-UFService -Name BITS
            Start-UFService -Name wuauserv
        }
    }
    if (Get-Command -Name Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
        Invoke-UFStep -Description 'empty the Delivery Optimization cache' -Action {
            try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop } catch { Write-UFLog -Level Warn -Message "Delivery Optimization cache: $($_.Exception.Message)" }
        }
    }
    if ($script:UFDryRun -or $null -eq $before) { return 'Caches emptied.' }
    $after = (Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive)).FreeSpace
    ('Freed {0}. Now {1} free.' -f (Format-UFBytes ([math]::Max(0, $after - $before))), (Format-UFBytes $after))
}

function Repair-UFDismRestore {
    [CmdletBinding()]
    param([hashtable] $Context)
    $dismArgs = @('/Cleanup-Image', '/RestoreHealth')
    if ($Context.Source) {
        if ($script:UFDryRun) {
            $dismArgs += @("/Source:$($Context.Source)", '/LimitAccess')
        } else {
            $plat = Get-UFPlatform
            $u = Resolve-UFUserSource -Source $Context.Source -Build $plat.Build -EditionId $plat.EditionId -WorkDir (Join-Path $script:UFState.RunDir 'sources')
            $dismArgs += @($u.DismSources | ForEach-Object { "/Source:$_" }) + '/LimitAccess'
        }
    }
    Write-UFLog -Level Info -Message 'DISM /RestoreHealth can take 10 to 40 minutes and may look stuck at 62% or 84%. That is normal.'
    $r = Invoke-UFStep -Description ("run dism {0}" -f ($dismArgs -join ' ')) -Action { Invoke-UFDism -Arguments $dismArgs }
    if ($script:UFDryRun) { return 'Would repair the component store.' }
    if ($r.TimedOut) { throw 'DISM did not finish within 2 hours.' }
    if ($r.ExitCode -eq 0) { return 'Component store repaired (or already healthy).' }
    if ($r.ExitCode -eq 3010) { $Context.RebootNeeded = $true; return 'Component store repaired; restart needed.' }
    $info = Get-UFErrorInfo -Code $r.ExitHex
    $hint = ''
    if ($r.ExitHex -eq '0x800F081F' -or $r.ExitHex -eq '0x800F0906' -or $r.ExitHex -eq '0x800F0950') {
        $hint = ' DISM could not get repair files. Mount matching Windows media and run again with -Source "<drive>:\sources\install.wim:<index>".'
    }
    throw ('DISM failed with {0} ({1}).{2} See %windir%\Logs\DISM\dism.log.' -f $r.ExitHex, $info.Name, $hint)
}

function Repair-UFSfc {
    [CmdletBinding()]
    param([hashtable] $Context)
    $started = Get-Date
    $r = Invoke-UFStep -Description 'run sfc /scannow' -Action { Invoke-UFNative -FilePath 'sfc.exe' -ArgumentList @('/scannow') -TimeoutSec 5400 -Encoding Unicode }
    if ($script:UFDryRun) { return 'Would scan system files.' }
    $o = $r.Output
    $result = $null
    if ($o -match '(?i)did not find any integrity violations') { $result = 'Clean' }
    elseif ($o -match '(?i)found corrupt files and successfully repaired') { $result = 'Repaired' }
    elseif ($o -match '(?i)unable to fix some of them') { $result = 'Unfixed' }
    elseif ($o -match '(?i)could not perform the requested operation') { $result = 'NotRun' }
    else {
        # SFC's message is translated on non-English Windows; its CBS.log [SR] lines are not.
        $cbs = Join-Path $env:windir 'Logs\CBS\CBS.log'
        if (Test-Path -LiteralPath $cbs) { $result = ConvertFrom-UFSfcCbs -Lines (Read-UFFileTail -Path $cbs -MaxBytes 32MB) -Since $started }
    }
    switch ($result) {
        'Clean' { return 'No system file problems found.' }
        'Repaired' { $Context.RebootNeeded = $true; return 'Corrupt system files found and repaired. Restart recommended.' }
        'Unfixed' { throw 'SFC found corrupt files it could not fix. Run ManifestRepair (with -Source if needed) and then Sfc again. Details: %windir%\Logs\CBS\CBS.log.' }
        'NotRun' { throw 'SFC could not run. Restart (a repair may be pending) and try again.' }
    }
    if ($r.ExitCode -ne 0) { throw ("SFC exited with {0}." -f $r.ExitHex) }
    'SFC finished.'
}

function ConvertFrom-UFSfcCbs {
    <#
    .SYNOPSIS
    Reads the outcome of an SFC run from its CBS.log [SR] lines, which are English in every Windows language.
    Returns Clean, Repaired, Unfixed or $null. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Lines = @(), [datetime] $Since = [datetime]::MinValue)
    $sr = @($Lines | Where-Object { $_ -match '\[SR\]' } | Where-Object {
            $t = ConvertFrom-UFCbsTime -Line $_
            (-not $t) -or $t -ge $Since.AddSeconds(-5)
        })
    if (-not $sr) { return $null }
    if ($sr -match 'Cannot repair member file|Could not reproject corrupted file|Unable to repair') { return 'Unfixed' }
    if ($sr -match 'Repairing corrupted file|Repaired file|Repairing [1-9]\d* components') { return 'Repaired' }
    if ($sr -match 'Verify complete|Repairing 0 components') { return 'Clean' }
    $null
}

function Repair-UFComponentCleanup {
    [CmdletBinding()]
    param([hashtable] $Context)
    $r = Invoke-UFStep -Description 'run dism /Cleanup-Image /StartComponentCleanup' -Action { Invoke-UFDism -Arguments @('/Cleanup-Image', '/StartComponentCleanup') }
    if ($script:UFDryRun) { return 'Would clean up superseded components.' }
    if ($r.ExitCode -ne 0) { throw ("Component cleanup failed with {0}." -f $r.ExitHex) }
    'Superseded components cleaned up.'
}

function Repair-UFServiceSecurity {
    [CmdletBinding()]
    param([hashtable] $Context)
    foreach ($n in @('BITS', 'wuauserv')) {
        $cur = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('sdshow', $n) -TimeoutSec 30
        $sddl = ($cur.Output -split "`r?`n" | Where-Object { $_ -match '^\s*[DO]:' } | Select-Object -First 1)
        if ($sddl) { $sddl = $sddl.Trim() }
        if ($sddl -eq $script:UFDefaultServiceSddl) { Write-UFLog -Level Info -Message "$n already has default permissions."; continue }
        Invoke-UFStep -Description "reset the security descriptor of $n" -Action {
            if ($sddl) { Add-UFChange -Type 'ServiceSddl' -RepairId 'ServiceSecurity' -Data @{ Name = $n; Sddl = $sddl } }
            $r = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('sdset', $n, $script:UFDefaultServiceSddl) -TimeoutSec 30
            if ($r.ExitCode -ne 0) { throw ("sc sdset {0} failed: {1}" -f $n, $r.Output.Trim()) }
            Write-UFLog -Level Ok -Message "$n permissions reset."
        }
    }
    'Service permissions reset.'
}

function Repair-UFWinHttpProxy {
    [CmdletBinding()]
    param([hashtable] $Context)
    $p = Get-UFWinHttpProxy
    if ($p.Direct) { return 'WinHTTP already uses direct access.' }
    Invoke-UFStep -Description ("reset WinHTTP proxy {0} to direct access" -f $p.Server) -Action {
        Add-UFChange -Type 'WinHttpProxy' -RepairId 'WinHttpProxy' -Data @{ Server = $p.Server; Bypass = $p.Bypass }
        $r = Invoke-UFNative -FilePath 'netsh.exe' -ArgumentList @('winhttp', 'reset', 'proxy') -TimeoutSec 30
        if ($r.ExitCode -ne 0) { throw "netsh winhttp reset proxy failed: $($r.Output.Trim())" }
    }
    ('WinHTTP proxy {0} removed (saved for undo). If this network needs a proxy, run: netsh winhttp import proxy source=ie' -f $p.Server)
}

function Repair-UFPolicyReset {
    [CmdletBinding()]
    param([hashtable] $Context)
    $key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    if (-not (Test-Path ('Registry::' + $key))) { return 'No local Windows Update policy key.' }
    Invoke-UFStep -Description "export and delete $key" -Action {
        [void] (Export-UFRegistryKey -Key $key -RepairId 'PolicyReset' -FileName 'WindowsUpdate-policy.reg')
        Remove-Item -LiteralPath ('Registry::' + $key) -Recurse -Force -ErrorAction Stop
    }
    Restart-UFWuauserv
    'Local Windows Update policy cleared (exported for undo). Domain Group Policy will re-apply at the next refresh.'
}

function Repair-UFWsusIdentity {
    [CmdletBinding()]
    param([hashtable] $Context)
    $key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
    [void] (Stop-UFService -Name wuauserv)
    try {
        Invoke-UFStep -Description 'export and remove the WSUS client identity values' -Action {
            [void] (Export-UFRegistryKey -Key $key -RepairId 'WsusIdentity' -FileName 'WindowsUpdate-identity.reg')
            foreach ($v in @('SusClientId', 'SusClientIDValidation', 'PingID', 'AccountDomainSid')) {
                Remove-ItemProperty -LiteralPath ('Registry::' + $key) -Name $v -ErrorAction SilentlyContinue
            }
        }
    } finally {
        Start-UFService -Name wuauserv
    }
    'WSUS identity reset. The machine will register with a new SusClientId at the next scan.'
}

function Repair-UFTxfReset {
    [CmdletBinding()]
    param([hashtable] $Context)
    $drive = $env:SystemDrive + '\'
    Invoke-UFStep -Description "set the transaction log on $drive to reset at next boot" -Action {
        $r = Invoke-UFNative -FilePath 'fsutil.exe' -ArgumentList @('resource', 'setautoreset', 'true', $drive) -TimeoutSec 30
        if ($r.ExitCode -ne 0) { throw "fsutil failed: $($r.Output.Trim())" }
    }
    $Context.RebootNeeded = $true
    'Transaction log will reset at the next restart.'
}

function Restart-UFWuauserv {
    [CmdletBinding()]
    param()
    [void] (Stop-UFService -Name wuauserv)
    Start-UFService -Name wuauserv
}

function Repair-UFRescan {
    [CmdletBinding()]
    param([hashtable] $Context)
    if ($script:UFDryRun) { Write-UFLog -Level Info -Message '[dry run] would run an update scan'; return 'Would run an update scan.' }
    $scan = Invoke-UFUpdateScan
    $Context.Scan = $scan
    if (-not $scan.Ok) {
        $info = Get-UFErrorInfo -Code $scan.Code
        throw ('Update scan still fails: {0} {1}. {2}' -f $scan.Code, $info.Name, $info.Cause)
    }
    ('Update scan works. {0} update(s) available.' -f $scan.Count)
}

function Invoke-UFUpdateScan {
    <#
    .SYNOPSIS
    Runs a Windows Update Agent search. A successful search proves the agent, its services, the datastore and the connection to the update source all work.
    #>
    [CmdletBinding()]
    param([string] $Criteria = 'IsInstalled=0 and IsHidden=0 and Type=''Software''', [switch] $WindowsUpdate)
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $session.ClientApplicationID = 'OS Windows Update Repair'
        $searcher = $session.CreateUpdateSearcher()
        # 2 = ssWindowsUpdate: ask Microsoft directly instead of the configured WSUS server.
        if ($WindowsUpdate) { $searcher.ServerSelection = 2 }
        $res = $searcher.Search($Criteria)
        $titles = @()
        foreach ($u in $res.Updates) { $titles += $u.Title }
        [pscustomobject]@{ Ok = $true; Count = $res.Updates.Count; Titles = $titles; Code = $null; Error = $null; Updates = $res.Updates }
    } catch {
        $code = ConvertTo-UFHex -Value $_.Exception.HResult
        if ($_.Exception.InnerException) { $code = ConvertTo-UFHex -Value $_.Exception.InnerException.HResult }
        [pscustomobject]@{ Ok = $false; Count = 0; Titles = @(); Code = $code; Error = $_.Exception.Message; Updates = $null }
    }
}

function Invoke-UFRepairById {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Id, [Parameter(Mandatory)] [hashtable] $Context)
    $fn = 'Repair-UF' + $Id
    if (-not (Get-Command -Name $fn -ErrorAction SilentlyContinue)) { throw "No implementation for repair $Id" }
    & $fn -Context $Context
}
