# Undo reverses the changes recorded in a run's undo-manifest.json, newest first.

function Get-UFRunList {
    [CmdletBinding()]
    param([string] $Root = (Get-UFDataRoot))
    $runs = Join-Path $Root 'runs'
    if (-not (Test-Path -LiteralPath $runs)) { return @() }
    Get-ChildItem -LiteralPath $runs -Directory | Sort-Object Name -Descending | ForEach-Object {
        $m = Join-Path $_.FullName 'undo-manifest.json'
        $changes = 0; $undone = $false
        if (Test-Path -LiteralPath $m) {
            try {
                $j = Get-Content -LiteralPath $m -Raw | ConvertFrom-Json
                $changes = @($j.Changes).Count
                $undone = [bool] $j.PSObject.Properties['UndoneUtc']
            } catch { Write-Verbose "Bad manifest in $($_.FullName)" }
        }
        [pscustomobject]@{ RunId = $_.Name; Path = $_.FullName; Changes = $changes; Undone = $undone }
    }
}

function Get-UFChangeServices {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Change, [string[]] $Default = @())
    if ($Change.PSObject.Properties['Services'] -and $Change.Services) { return @($Change.Services) }
    if ($Change.PSObject.Properties['Service'] -and $Change.Service) { return @($Change.Service) }
    $Default
}

function Invoke-UFRetry {
    <#
    .SYNOPSIS
    Runs a file operation, retrying while update services or their workers still hold the files.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [scriptblock] $Action, [string[]] $Services = @(), [int] $Attempts = 6)
    for ($i = 1; $i -le $Attempts; $i++) {
        try { & $Action; return } catch {
            if ($i -eq $Attempts) { throw }
            Write-UFLog -Level Debug -Message ("Attempt {0} failed: {1}" -f $i, $_.Exception.Message)
            foreach ($s in $Services) { try { [void] (Stop-UFService -Name $s -TimeoutSec 20) } catch { Write-UFLog -Level Debug -Message "$_" } }
            Start-Sleep -Seconds ([math]::Min(2 * $i, 6))
        }
    }
}

function Invoke-UFWithServicesHeld {
    <#
    .SYNOPSIS
    Holds services disabled and stopped while an action runs, then restores their start values and starts them.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Name = @(), [Parameter(Mandatory)] [scriptblock] $Action)
    $saved = @()
    try {
        foreach ($n in $Name) {
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
            $start = Get-UFRegistryValue -Path $key -Name 'Start'
            if ($null -ne $start -and $start -ne 4 -and -not $script:UFDryRun) {
                try { Set-UFServiceStartValue -Name $n -Start 4 -Confirm:$false } catch { Write-UFLog -Level Debug -Message ("Hold {0}: {1}" -f $n, $_.Exception.Message) }
                $saved += [pscustomobject]@{ Name = $n; Key = $key; Start = $start }
            }
            try { [void] (Stop-UFService -Name $n) } catch { Write-UFLog -Level Info -Message "$n did not stop; continuing." }
        }
        & $Action
    } finally {
        Resume-UFServiceStart -Saved $saved
        foreach ($n in $Name) { Start-UFService -Name $n }
    }
}

function Invoke-UFUndoChange {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Change)
    switch ($Change.Type) {
        'FolderRename' {
            if (-not (Test-Path -LiteralPath $Change.Backup)) { return "Backup $($Change.Backup) is gone; skipped." }
            $svcs = Get-UFChangeServices -Change $Change -Default @('wuauserv', 'BITS', 'CryptSvc')
            Invoke-UFWithServicesHeld -Name $svcs -Action {
                if (Test-Path -LiteralPath $Change.Original) {
                    $aside = "{0}.undo-{1}" -f (Split-Path -Leaf $Change.Original), (Get-Date).ToString('yyyyMMddHHmmss')
                    Invoke-UFStep -Description ("rename the current {0} to {1}" -f $Change.Original, $aside) -Action {
                        Invoke-UFRetry -Services $svcs -Action { Rename-Item -LiteralPath $Change.Original -NewName $aside -ErrorAction Stop }
                    }
                }
                Invoke-UFStep -Description ("restore {0} from {1}" -f $Change.Original, $Change.Backup) -Action {
                    Invoke-UFRetry -Services $svcs -Action { Rename-Item -LiteralPath $Change.Backup -NewName (Split-Path -Leaf $Change.Original) -ErrorAction Stop }
                }
            }
            return "Restored $($Change.Original)."
        }
        'FolderMove' {
            if (-not (Test-Path -LiteralPath $Change.Backup)) { return "Backup $($Change.Backup) is gone; skipped." }
            $svcs = Get-UFChangeServices -Change $Change
            Invoke-UFWithServicesHeld -Name $svcs -Action {
                Invoke-UFStep -Description ("move files from {0} back to {1}" -f $Change.Backup, $Change.Original) -Action {
                    if (-not (Test-Path -LiteralPath $Change.Original)) { New-Item -ItemType Directory -Path $Change.Original -Force | Out-Null }
                    # Whatever was created since the reset goes to the run backup, so the folder ends up exactly as it
                    # was: an old BITS (ESE) database next to newer log files can keep BITS from starting.
                    $current = @(Get-ChildItem -LiteralPath $Change.Original -Force -ErrorAction SilentlyContinue)
                    if ($current) {
                        $replaced = '{0}.replaced-{1}' -f $Change.Backup, (Get-Date).ToString('yyyyMMddHHmmss')
                        New-Item -ItemType Directory -Path $replaced -Force | Out-Null
                        foreach ($c in $current) {
                            try { Invoke-UFRetry -Services $svcs -Action { Move-Item -LiteralPath $c.FullName -Destination $replaced -Force -ErrorAction Stop } }
                            catch { Write-UFLog -Level Debug -Message ("Left {0} in place: {1}" -f $c.FullName, $_.Exception.Message) }
                        }
                    }
                    foreach ($item in @(Get-ChildItem -LiteralPath $Change.Backup -Force)) {
                        $target = Join-Path $Change.Original $item.Name
                        # A new item that could not be moved away above: keep it aside here, restore the old one.
                        if (Test-Path -LiteralPath $target) { Rename-Item -LiteralPath $target -NewName ("{0}.undo-{1}" -f $item.Name, (Get-Date).ToString('yyyyMMddHHmmss')) -ErrorAction Stop }
                        Invoke-UFRetry -Services $svcs -Action { Move-Item -LiteralPath $item.FullName -Destination $Change.Original -Force -ErrorAction Stop }
                    }
                }
            }
            return "Moved files back to $($Change.Original)."
        }
        'ServiceStart' {
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $Change.Name
            Invoke-UFStep -Description ("restore {0} start value {1}" -f $Change.Name, $Change.Start) -Action {
                if ($null -ne $Change.Start) { Set-UFServiceStartValue -Name $Change.Name -Start ([int] $Change.Start) -Confirm:$false }
                if ($null -ne $Change.DelayedAutostart) { Set-ItemProperty -LiteralPath $key -Name 'DelayedAutostart' -Value ([int] $Change.DelayedAutostart) -Type DWord -ErrorAction Stop }
                else { Remove-ItemProperty -LiteralPath $key -Name 'DelayedAutostart' -ErrorAction SilentlyContinue }
            }
            return "Restored start mode of $($Change.Name)."
        }
        'ServiceSddl' {
            Invoke-UFStep -Description ("restore the security descriptor of {0}" -f $Change.Name) -Action {
                $r = Invoke-UFNative -FilePath 'sc.exe' -ArgumentList @('sdset', $Change.Name, $Change.Sddl) -TimeoutSec 30
                if ($r.ExitCode -ne 0) { throw "sc sdset failed: $($r.Output.Trim())" }
            }
            return "Restored permissions of $($Change.Name)."
        }
        'RegistryExport' {
            if (-not (Test-Path -LiteralPath $Change.File)) { return "Export $($Change.File) is gone; skipped." }
            Invoke-UFStep -Description ("import {0}" -f $Change.File) -Action {
                $r = Invoke-UFNative -FilePath 'reg.exe' -ArgumentList @('import', $Change.File) -TimeoutSec 60
                if ($r.ExitCode -ne 0) { throw "reg import failed: $(($r.Error + $r.Output).Trim())" }
            }
            return "Re-imported $($Change.Key)."
        }
        'WinHttpProxy' {
            $netshArgs = @('winhttp', 'set', 'proxy', ('proxy-server={0}' -f $Change.Server))
            if ($Change.Bypass) { $netshArgs += ('bypass-list={0}' -f $Change.Bypass) }
            Invoke-UFStep -Description ("restore WinHTTP proxy {0}" -f $Change.Server) -Action {
                $r = Invoke-UFNative -FilePath 'netsh.exe' -ArgumentList $netshArgs -TimeoutSec 30
                if ($r.ExitCode -ne 0) { throw "netsh failed: $($r.Output.Trim())" }
            }
            return "Restored WinHTTP proxy $($Change.Server)."
        }
        'FileBackup' {
            if (-not (Test-Path -LiteralPath $Change.Backup)) { return "Backup $($Change.Backup) is gone; skipped." }
            Invoke-UFStep -Description ("restore {0} from the backup" -f $Change.Path) -Action { Copy-Item -LiteralPath $Change.Backup -Destination $Change.Path -Force -ErrorAction Stop }
            return "Restored $($Change.Path)."
        }
        'PageFileAuto' {
            Invoke-UFStep -Description 'put the page file settings back' -Action { Restore-UFPageFileSettings -Change $Change }
            return 'Put the page file settings back; restart for them to take effect.'
        }
        'FirewallRuleDisabled' {
            Invoke-UFStep -Description ("turn firewall rule '{0}' back on" -f $Change.DisplayName) -Action { Enable-NetFirewallRule -Name $Change.Name -ErrorAction Stop }
            return "Turned firewall rule '$($Change.DisplayName)' back on."
        }
        'TaskEnabled' {
            Invoke-UFStep -Description ("disable task {0}{1} again" -f $Change.Path, $Change.Name) -Action { Disable-ScheduledTask -TaskPath $Change.Path -TaskName $Change.Name -ErrorAction Stop | Out-Null }
            return "Disabled $($Change.Path)$($Change.Name) again."
        }
        'CertAdded' {
            # The step action runs in its own scope; count through a shared table.
            $removed = @{ N = 0 }
            Invoke-UFStep -Description ("remove {0} root certificate(s) the repair added" -f @($Change.Thumbprints).Count) -Action {
                foreach ($t in @($Change.Thumbprints)) {
                    $c = Join-Path $Change.Store $t
                    if (Test-Path -LiteralPath $c) { Remove-Item -LiteralPath $c -Force -ErrorAction Stop; $removed.N = $removed.N + 1 }
                }
            }
            return ('Removed {0} added root certificate(s).' -f $removed.N)
        }
        'UpdateHidden' {
            Invoke-UFStep -Description ("unhide update {0}" -f $Change.Title) -Action {
                $session = New-Object -ComObject 'Microsoft.Update.Session'
                $res = $session.CreateUpdateSearcher().Search("UpdateID='$($Change.UpdateId)' and IsHidden=1")
                foreach ($u in $res.Updates) { $u.IsHidden = $false }
            }
            return "Unhid $($Change.Title)."
        }
        default { return "Unknown change type $($Change.Type); skipped." }
    }
}
