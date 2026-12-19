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

function Invoke-UFUndoChange {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Change)
    switch ($Change.Type) {
        'FolderRename' {
            if (-not (Test-Path -LiteralPath $Change.Backup)) { return "Backup $($Change.Backup) is gone; skipped." }
            foreach ($s in @('wuauserv', 'BITS', 'CryptSvc')) { [void] (Stop-UFService -Name $s) }
            try {
                if (Test-Path -LiteralPath $Change.Original) {
                    $aside = "{0}.undo-{1}" -f (Split-Path -Leaf $Change.Original), (Get-Date).ToString('yyyyMMddHHmmss')
                    Invoke-UFStep -Description ("rename the current {0} to {1}" -f $Change.Original, $aside) -Action { Rename-Item -LiteralPath $Change.Original -NewName $aside -ErrorAction Stop }
                }
                Invoke-UFStep -Description ("restore {0} from {1}" -f $Change.Original, $Change.Backup) -Action { Rename-Item -LiteralPath $Change.Backup -NewName (Split-Path -Leaf $Change.Original) -ErrorAction Stop }
            } finally {
                foreach ($s in @('CryptSvc', 'BITS', 'wuauserv', 'UsoSvc', 'DoSvc')) { Start-UFService -Name $s }
            }
            return "Restored $($Change.Original)."
        }
        'FolderMove' {
            if (-not (Test-Path -LiteralPath $Change.Backup)) { return "Backup $($Change.Backup) is gone; skipped." }
            if ($Change.Service) { [void] (Stop-UFService -Name $Change.Service) }
            try {
                Invoke-UFStep -Description ("move files from {0} back to {1}" -f $Change.Backup, $Change.Original) -Action {
                    if (-not (Test-Path -LiteralPath $Change.Original)) { New-Item -ItemType Directory -Path $Change.Original -Force | Out-Null }
                    Get-ChildItem -LiteralPath $Change.Backup -Force | Move-Item -Destination $Change.Original -Force -ErrorAction Stop
                }
            } finally {
                if ($Change.Service) { Start-UFService -Name $Change.Service }
            }
            return "Moved files back to $($Change.Original)."
        }
        'ServiceStart' {
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $Change.Name
            Invoke-UFStep -Description ("restore {0} start value {1}" -f $Change.Name, $Change.Start) -Action {
                if ($null -ne $Change.Start) { Set-ItemProperty -LiteralPath $key -Name 'Start' -Value ([int] $Change.Start) -Type DWord -ErrorAction Stop }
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
        default { return "Unknown change type $($Change.Type); skipped." }
    }
}
