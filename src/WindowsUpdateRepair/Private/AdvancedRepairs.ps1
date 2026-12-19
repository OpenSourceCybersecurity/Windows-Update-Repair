# Repairs for broken manifests and the other causes found in the field.

$script:UFRepairCatalog += @(
    [pscustomobject]@{ Id = 'ServiceRegistry'; Order = 11; Level = 'Deep';     Manual = $false; Reversible = $true;  Reboot = $true;  Minutes = 1
        Name = 'Repair update service registration'
        Description = 'Restores the ImagePath and ServiceDll of Windows Update, BITS, Cryptographic Services, Update Orchestrator and Modules Installer when they point at the wrong program (saved first).' }
    [pscustomobject]@{ Id = 'UpdateTasks';     Order = 12; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Re-enable update scheduled tasks'
        Description = 'Re-enables the Update Orchestrator and Windows Update scan tasks that tweaking tools disable.' }
    [pscustomobject]@{ Id = 'RootCerts';       Order = 22; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 2
        Name = 'Refresh trusted root certificates'
        Description = 'Downloads the current Microsoft trusted root list (certutil -generateSSTFromWU) and adds missing roots. Added certificates are recorded so undo removes them.' }
    [pscustomobject]@{ Id = 'Tls';             Order = 23; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $true;  Minutes = 1
        Name = 'Turn TLS 1.2 and 1.3 back on'
        Description = 'Re-enables TLS 1.2/1.3 for the client side of SChannel and WinHTTP where a hardening script switched them off (registry saved first).' }
    [pscustomobject]@{ Id = 'HostsFile';       Order = 24; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Unblock update servers in the hosts file'
        Description = 'Comments out hosts-file lines that redirect Windows Update servers (the file is backed up first).' }
    [pscustomobject]@{ Id = 'ManifestRepair';  Order = 62; Level = 'Standard'; Manual = $false; Reversible = $false; Reboot = $false; Minutes = 45
        Name = 'Repair broken manifests and packages'
        Description = 'Scans the component store, lists every corrupt or missing manifest, payload and package, repairs from Windows Update, then from -Source, matching media, or the exact cumulative updates that shipped the damaged versions (downloaded from the Microsoft Update Catalog), and reinstalls packages whose manifest is missing.' }
    [pscustomobject]@{ Id = 'CatalogInstall';  Order = 85; Level = 'Standard'; Manual = $false; Reversible = $false; Reboot = $true;  Minutes = 30
        Name = 'Install the failing update from the Microsoft Update Catalog'
        Description = 'For a cumulative update that keeps failing through Windows Update (or the KBs given with -CatalogKB): downloads it and any checkpoint update it needs from the Microsoft Update Catalog, checks the Microsoft signature, and installs it with DISM. Runs after the component store is repaired.' }
    [pscustomobject]@{ Id = 'HideUpdate';      Order = 90; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 2
        Name = 'Hide an update that keeps failing'
        Description = 'Hides updates that fail over and over for reasons a repair cannot fix (driver offers, WinRE partition updates), or the KBs given with -HideKB. Undo unhides them.' }
    [pscustomobject]@{ Id = 'SetupDiag';       Order = 92; Level = 'Safe';     Manual = $false; Reversible = $false; Reboot = $false; Minutes = 5
        Name = 'Analyze a failed feature update (SetupDiag)'
        Description = 'Downloads Microsoft SetupDiag, checks its signature, and runs it on the setup logs to name the rule that matched (driver, app, disk, and so on). Read-only.' }
    [pscustomobject]@{ Id = 'InPlaceRepair';   Order = 95; Level = 'Deep';     Manual = $true;  Reversible = $false; Reboot = $true;  Minutes = 90
        Name = 'Repair install from Windows media'
        Description = 'Last resort when the component store cannot be repaired: runs Windows Setup from matching media (-Source ISO or folder) as an in-place upgrade that keeps apps, files and settings. Does not restart on its own.' }
)

# ---------------------------------------------------------------- manifests and component store

function Format-UFDamage {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Items = @(), [int] $Max = 8)
    @($Items | Select-Object -First $Max | ForEach-Object {
            $where = ''
            if ($_.Build) { $where = " (build $($_.Build).$($_.Ubr)" + $(if ($_.Kb) { ", $($_.Kb)" } else { '' }) + ')' }
            $why = ''
            if ($_.RepairFailed) { $why = " - $($_.RepairFailed)" }
            "{0}: {1}{2}{3}" -f $_.Kind, $_.Identity, $where, $why
        })
}

function Repair-UFManifestRepair {
    [CmdletBinding()]
    param([hashtable] $Context)
    try {
        Invoke-UFManifestRepairCore -Context $Context
    } finally {
        # Downloaded and unpacked updates run to several GB; they are not needed once the repair is over.
        if (-not $script:UFDryRun -and $script:UFState.RunDir) { Remove-UFWorkFolder -Path (Join-Path $script:UFState.RunDir 'sources') }
    }
}

function Remove-UFWorkFolder {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $bytes = (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    try {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        Write-UFLog -Level Info -Message ("Removed {0:N1} GB of temporary repair files." -f ($bytes / 1GB))
    } catch {
        Write-UFLog -Level Warn -Message ("Could not remove all temporary repair files in {0}: {1}" -f $Path, $_.Exception.Message)
    }
}

function Invoke-UFManifestRepairCore {
    [CmdletBinding()]
    param([hashtable] $Context)
    if ($script:UFDryRun) {
        foreach ($m in @(
                'scan the component store (DISM /ScanHealth) and list every corrupt or missing manifest, payload and package'
                'repair from Windows Update (DISM /RestoreHealth)'
                'if anything is still broken, get clean copies from -Source, matching media, or the cumulative updates that shipped the damaged versions (Microsoft Update Catalog), and repair from them'
                'reinstall packages whose manifest is missing from the store'
                'scan again and report what is left')) { Write-UFLog -Level Info -Message "[dry run] would $m" }
        return 'Would repair broken manifests and component store corruption.'
    }
    $work = Join-Path $script:UFState.RunDir 'sources'
    Write-UFLog -Level Info -Message 'Scanning the component store (DISM /ScanHealth). This takes 5 to 20 minutes.'
    $scan = Invoke-UFDism -Arguments @('/Cleanup-Image', '/ScanHealth') -TimeoutSec 3600
    $flag = ConvertFrom-UFDismHealth -Text $scan.Output -ExitCode $scan.ExitCode
    $damage = Get-UFCbsDamage
    $found = @($damage.Unfixed)
    $Context.ManifestFound = Format-UFDamage -Items $found -Max 50
    if (-not $found -and $flag -eq 'Healthy') { return 'No corrupt or missing manifests, payloads or packages found.' }
    Write-UFLog -Level Info -Message ("Found {0} damaged item(s) (store: {1})." -f $found.Count, $flag)
    foreach ($line in (Format-UFDamage -Items $found)) { Write-UFLog -Level Info -Message "  $line" }

    # Pass 1: DISM's own sources: the local update cache, Windows Update, or the WSUS repair content source.
    Write-UFLog -Level Info -Message 'Repairing with DISM /RestoreHealth (local update cache and Windows Update).'
    $r1 = Invoke-UFDism -Arguments @('/Cleanup-Image', '/RestoreHealth')
    $left = @((Get-UFCbsDamage).Unfixed)
    if ($r1.ExitCode -in 0, 3010 -and -not $left) {
        if ($r1.ExitCode -eq 3010) { $Context.RebootNeeded = $true }
        return ('Repaired {0} item(s) with DISM /RestoreHealth.' -f $found.Count)
    }
    Write-UFLog -Level Info -Message ("DISM could not repair everything from its own sources ({0}); getting clean copies elsewhere." -f $r1.ExitHex)

    # Pass 2: admin source, matching media, or the exact updates from the catalog.
    $src = Get-UFRepairSources -Damage $(if ($left) { $left } else { $found }) -Source $Context.Source -NoDownload:([bool] $Context.NoDownload) -WorkDir $work
    foreach ($n in $src.Notes) { Write-UFLog -Level Info -Message $n }
    $sourceArgs = @($src.DismSources | ForEach-Object { "/Source:$_" })
    if ($sourceArgs) {
        Write-UFLog -Level Info -Message ("Repairing from {0} source(s)." -f $sourceArgs.Count)
        $r2 = Invoke-UFDism -Arguments (@('/Cleanup-Image', '/RestoreHealth') + $sourceArgs + '/LimitAccess')
        $left = @((Get-UFCbsDamage).Unfixed)
        if ($r2.ExitCode -in 0, 3010 -and -not $left) {
            if ($r2.ExitCode -eq 3010) { $Context.RebootNeeded = $true }
            return ('Repaired {0} item(s) using {1}.' -f $found.Count, (($src.Notes | Where-Object { $_ -match '^(Downloaded|Found)' }) -join '; '))
        }
    }

    # Pass 3: packages whose manifest or MUM is missing come back by reinstalling the update that ships them.
    $pkgDamage = @($left | Where-Object { $_.Kind -in @('PackageManifestMissing', 'MumMissing', 'MumCorrupt', 'CatalogMissing', 'CatalogCorrupt') })
    if (($pkgDamage -or $r1.ExitHex -eq '0x800F0831') -and $src.Packages) {
        foreach ($p in $src.Packages) {
            Write-UFLog -Level Info -Message ("Reinstalling {0} to restore missing package metadata." -f $(if ($p.Kb) { $p.Kb } else { $p.Path }))
            $r3 = Invoke-UFDism -Arguments @('/Add-Package', "/PackagePath:$($p.Path)")
            if ($r3.ExitCode -eq 3010) { $Context.RebootNeeded = $true }
            elseif ($r3.ExitCode -ne 0) { Write-UFLog -Level Warn -Message ("Reinstall returned {0} ({1})." -f $r3.ExitHex, (Get-UFErrorInfo -Code $r3.ExitHex).Name) }
        }
        $r4 = Invoke-UFDism -Arguments (@('/Cleanup-Image', '/RestoreHealth') + $sourceArgs + $(if ($sourceArgs) { '/LimitAccess' } else { @() }))
        $left = @((Get-UFCbsDamage).Unfixed)
        if ($r4.ExitCode -in 0, 3010 -and -not $left) { return ('Repaired {0} item(s), including reinstalling missing packages.' -f $found.Count) }
    }

    $Context.ManifestRemaining = Format-UFDamage -Items $left -Max 50
    if (-not $left -and -not $found) {
        throw ('DISM reports the store as {0} but CBS.log names no item. See %windir%\Logs\CBS\CBS.log. If updates still fail, run -Only InPlaceRepair -Source <Windows ISO>.' -f $flag)
    }
    throw ("{0} of {1} item(s) are still damaged: {2}. Next step: give a matching Windows ISO with -Source, or run -Only InPlaceRepair -Source <ISO> (keeps apps and files)." -f $left.Count, $found.Count, ((Format-UFDamage -Items $left -Max 3) -join '; '))
}

function Repair-UFInPlaceRepair {
    [CmdletBinding()]
    param([hashtable] $Context)
    if (-not $Context.Source) {
        if ($script:UFDryRun) { Write-UFLog -Level Info -Message '[dry run] would run a repair install; it needs -Source with Windows media of the same build'; return 'Would run a repair install from Windows media (needs -Source).' }
        throw 'InPlaceRepair needs Windows media: pass -Source with an ISO, a mounted drive, or a folder that has setup.exe.'
    }
    $plat = Get-UFPlatform
    $root = $Context.Source
    if ([IO.Path]::GetExtension($root) -eq '.iso') {
        if ($script:UFDryRun) { Write-UFLog -Level Info -Message "[dry run] would mount $root" ; $root = $null } else { $root = Mount-UFIso -Path $root }
    }
    if ($root) {
        $setup = Join-Path $root 'setup.exe'
        if (-not (Test-Path -LiteralPath $setup)) { throw "No setup.exe at $root." }
        $img = @('sources\install.wim', 'sources\install.esd') | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $img) { throw "No sources\install.wim or install.esd at $root." }
        $idx = Get-UFImageIndex -ImagePath $img -Build $plat.Build -EditionId $plat.EditionId -AllowNewer
        if (-not $idx) { throw ("The media is not build {0} or newer, so it cannot repair this machine while keeping apps and files." -f $plat.Build) }
        if ($idx.Edition -and $plat.EditionId -and $idx.Edition -ne $plat.EditionId) { Write-UFLog -Level Warn -Message ("Media edition {0} differs from installed {1}; Setup may refuse to keep apps." -f $idx.Edition, $plat.EditionId) }
        if ($idx.Build -gt $plat.Build) { Write-UFLog -Level Warn -Message ("Media is build {0}, newer than installed {1}: this also upgrades Windows." -f $idx.Build, $plat.Build) }
        $logs = Join-Path $script:UFState.RunDir 'setup-logs'
        $setupArgs = @('/auto', 'upgrade', '/quiet', '/noreboot', '/eula', 'accept', '/dynamicupdate', 'disable', '/compat', 'ignorewarning', '/showoobe', 'none', '/imageindex', [string] $idx.Index, '/copylogs', $logs)
        Write-UFLog -Level Info -Message 'Windows Setup takes 30 to 90 minutes. Apps, files and settings are kept. The computer will not restart on its own.'
        $r = Invoke-UFStep -Description ("run {0} {1}" -f $setup, ($setupArgs -join ' ')) -Action { Invoke-UFNative -FilePath $setup -ArgumentList $setupArgs -TimeoutSec 14400 }
        if ($script:UFDryRun) { return 'Would run a repair install from the media.' }
        if ($r.TimedOut) { throw 'Windows Setup did not finish within 4 hours.' }
        if ($r.ExitCode -ne 0) {
            $info = Get-UFErrorInfo -Code $r.ExitHex
            throw ("Windows Setup returned {0} ({1}). {2} Logs: {3}" -f $r.ExitHex, $info.Name, $info.Cause, $logs)
        }
        $Context.RebootNeeded = $true
        return 'Repair install is staged. Restart the computer to finish it.'
    }
    'Would run a repair install from the media.'
}

# ---------------------------------------------------------------- certificates and TLS

function Repair-UFRootCerts {
    [CmdletBinding()]
    param([hashtable] $Context)
    $sst = Join-Path (Get-UFBackupDir) 'roots.sst'
    if ($script:UFDryRun) { Write-UFLog -Level Info -Message '[dry run] would download the Microsoft root list and add missing roots to LocalMachine\Root'; return 'Would refresh root certificates.' }
    $r = Invoke-UFNative -FilePath 'certutil.exe' -ArgumentList @('-generateSSTFromWU', $sst) -TimeoutSec 300
    if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $sst)) { throw ("Could not download the root list (certutil {0}). Is ctldl.windowsupdate.com reachable?" -f $r.ExitHex) }
    $before = @{}
    Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object { $before[$_.Thumbprint] = $true }
    $imported = @(Import-Certificate -FilePath $sst -CertStoreLocation Cert:\LocalMachine\Root -ErrorAction Stop)
    $added = @($imported | Where-Object { -not $before.ContainsKey($_.Thumbprint) } | ForEach-Object { $_.Thumbprint } | Select-Object -Unique)
    if ($added) { Add-UFChange -Type 'CertAdded' -RepairId 'RootCerts' -Data @{ Store = 'Cert:\LocalMachine\Root'; Thumbprints = $added } }
    ('Root certificates refreshed; {0} added.' -f $added.Count)
}

function Repair-UFTls {
    [CmdletBinding()]
    param([hashtable] $Context)
    $changed = 0
    foreach ($v in 'TLS 1.2', 'TLS 1.3') {
        $key = "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Client"
        $ps = 'Registry::' + $key
        $en = Get-UFRegistryValue -Path $ps -Name 'Enabled'
        $dbd = Get-UFRegistryValue -Path $ps -Name 'DisabledByDefault'
        if ($en -eq 0 -or $dbd -eq 1) {
            Invoke-UFStep -Description "turn $v back on for clients" -Action {
                [void] (Export-UFRegistryKey -Key $key -RepairId 'Tls' -FileName ("schannel-{0}.reg" -f ($v -replace ' ', '')))
                Set-ItemProperty -LiteralPath $ps -Name 'Enabled' -Value 1 -Type DWord -ErrorAction Stop
                Set-ItemProperty -LiteralPath $ps -Name 'DisabledByDefault' -Value 0 -Type DWord -ErrorAction Stop
            }
            $changed++
        }
    }
    $wh = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'
    $dsp = Get-UFRegistryValue -Path ('Registry::' + $wh) -Name 'DefaultSecureProtocols'
    if ($null -ne $dsp -and -not ($dsp -band 0x800) -and -not ($dsp -band 0x2000)) {
        Invoke-UFStep -Description 'add TLS 1.2 and 1.3 to WinHTTP DefaultSecureProtocols' -Action {
            [void] (Export-UFRegistryKey -Key $wh -RepairId 'Tls' -FileName 'winhttp.reg')
            Set-ItemProperty -LiteralPath ('Registry::' + $wh) -Name 'DefaultSecureProtocols' -Value ([int] ($dsp -bor 0x2800)) -Type DWord -ErrorAction Stop
        }
        $changed++
    }
    if ($changed -eq 0) { return 'TLS 1.2 and 1.3 are already on.' }
    $Context.RebootNeeded = $true
    ('Turned TLS back on in {0} place(s). Restart to apply.' -f $changed)
}

# ---------------------------------------------------------------- hosts, tasks, service registration

function Repair-UFHostsFile {
    [CmdletBinding()]
    param([hashtable] $Context)
    $state = Get-UFHostsState
    if (-not $state.Entries) { return 'The hosts file does not redirect update servers.' }
    $lines = @(Get-Content -LiteralPath $state.Path)
    $bad = @{}
    foreach ($e in $state.Entries) { $bad[$e.Line] = $true }
    Invoke-UFStep -Description ("comment out {0} hosts line(s) that redirect update servers" -f $state.Entries.Count) -Action {
        $backup = Join-Path (Get-UFBackupDir) 'hosts'
        Copy-Item -LiteralPath $state.Path -Destination $backup -Force -ErrorAction Stop
        Add-UFChange -Type 'FileBackup' -RepairId 'HostsFile' -Data @{ Path = $state.Path; Backup = $backup }
        $out = for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($bad.ContainsKey($i + 1)) { "# disabled by Windows Update Repair {0}: {1}" -f $script:UFState.RunId, $lines[$i] } else { $lines[$i] }
        }
        Set-Content -LiteralPath $state.Path -Value $out -Encoding ASCII -ErrorAction Stop
        [void] (Invoke-UFNative -FilePath 'ipconfig.exe' -ArgumentList @('/flushdns') -TimeoutSec 30)
    }
    ('Unblocked {0} update server entr(ies) in the hosts file.' -f $state.Entries.Count)
}

$script:UFKeyUpdateTasks = @(
    '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan'
    '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task'
    '\Microsoft\Windows\WindowsUpdate\Scheduled Start'
)

function Repair-UFUpdateTasks {
    [CmdletBinding()]
    param([hashtable] $Context)
    $tasks = @(Get-UFUpdateTaskState | Where-Object { $_.State -eq 'Disabled' -and ($script:UFKeyUpdateTasks -contains ($_.Path + $_.Name)) })
    if (-not $tasks) { return 'Update scan tasks are enabled.' }
    # The step action runs in its own scope, so count through a shared table, not "$ok++".
    $done = @{ N = 0 }
    foreach ($t in $tasks) {
        Invoke-UFStep -Description ("enable task {0}{1}" -f $t.Path, $t.Name) -Action {
            try {
                Enable-ScheduledTask -TaskPath $t.Path -TaskName $t.Name -ErrorAction Stop | Out-Null
                Add-UFChange -Type 'TaskEnabled' -RepairId 'UpdateTasks' -Data @{ Path = $t.Path; Name = $t.Name }
                $done.N = $done.N + 1
            } catch {
                Write-UFLog -Level Warn -Message ("Could not enable {0}{1}: {2} (some update tasks only accept changes from SYSTEM)." -f $t.Path, $t.Name, $_.Exception.Message)
            }
        }
    }
    if ($script:UFDryRun) { return ('Would re-enable {0} update task(s).' -f $tasks.Count) }
    if ($done.N -eq 0) { throw ('Could not re-enable the {0} disabled update task(s); see the log.' -f $tasks.Count) }
    ('Re-enabled {0} of {1} update task(s).' -f $done.N, $tasks.Count)
}

function Repair-UFServiceRegistry {
    [CmdletBinding()]
    param([hashtable] $Context)
    $fixed = 0
    foreach ($s in @(Get-UFServiceRegistryState | Where-Object { Test-UFServiceRegistryBroken -State $_ })) {
        $spec = $script:UFServiceRegistrySpec | Where-Object { $_.Name -eq $s.Name }
        $key = "HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        Invoke-UFStep -Description ("restore the registration of {0}" -f $s.Name) -Action {
            [void] (Export-UFRegistryKey -Key $key -RepairId 'ServiceRegistry' -FileName ("service-{0}.reg" -f $s.Name))
            if ($spec.Exe) {
                Set-ItemProperty -LiteralPath ('Registry::' + $key) -Name 'ImagePath' -Value ('%SystemRoot%\' + $spec.Exe) -Type ExpandString -ErrorAction Stop
            } else {
                Set-ItemProperty -LiteralPath ('Registry::' + $key) -Name 'ImagePath' -Value ('%SystemRoot%\System32\svchost.exe -k {0} -p' -f $spec.Group) -Type ExpandString -ErrorAction Stop
                $pk = 'Registry::' + $key + '\Parameters'
                if (-not (Test-Path $pk)) { New-Item -Path $pk -Force | Out-Null }
                Set-ItemProperty -LiteralPath $pk -Name 'ServiceDll' -Value ('%SystemRoot%\System32\' + $spec.Dll) -Type ExpandString -ErrorAction Stop
            }
        }
        $fixed++
    }
    if (-not $fixed) { return 'Service registrations are correct.' }
    $Context.RebootNeeded = $true
    ('Restored {0} service registration(s). Restart to apply.' -f $fixed)
}

function Test-UFServiceRegistryBroken {
    <#
    .SYNOPSIS
    True when a service's ImagePath or ServiceDll clearly points at the wrong thing. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $State)
    if (-not $State.KeyExists) { return $false } # A missing service is a different finding.
    $img = [string] $State.ImagePath
    if ($State.ExpectedExe) { return ($img -notmatch [regex]::Escape(($State.ExpectedExe -split '\\')[-1])) }
    if ($img -notmatch '(?i)svchost\.exe') { return $true }
    if ($State.ExpectedGroup -and $img -notmatch ('(?i)-k\s+' + [regex]::Escape($State.ExpectedGroup) + '\b')) { return $true }
    if ($State.ExpectedDll) {
        if (-not $State.ServiceDll) { return $true }
        if ([string] $State.ServiceDll -notmatch ('(?i)\\' + [regex]::Escape($State.ExpectedDll) + '$')) { return $true }
        if ($State.ServiceDllExists -eq $false) { return $true }
    }
    $false
}

# ---------------------------------------------------------------- updates that loop

# ---------------------------------------------------------------- install from the catalog

function Test-UFOsCumulativeTitle {
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Title)
    ($Title -match '(?i)Cumulative Update' -and $Title -match '(?i)Windows 11|server operating system|Windows Server' -and
        $Title -notmatch '(?i)\.NET|Dynamic|Safe OS|Setup|Preview of Quality Rollup')
}

function Get-UFCatalogInstallCandidates {
    <#
    .SYNOPSIS
    Cumulative updates worth installing straight from the catalog: failed twice or more, or once with a servicing
    error, and not installed successfully since. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] $History)
    if (-not $History -or -not $History.Items) { return @() }
    $items = @($History.Items | Where-Object { $_.Kb -and (Test-UFOsCumulativeTitle -Title $_.Title) })
    $out = @(foreach ($g in ($items | Group-Object Kb)) {
            $fails = @($g.Group | Where-Object Result -EQ 'Failed' | Sort-Object Date -Descending)
            if (-not $fails) { continue }
            $later = @($g.Group | Where-Object { $_.Result -eq 'Succeeded' -and $_.Date -gt $fails[0].Date })
            if ($later) { continue }
            $servicing = @($fails | Where-Object { [string] $_.HResult -match '^0x(800F08|800F09|80073[67]|80242)' })
            if ($fails.Count -ge 2 -or $servicing) {
                [pscustomobject]@{ Kb = $g.Name; Title = $fails[0].Title; Failures = $fails.Count; LastCode = $fails[0].HResult; LastFailed = $fails[0].Date }
            }
        })
    # Most recent failure first.
    @($out | Sort-Object LastFailed -Descending)
}

function ConvertFrom-UFAddPackageExit {
    <#
    .SYNOPSIS
    Classifies a DISM /Add-Package result. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ExitHex)
    switch ($ExitHex.ToUpperInvariant()) {
        '0X00000000' { return [pscustomobject]@{ Status = 'Installed'; Reboot = $false; Message = 'installed' } }
        '0X00000BC2' { return [pscustomobject]@{ Status = 'Installed'; Reboot = $true; Message = 'installed; restart to finish' } }
        '0X800F081E' { return [pscustomobject]@{ Status = 'NotApplicable'; Reboot = $false; Message = 'not applicable: already installed or superseded by a newer update' } }
        '0X80070BC9' { return [pscustomobject]@{ Status = 'NeedsRestart'; Reboot = $true; Message = 'a restart is pending; restart and run again' } }
        '0X800F0823' { return [pscustomobject]@{ Status = 'Failed'; Reboot = $false; Message = 'needs a newer servicing stack; install the latest servicing stack or cumulative update first' } }
    }
    [pscustomobject]@{ Status = 'Failed'; Reboot = $false; Message = $null }
}

function Test-UFKbInstalled {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Kb)
    try { return [bool] (Get-HotFix -Id $Kb -ErrorAction Stop) } catch { return $false }
}

function Install-UFCatalogPackage {
    <#
    .SYNOPSIS
    Installs a downloaded cumulative update with DISM. Checkpoint updates in the same folder are found by DISM.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $r = Invoke-UFDism -Arguments @('/Add-Package', "/PackagePath:$Path") -TimeoutSec 7200
    $c = ConvertFrom-UFAddPackageExit -ExitHex $r.ExitHex
    if ($c.Status -eq 'Failed' -and -not $c.Message) {
        $info = Get-UFErrorInfo -Code $r.ExitHex
        $c.Message = ('failed with {0} ({1}). {2}' -f $r.ExitHex, $info.Name, $info.Cause).Trim()
    }
    $c | Add-Member -NotePropertyName ExitHex -NotePropertyValue $r.ExitHex -PassThru
}

function Repair-UFCatalogInstall {
    [CmdletBinding()]
    param([hashtable] $Context)
    $targets = [ordered]@{}
    foreach ($k in @($Context.CatalogKb)) { if ($k) { $targets[$k] = 'requested' } }
    if (-not $targets.Count -and $Context.Facts) {
        foreach ($c in @(Get-UFCatalogInstallCandidates -History $Context.Facts.History)) { $targets[$c.Kb] = ("failed {0} time(s), last {1}" -f $c.Failures, $c.LastCode) }
    }
    if (-not $targets.Count) { return 'No cumulative update needs installing from the catalog.' }
    if ($script:UFDryRun) {
        foreach ($k in $targets.Keys) { Write-UFLog -Level Info -Message ("[dry run] would download {0} ({1}) from the Microsoft Update Catalog, check its signature and install it with DISM" -f $k, $targets[$k]) }
        return ('Would install {0} from the Microsoft Update Catalog.' -f ($targets.Keys -join ', '))
    }
    if ($Context.NoDownload) { throw ('{0} needs downloading from the Microsoft Update Catalog, but -NoDownload is set.' -f ($targets.Keys -join ', ')) }
    $plat = Get-UFPlatform
    $support = Test-UFSupportedPlatform -Platform $plat
    $work = Join-Path $script:UFState.RunDir 'catalog'
    $done = @(); $failed = @()
    try {
        foreach ($kb in $targets.Keys) {
            if (Test-UFKbInstalled -Kb $kb) { $done += "$kb is already installed"; continue }
            Write-UFLog -Level Info -Message ("Getting {0} from the Microsoft Update Catalog ({1})." -f $kb, $targets[$kb])
            $dl = Save-UFCatalogUpdate -Kb $kb -Destination (Join-Path $work $kb) -Server:$support.IsServer -Architecture $plat.Architecture -DisplayVersion $plat.DisplayVersion
            $lcu = Select-UFLcuFile -Files $dl.Files -Kb $kb
            if (-not $lcu) { $failed += "$kb (the download had no package named for it)"; continue }
            Write-UFLog -Level Info -Message ("Installing {0} with DISM. This takes 10 to 40 minutes." -f (Split-Path -Leaf $lcu))
            $res = Install-UFCatalogPackage -Path $lcu
            if ($res.Reboot) { $Context.RebootNeeded = $true }
            switch ($res.Status) {
                'Installed' { $done += "$kb $($res.Message)" }
                'NotApplicable' { $done += "$kb $($res.Message)" }
                default { $failed += "$kb $($res.Message)" }
            }
        }
    } finally {
        Remove-UFWorkFolder -Path $work
    }
    if ($failed) { throw (($failed + $done) -join '; ') }
    ($done -join '; ')
}

$script:UFHideableCodes = @('0x80070103', '0x8024C001', '0x8024C002', '0x8024C003', '0x8024C004', '0x8024C005', '0x8024C006', '0x8024C007', '0x8024C008', '0x8024CFFF')

function Get-UFHideCandidates {
    <#
    .SYNOPSIS
    Picks updates worth hiding: ones that failed at least twice with a driver-offer code, or WinRE updates failing
    with 0x80070643. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] $History)
    if (-not $History -or -not $History.Items) { return @() }
    $groups = $History.Items | Where-Object { $_.Result -eq 'Failed' -and $_.Title } | Group-Object Title
    @(foreach ($g in $groups) {
            $codes = @($g.Group | ForEach-Object { $_.HResult })
            $driver = @($codes | Where-Object { $script:UFHideableCodes -contains $_ }).Count -ge 2
            $winre = ($g.Name -match '(?i)Recovery Environment|Safe OS') -and ($codes -contains '0x80070643') -and $g.Count -ge 2
            if ($driver -or $winre) { [pscustomobject]@{ Title = $g.Name; Failures = $g.Count; Reason = $(if ($winre) { 'WinRE update failing with 0x80070643' } else { 'Driver offer failing repeatedly' }) } }
        })
}

function Repair-UFHideUpdate {
    [CmdletBinding()]
    param([hashtable] $Context)
    $targets = @()
    if ($Context.HideKb) { $targets += @($Context.HideKb) }
    $cands = @()
    if ($Context.Facts) { $cands = @(Get-UFHideCandidates -History $Context.Facts.History) }
    if (-not $targets -and -not $cands) { return 'No update needs hiding.' }
    if ($script:UFDryRun) {
        foreach ($c in $cands) { Write-UFLog -Level Info -Message ("[dry run] would hide '{0}' ({1})" -f $c.Title, $c.Reason) }
        foreach ($k in $targets) { Write-UFLog -Level Info -Message "[dry run] would hide $k" }
        return 'Would hide updates that keep failing.'
    }
    $scan = Invoke-UFUpdateScan -Criteria 'IsInstalled=0 and IsHidden=0'
    if (-not $scan.Ok) { throw ("Cannot list updates to hide: {0}" -f $scan.Code) }
    $hidden = 0
    foreach ($u in $scan.Updates) {
        $kbs = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
        $hit = ($targets | Where-Object { $kbs -contains $_ }) -or ($cands | Where-Object { $_.Title -eq $u.Title })
        if (-not $hit) { continue }
        $u.IsHidden = $true
        Add-UFChange -Type 'UpdateHidden' -RepairId 'HideUpdate' -Data @{ UpdateId = $u.Identity.UpdateID; Title = $u.Title }
        Write-UFLog -Level Ok -Message ("Hid: {0}" -f $u.Title)
        $hidden++
    }
    if (-not $hidden) { return 'The failing updates are no longer offered; nothing to hide.' }
    ('Hid {0} update(s). Undo unhides them.' -f $hidden)
}

# ---------------------------------------------------------------- feature updates

function Repair-UFSetupDiag {
    [CmdletBinding()]
    param([hashtable] $Context)
    if ($script:UFDryRun) { Write-UFLog -Level Info -Message '[dry run] would download Microsoft SetupDiag, verify its signature, and analyze the setup logs'; return 'Would run SetupDiag.' }
    $dir = Join-Path $script:UFState.RunDir 'setupdiag'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $exe = Join-Path $dir 'SetupDiag.exe'
    $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
    try { Invoke-WebRequest -Uri 'https://go.microsoft.com/fwlink/?linkid=870142' -OutFile $exe -UseBasicParsing -TimeoutSec 300 -ErrorAction Stop } finally { $ProgressPreference = $old }
    $sig = Get-AuthenticodeSignature -LiteralPath $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { Remove-Item -LiteralPath $exe -Force; throw "SetupDiag download is not validly signed by Microsoft ($($sig.Status))." }
    $out = Join-Path $dir 'SetupDiagResults.log'
    $r = Invoke-UFNative -FilePath $exe -ArgumentList @("/Output:$out") -TimeoutSec 1800
    if (-not (Test-Path -LiteralPath $out)) { throw ("SetupDiag produced no results (exit {0})." -f $r.ExitHex) }
    $text = Get-Content -LiteralPath $out -Raw
    $rule = $null
    if ($text -match '(?im)^\s*Matching Profile found:\s*(.+)$') { $rule = $Matches[1].Trim() }
    elseif ($text -match '(?im)^\s*(?:Rule|Profile)\s*Name\s*[:=]\s*(.+)$') { $rule = $Matches[1].Trim() }
    $Context.SetupDiag = @{ Rule = $rule; Results = $out }
    if ($rule) { return ("SetupDiag matched: {0}. Details: {1}" -f $rule, $out) }
    ("SetupDiag found no known failure rule. Details: {0}" -f $out)
}
