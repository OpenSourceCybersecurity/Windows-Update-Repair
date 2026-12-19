# Update blockers: things "stop Windows Update" tools, privacy tweaks and old scripts leave behind that make
# Windows Update fail in confusing ways. Detection is read-only; each repair is recorded for undo.
#   - Image File Execution Options "Debugger" hijacks on update programs (the program never really starts).
#   - Outbound Windows Firewall rules that block the update services or programs.
#   - A metered connection, where Windows Update will not download on its own.
# Loaded after AdvancedRepairs.ps1, which defines the catalog this file appends to.

$script:UFIfeoKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'

# Programs whose hijacking breaks scanning or installing (Core), or only the restart and reminder pop-ups.
$script:UFUpdatePrograms = @(
    @{ Exe = 'wuauclt.exe'; Core = $true }
    @{ Exe = 'UsoClient.exe'; Core = $true }
    @{ Exe = 'MoUsoCoreWorker.exe'; Core = $true }
    @{ Exe = 'TiWorker.exe'; Core = $true }
    @{ Exe = 'TrustedInstaller.exe'; Core = $true }
    @{ Exe = 'dism.exe'; Core = $true }
    @{ Exe = 'DismHost.exe'; Core = $true }
    @{ Exe = 'wusa.exe'; Core = $true }
    @{ Exe = 'SIHClient.exe'; Core = $true }
    @{ Exe = 'WaaSMedicAgent.exe'; Core = $true }
    @{ Exe = 'SetupHost.exe'; Core = $true }
    @{ Exe = 'SetupPrep.exe'; Core = $true }
    @{ Exe = 'MusNotification.exe'; Core = $false }
    @{ Exe = 'MusNotificationUx.exe'; Core = $false }
    @{ Exe = 'EOSNotify.exe'; Core = $false }
    @{ Exe = 'remsh.exe'; Core = $false }
)

# Services that carry Windows Update traffic (all run in svchost.exe except TrustedInstaller).
$script:UFUpdateServices = @('wuauserv', 'bits', 'dosvc', 'usosvc', 'cryptsvc', 'trustedinstaller', 'waasmedicsvc')

# ---------------------------------------------------------------- probes

function Get-UFIfeoState {
    [CmdletBinding()]
    param()
    $out = @()
    foreach ($root in @($script:UFIfeoKey, ($script:UFIfeoKey -replace '\\SOFTWARE\\', '\SOFTWARE\WOW6432Node\'))) {
        foreach ($p in $script:UFUpdatePrograms) {
            $key = "$root\$($p.Exe)"
            $dbg = Get-UFRegistryValue -Path ('Registry::' + $key) -Name 'Debugger'
            if ($dbg) { $out += [pscustomobject]@{ Exe = $p.Exe; Key = $key; Debugger = [string] $dbg; Core = $p.Core } }
        }
    }
    $out
}

function Get-UFFirewallBlockState {
    <#
    .SYNOPSIS
    Lists enabled outbound block rules with their program, service and source (local or Group Policy).
    #>
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Get-NetFirewallRule -ErrorAction SilentlyContinue)) { return @() }
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Block -Enabled True -ErrorAction SilentlyContinue)
    @(foreach ($r in $rules) {
            $app = $null; $svc = $null
            try { $app = ($r | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program } catch { Write-UFLog -Level Debug -Message "App filter for $($r.Name): $_" }
            try { $svc = ($r | Get-NetFirewallServiceFilter -ErrorAction Stop).Service } catch { Write-UFLog -Level Debug -Message "Service filter for $($r.Name): $_" }
            [pscustomobject]@{
                Name        = $r.Name
                DisplayName = $r.DisplayName
                Program     = [string] $app
                Service     = [string] $svc
                Source      = [string] $r.PolicyStoreSourceType
            }
        })
}

function Get-UFMeteredState {
    <#
    .SYNOPSIS
    Reads the cost of the internet connection (WinRT, through Windows PowerShell so it also works from PowerShell 7)
    and whether Windows Update may download over metered connections.
    #>
    [CmdletBinding()]
    param()
    $cost = $null
    $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps) {
        $cmd = '$null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]; ' +
        '$p = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile(); ' +
        'if ($p) { $c = $p.GetConnectionCost(); "{0}|{1}" -f $c.NetworkCostType, $p.ProfileName }'
        try {
            $r = Invoke-UFNative -FilePath $ps -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $cmd) -TimeoutSec 30
            $line = ($r.Output -split "`r?`n" | Where-Object { $_ -match '\|' } | Select-Object -First 1)
            if ($line) { $cost = $line.Trim() }
        } catch { Write-UFLog -Level Debug -Message "Connection cost read failed: $_" }
    }
    $type = $null; $profileName = $null
    if ($cost) { $type, $profileName = $cost -split '\|', 2 }
    [pscustomobject]@{
        CostType      = $type
        Profile       = $profileName
        AllowMetered  = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -Name 'AllowAutoWindowsUpdateDownloadOverMeteredNetwork'
    }
}

# ---------------------------------------------------------------- pure checks

function Test-UFFirewallRuleBlocksUpdates {
    <#
    .SYNOPSIS
    True when an outbound block rule hits Windows Update: its services, svchost as a whole, an update program,
    or a rule named for Windows Update. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Rule)
    $prog = ([string] $Rule.Program).Trim('"').ToLowerInvariant()
    $svc = ([string] $Rule.Service).ToLowerInvariant()
    $leaf = ''
    if ($prog -and $prog -ne 'any') { $leaf = ($prog -split '\\')[-1] }
    $coreExes = @($script:UFUpdatePrograms | Where-Object { $_.Core } | ForEach-Object { $_.Exe.ToLowerInvariant() })
    if ($leaf -and $coreExes -contains $leaf) { return $true }
    if ($svc -and $svc -ne 'any' -and $script:UFUpdateServices -contains $svc) { return $true }
    if ($leaf -eq 'svchost.exe' -and (-not $svc -or $svc -eq 'any')) { return $true }
    if ("$($Rule.DisplayName) $($Rule.Name)" -match '(?i)windows ?update|wuauserv|update orchestrator|delivery optimi[sz]ation') { return $true }
    $false
}

function Test-UFIfeoFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Ifeo)
    $items = @($Ifeo | Where-Object { $_ })
    $core = @($items | Where-Object Core)
    $popup = @($items | Where-Object { -not $_.Core })
    if ($core) {
        New-UFFinding -Id 'IFEO-HIJACK' -Severity Critical -Category 'Blockers' -Title 'Update programs are hijacked so they never run' `
            -Detail 'An Image File Execution Options "Debugger" value starts another program instead. "Stop Windows Update" tools do this; updates then fail with odd errors.' `
            -Evidence @($core | ForEach-Object { "{0} -> {1}" -f $_.Exe, $_.Debugger } | Select-Object -Unique) -Recommends @('IfeoCleanup')
    }
    if ($popup) {
        New-UFFinding -Id 'IFEO-NOTIFY' -Severity Info -Category 'Blockers' -Title 'Update reminder pop-ups are switched off' `
            -Detail 'Image File Execution Options "Debugger" values stop the restart and reminder notifications. Updates still install; restarts may be missed.' `
            -Evidence @($popup | ForEach-Object { "{0} -> {1}" -f $_.Exe, $_.Debugger } | Select-Object -Unique)
    }
}

function Test-UFFirewallFacts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Rules)
    $hits = @($Rules | Where-Object { $_ -and (Test-UFFirewallRuleBlocksUpdates -Rule $_) })
    if (-not $hits) { return }
    $local = @($hits | Where-Object { $_.Source -notmatch '(?i)GroupPolicy' })
    $gpo = @($hits | Where-Object { $_.Source -match '(?i)GroupPolicy' })
    $advice = @()
    if ($gpo) { $advice += 'Some rules come from Group Policy; change them in the GPO, because local changes are overwritten.' }
    New-UFFinding -Id 'FIREWALL-BLOCK' -Severity Critical -Category 'Blockers' -Title 'Windows Firewall blocks Windows Update' `
        -Detail ('{0} enabled outbound rule(s) block the update services or programs.' -f $hits.Count) `
        -Evidence @($hits | ForEach-Object { "{0} [{1}] program={2} service={3}" -f $_.DisplayName, $(if ($_.Source) { $_.Source } else { 'Local' }), $(if ($_.Program) { $_.Program } else { 'Any' }), $(if ($_.Service) { $_.Service } else { 'Any' }) }) `
        -Recommends @(if ($local) { 'FirewallRules' }) -Advice $advice
}

function Test-UFMeteredFacts {
    [CmdletBinding()]
    param([AllowNull()] $Metered)
    if (-not $Metered -or -not $Metered.CostType -or $Metered.CostType -eq 'Unrestricted' -or $Metered.CostType -eq 'Unknown') { return }
    if ($Metered.AllowMetered -eq 1) {
        New-UFFinding -Id 'NET-METERED' -Severity Info -Category 'Network' -Title ("Connection '{0}' is metered; updates are allowed to download over it" -f $Metered.Profile)
        return
    }
    New-UFFinding -Id 'NET-METERED' -Severity Warning -Category 'Network' -Title ("Connection '{0}' is metered, so updates wait" -f $Metered.Profile) `
        -Detail ('The connection cost is {0}. Windows Update does not download most updates automatically on a metered connection.' -f $Metered.CostType) `
        -Advice @('Turn off "Metered connection" for this network, or allow "Download updates over metered connections" in Settings > Windows Update > Advanced options. Mind your data plan.')
}

# ---------------------------------------------------------------- repairs

$script:UFRepairCatalog += @(
    [pscustomobject]@{ Id = 'IfeoCleanup';     Order = 13; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Remove hijacks of update programs'
        Description = 'Removes Image File Execution Options "Debugger" values that stop Windows Update programs (wuauclt, UsoClient, TiWorker, DISM and others) from running. Each key is exported first, so undo puts them back.' }
    [pscustomobject]@{ Id = 'FirewallRules';   Order = 26; Level = 'Standard'; Manual = $false; Reversible = $true;  Reboot = $false; Minutes = 1
        Name = 'Turn off firewall rules that block updates'
        Description = 'Disables local outbound Windows Firewall rules that block the update services (wuauserv, BITS, Delivery Optimization, Update Orchestrator) or programs. Rules are disabled, not deleted, and undo turns them back on. Group Policy rules are reported, not changed.' }
)

function Repair-UFIfeoCleanup {
    [CmdletBinding()]
    param([hashtable] $Context)
    $hits = @(Get-UFIfeoState | Where-Object Core)
    if (-not $hits) { return 'No update program is hijacked.' }
    $removed = @()
    foreach ($h in $hits) {
        # The 32-bit view of this key can be the same key as the native one; then it is already gone.
        if (-not $script:UFDryRun -and $null -eq (Get-UFRegistryValue -Path ('Registry::' + $h.Key) -Name 'Debugger')) { continue }
        Invoke-UFStep -Description ("remove the Debugger hijack on {0} ({1})" -f $h.Exe, $h.Debugger) -Action {
            [void] (Export-UFRegistryKey -Key $h.Key -RepairId 'IfeoCleanup' -FileName ("ifeo-{0}-{1}.reg" -f $h.Exe, [Math]::Abs($h.Key.GetHashCode())))
            Remove-ItemProperty -LiteralPath ('Registry::' + $h.Key) -Name 'Debugger' -ErrorAction Stop
        }
        $removed += $h.Exe
    }
    $names = @($removed | Select-Object -Unique)
    if ($script:UFDryRun) { return ('Would remove the hijack(s) on {0}.' -f ($names -join ', ')) }
    ('Removed the hijack(s) on {0}.' -f ($names -join ', '))
}

function Repair-UFFirewallRules {
    [CmdletBinding()]
    param([hashtable] $Context)
    $hits = @(Get-UFFirewallBlockState | Where-Object { Test-UFFirewallRuleBlocksUpdates -Rule $_ })
    if (-not $hits) { return 'No firewall rule blocks Windows Update.' }
    $local = @($hits | Where-Object { $_.Source -notmatch '(?i)GroupPolicy' })
    $gpo = @($hits | Where-Object { $_.Source -match '(?i)GroupPolicy' })
    foreach ($r in $local) {
        Invoke-UFStep -Description ("disable firewall rule '{0}'" -f $r.DisplayName) -Action {
            Add-UFChange -Type 'FirewallRuleDisabled' -RepairId 'FirewallRules' -Data @{ Name = $r.Name; DisplayName = $r.DisplayName }
            Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop
        }
    }
    $msg = 'Disabled {0} firewall rule(s).' -f $local.Count
    if ($script:UFDryRun) { $msg = 'Would disable {0} firewall rule(s).' -f $local.Count }
    if ($gpo) {
        $note = ' {0} rule(s) from Group Policy were left alone: {1}.' -f $gpo.Count, (($gpo | ForEach-Object { $_.DisplayName }) -join ', ')
        if (-not $local) { throw ('Only Group Policy rules block updates; change them in the GPO.' + $note) }
        $msg += $note
    }
    $msg
}
