# Temporary WSUS bypass: search and install from Windows Update for one run, then point the machine back at WSUS.
#
# The usual manual fix for a WSUS client whose server is down, has not approved an update, or does not host it is to
# set UseWUServer=0 (and DoNotConnectToWindowsUpdateInternetLocations=0), restart Windows Update, install, and set
# them back. This does the same, writes what it changed to a file first, and puts every value back in a finally
# block. If the run is killed, the next run of the tool (or -Undo) finds the file and puts WSUS back.

$script:UFWuPolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
# True while this process has WSUS bypassed, so nested commands neither restore nor bypass it again.
$script:UFWsusBypassActive = $false

function Get-UFWsusBypassPlan {
    <#
    .SYNOPSIS
    The policy values to change so Windows Update is used instead of WSUS, with their current values. Empty when
    the machine is not set to use WSUS. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)
    if ($Policy.UseWUServer -ne 1) { return @() }
    $plan = @([pscustomobject]@{ Key = 'AU'; Name = 'UseWUServer'; Current = $Policy.UseWUServer; Bypass = 0 })
    # With WSUS set, this also blocks Windows Update itself (0x8024002E), so it has to be lifted too.
    if ($Policy.DoNotConnectToWU -eq 1) {
        $plan += [pscustomobject]@{ Key = ''; Name = 'DoNotConnectToWindowsUpdateInternetLocations'; Current = $Policy.DoNotConnectToWU; Bypass = 0 }
    }
    $plan
}

function Get-UFWsusBypassFile {
    [CmdletBinding()]
    param()
    Join-Path (Get-UFDataRoot) 'wsus-bypass.json'
}

function Set-UFPolicyDword {
    [CmdletBinding(SupportsShouldProcess)]
    # Key is '' for a value in the WindowsUpdate policy key itself, so it must not be mandatory (that refuses '').
    param([AllowEmptyString()] [string] $Key = '', [Parameter(Mandatory)] [string] $Name, [AllowNull()] $Value)
    $path = if ($Key) { Join-Path $script:UFWuPolicyPath $Key } else { $script:UFWuPolicyPath }
    if (-not $PSCmdlet.ShouldProcess("$path\$Name", 'Set')) { return }
    if ($null -eq $Value) {
        Remove-ItemProperty -LiteralPath $path -Name $Name -ErrorAction SilentlyContinue
        return
    }
    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -LiteralPath $path -Name $Name -Value ([int] $Value) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
}

function Restart-UFWuauservNow {
    # Not a dry-run step: the bypass only runs in a real run, and must restart the service whatever an earlier
    # dry run left in $script:UFDryRun.
    [CmdletBinding()]
    param()
    $prev = $script:UFDryRun
    $script:UFDryRun = $false
    try { Restart-UFWuauserv } finally { $script:UFDryRun = $prev }
}

function Enable-UFWsusBypass {
    <#
    .SYNOPSIS
    Points Windows Update at Microsoft instead of WSUS. Returns what to restore, or $null if nothing was changed.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    # A bypass a killed run left behind must be undone first, or the values recorded now would be the bypassed ones.
    if (Test-UFWsusBypassPending) { Restore-UFWsusBypass -Confirm:$false }
    $policy = Get-UFPolicyState
    $plan = @(Get-UFWsusBypassPlan -Policy $policy)
    if (-not $plan) {
        Write-UFLog -Level Info -Message 'This machine is not set to use WSUS; nothing to bypass.'
        return $null
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Switch Windows Update from WSUS to Microsoft for this run')) { return $null }
    $state = [pscustomobject]@{ Computer = $env:COMPUTERNAME; Server = $policy.WUServer; AtUtc = (Get-Date).ToUniversalTime().ToString('o'); Values = @($plan) }
    # Written before anything changes, so a killed run can still be put back.
    $file = Get-UFWsusBypassFile
    New-Item -ItemType Directory -Path (Split-Path -Parent $file) -Force | Out-Null
    $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $file -Encoding UTF8
    try {
        foreach ($v in $plan) { Set-UFPolicyDword -Key $v.Key -Name $v.Name -Value $v.Bypass -Confirm:$false }
        Restart-UFWuauservNow
    } catch {
        Restore-UFWsusBypass -State $state
        throw
    }
    $server = if ($policy.WUServer) { $policy.WUServer } else { 'no server set' }
    Write-UFLog -Level Warn -Message ("WSUS ({0}) is bypassed for this run: updates come from Microsoft, including any your WSUS administrator has not approved. It is switched back at the end." -f $server)
    $state
}

function Restore-UFWsusBypass {
    <#
    .SYNOPSIS
    Puts back the WSUS settings a bypass changed. With no -State, restores from the file an interrupted run left.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param($State)
    $file = Get-UFWsusBypassFile
    if (-not $State) {
        if (-not (Test-Path -LiteralPath $file)) { return }
        try { $State = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json } catch {
            Write-UFLog -Level Error -Message ("Could not read {0}: {1}. Run gpupdate /force to reapply the WSUS policy." -f $file, $_.Exception.Message)
            return
        }
        Write-UFLog -Level Warn -Message 'An earlier run left WSUS bypassed; switching it back first.'
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Switch Windows Update back to WSUS')) { return }
    $failed = @()
    foreach ($v in @($State.Values)) {
        try { Set-UFPolicyDword -Key ([string] $v.Key) -Name $v.Name -Value $v.Current -Confirm:$false }
        catch { $failed += ('{0}: {1}' -f $v.Name, $_.Exception.Message) }
    }
    if ($failed) {
        Write-UFLog -Level Error -Message ("Could not put back {0}. Run gpupdate /force, or run the tool again to retry." -f ($failed -join '; '))
        return
    }
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    try { Restart-UFWuauservNow } catch { Write-UFLog -Level Warn -Message ("Windows Update did not restart after switching back: {0}" -f $_.Exception.Message) }
    Write-UFLog -Level Ok -Message ("Switched Windows Update back to WSUS ({0})." -f $(if ($State.Server) { $State.Server } else { 'as before' }))
}

function Invoke-UFWithWsusBypass {
    <#
    .SYNOPSIS
    Runs an action with WSUS bypassed and always switches back, even when the action fails.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [scriptblock] $Action, [switch] $Bypass)
    if (-not $Bypass -or $script:UFWsusBypassActive) { return & $Action }
    $state = Enable-UFWsusBypass -Confirm:$false
    if ($state) { $script:UFWsusBypassActive = $true }
    try { & $Action } finally {
        if ($state) {
            $script:UFWsusBypassActive = $false
            Restore-UFWsusBypass -State $state -Confirm:$false
        }
    }
}

function Test-UFWsusBypassPending {
    [CmdletBinding()]
    param()
    Test-Path -LiteralPath (Get-UFWsusBypassFile)
}

function Resume-UFWsusAfterCrash {
    <#
    .SYNOPSIS
    Called at the start of every command that changes the machine: puts WSUS back if a bypassed run was killed.
    #>
    [CmdletBinding()]
    param()
    if (-not $script:UFWsusBypassActive -and (Test-UFWsusBypassPending)) { Restore-UFWsusBypass -Confirm:$false }
}
