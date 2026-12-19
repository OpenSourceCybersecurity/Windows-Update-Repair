# Secure Boot certificate updates.
# Microsoft's 2011 Secure Boot certificates started expiring in June 2026. Windows Update replaces them with
# the 2023 certificates and a boot manager signed by the new CA. Until that finishes, the PC cannot take new
# boot manager and Secure Boot (DBX) security fixes, and the TPM-WMI events in the System log keep reporting
# failures. Status and event meanings: KB5068202 (registry keys) and KB5016061 (events).
# Loaded after AdvancedRepairs.ps1, which defines the catalog this file appends to.

$script:UFSecureBootKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'

# TPM-WMI events (System log) and what to do about each.
$script:UFSecureBootEvents = @{
    1032 = @{ Kind = 'Error';   Text = 'Blocked because BitLocker would ask for its recovery key.'; Advice = 'Suspend BitLocker for two restarts (Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2), then restart twice.' }
    1033 = @{ Kind = 'Error';   Text = 'A vulnerable boot manager is on the EFI partition, so the update waits.'; Advice = 'Remove old boot loaders or boot media copies from the EFI partition, or update the other operating system that put them there.' }
    1795 = @{ Kind = 'Error';   Text = 'The firmware returned an error while writing the Secure Boot variables.'; Advice = 'Install the latest UEFI/BIOS firmware from the PC or motherboard maker; Windows retries after each restart.' }
    1796 = @{ Kind = 'Error';   Text = 'An unexpected error stopped the Secure Boot update.'; Advice = 'Restart; Windows retries at each restart. If it keeps failing, update the UEFI/BIOS firmware.' }
    1797 = @{ Kind = 'Error';   Text = 'The DBX update failed because the Windows UEFI CA 2023 certificate is not in the DB yet.'; Advice = 'Let the certificate update finish first (run SecureBootCerts), then restart.' }
    1798 = @{ Kind = 'Error';   Text = 'The DBX update failed because the boot manager is not signed by the Windows UEFI CA 2023 yet.'; Advice = 'Let the boot manager update finish first (run SecureBootCerts), then restart.' }
    1800 = @{ Kind = 'Warning'; Text = 'A restart is needed before the Secure Boot update can continue.'; Advice = 'Restart the PC.' }
    1801 = @{ Kind = 'Error';   Text = 'The new certificates are not applied to the firmware yet.'; Advice = 'Run SecureBootCerts and restart.' }
    1802 = @{ Kind = 'Error';   Text = 'Blocked because of a known firmware or hardware issue on this model.'; Advice = 'Install the firmware update the PC maker publishes for the 2023 Secure Boot certificates.' }
    1803 = @{ Kind = 'Error';   Text = 'No KEK signed by the PC maker was found, so the KEK cannot be updated.'; Advice = 'The PC maker must supply a firmware update or a signed KEK; contact them.' }
    1808 = @{ Kind = 'Info';    Text = 'All 2023 Secure Boot certificates and the new boot manager are in place.'; Advice = '' }
}

# Problems that a retry from Windows cannot get past; they need firmware or other outside action.
$script:UFSecureBootHardStops = @(1032, 1033, 1795, 1802, 1803)

function Get-UFSecureBootState {
    [CmdletBinding()]
    param([int] $Days = 60)
    $enabled = $null; $why = ''
    if (Get-Command -Name Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
        try { $enabled = [bool] (Confirm-SecureBootUEFI -ErrorAction Stop) }
        catch [System.PlatformNotSupportedException] { $enabled = $false; $why = 'Legacy BIOS boot (no UEFI Secure Boot).' }
        catch { $why = $_.Exception.Message }
    } else { $why = 'Confirm-SecureBootUEFI is not available.' }
    $svc = Join-Path $script:UFSecureBootKey 'Servicing'
    $events = @()
    try {
        $since = (Get-Date).AddDays(-$Days)
        $ids = @($script:UFSecureBootEvents.Keys | ForEach-Object { [int] $_ })
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $ids; StartTime = $since } -MaxEvents 200 -ErrorAction Stop |
                Where-Object { $_.ProviderName -match 'TPM-WMI' } |
                ForEach-Object { [pscustomobject]@{ Id = [int] $_.Id; Time = $_.TimeCreated; Message = (([string] $_.Message) -split "`r?`n")[0] } })
    } catch { Write-UFLog -Level Debug -Message "Secure Boot events unavailable: $_" }
    [pscustomobject]@{
        Enabled                = $enabled
        Reason                 = $why
        Status                 = Get-UFRegistryValue -Path $svc -Name 'UEFICA2023Status'
        Error                  = Get-UFRegistryValue -Path $svc -Name 'UEFICA2023Error'
        ErrorEvent             = Get-UFRegistryValue -Path $svc -Name 'UEFICA2023ErrorEvent'
        Capable                = Get-UFRegistryValue -Path $svc -Name 'WindowsUEFICA2023Capable'
        AvailableUpdates       = Get-UFRegistryValue -Path $script:UFSecureBootKey -Name 'AvailableUpdates'
        AvailableUpdatesPolicy = Get-UFRegistryValue -Path $script:UFSecureBootKey -Name 'AvailableUpdatesPolicy'
        Events                 = $events
    }
}

function Get-UFSecureBootVerdict {
    <#
    .SYNOPSIS
    Decides where the certificate update stands: NotApplicable, Done, Blocked (needs outside action),
    Failing (Windows can retry), Restart or Pending. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] $SecureBoot)
    $none = [pscustomobject]@{ State = 'NotApplicable'; Events = @(); Code = $null }
    if (-not $SecureBoot -or $SecureBoot.Enabled -ne $true) { return $none }
    $events = @($SecureBoot.Events | Where-Object { $_ } | Sort-Object Time)
    $lastDone = $events | Where-Object { $_.Id -eq 1808 } | Select-Object -Last 1
    $later = @($events | Where-Object { $_.Id -ne 1808 -and (-not $lastDone -or $_.Time -gt $lastDone.Time) })
    $code = $null
    if ($SecureBoot.Error -and [int64] $SecureBoot.Error -ne 0) { $code = ConvertTo-UFHex -Value ([int64] $SecureBoot.Error) }
    if (([string] $SecureBoot.Status -eq 'Updated' -or $lastDone) -and -not $later -and -not $code) {
        return [pscustomobject]@{ State = 'Done'; Events = @(); Code = $null }
    }
    $ids = @($later | ForEach-Object { $_.Id } | Select-Object -Unique)
    if ($SecureBoot.ErrorEvent -and $ids -notcontains [int] $SecureBoot.ErrorEvent -and $script:UFSecureBootEvents.ContainsKey([int] $SecureBoot.ErrorEvent)) {
        $ids += [int] $SecureBoot.ErrorEvent
    }
    $state = 'Pending'
    if (@($ids | Where-Object { $script:UFSecureBootHardStops -contains $_ })) { $state = 'Blocked' }
    elseif ($code -or @($ids | Where-Object { @(1796, 1797, 1798, 1801) -contains $_ })) { $state = 'Failing' }
    elseif ($ids -contains 1800 -or [string] $SecureBoot.Status -eq 'InProgress') { $state = 'Restart' }
    [pscustomobject]@{ State = $state; Events = @($ids); Code = $code }
}

function Test-UFSecureBootFacts {
    [CmdletBinding()]
    param([AllowNull()] $SecureBoot)
    $v = Get-UFSecureBootVerdict -SecureBoot $SecureBoot
    if ($v.State -eq 'NotApplicable' -or $v.State -eq 'Done') { return }
    $ev = @(('Status: {0}' -f $(if ($SecureBoot.Status) { $SecureBoot.Status } else { 'not started' })))
    if ($v.Code) { $ev += 'Error: ' + $v.Code }
    $advice = @()
    foreach ($id in $v.Events) {
        $e = $script:UFSecureBootEvents[[int] $id]
        if ($e) { $ev += ('Event {0}: {1}' -f $id, $e.Text); if ($e.Advice) { $advice += $e.Advice } }
    }
    $why = "Microsoft's 2011 Secure Boot certificates started expiring in June 2026. Until the 2023 certificates and the new boot manager are in place, this PC cannot get new boot manager and Secure Boot security fixes."
    switch ($v.State) {
        'Blocked' {
            New-UFFinding -Id 'SECUREBOOT-CERT-BLOCKED' -Severity Warning -Category 'Secure Boot' -Title 'The Secure Boot certificate update is blocked' `
                -Detail ($why + ' Windows cannot finish it on its own; see the advice.') -Evidence $ev -Advice ($advice | Select-Object -Unique) `
                -Reference 'https://support.microsoft.com/kb/5016061'
        }
        'Failing' {
            New-UFFinding -Id 'SECUREBOOT-CERT-FAILED' -Severity Warning -Category 'Secure Boot' -Title 'The Secure Boot certificate update is failing' `
                -Detail $why -Evidence $ev -Recommends @('SecureBootCerts') -Advice ($advice | Select-Object -Unique) `
                -Reference 'https://support.microsoft.com/kb/5068202'
        }
        'Restart' {
            New-UFFinding -Id 'SECUREBOOT-CERT-RESTART' -Severity Info -Category 'Secure Boot' -Title 'The Secure Boot certificate update needs a restart to finish' `
                -Detail 'The update has started; it completes over one or more restarts.' -Evidence $ev -Advice @('Restart the PC, then check again.')
        }
        default {
            New-UFFinding -Id 'SECUREBOOT-CERT-PENDING' -Severity Warning -Category 'Secure Boot' -Title 'The 2023 Secure Boot certificates are not applied yet' `
                -Detail $why -Evidence $ev -Recommends @('SecureBootCerts') `
                -Advice @('Make sure the BitLocker recovery key is backed up before the update and its restarts.') -Reference 'https://support.microsoft.com/kb/5068202'
        }
    }
}

# ---------------------------------------------------------------- repair

$script:UFRepairCatalog += @(
    [pscustomobject]@{ Id = 'SecureBootCerts'; Order = 87; Level = 'Deep'; Manual = $true; Reversible = $false; Reboot = $true; Minutes = 2
        Name = 'Apply the 2023 Secure Boot certificates'
        Description = 'Asks Windows to apply the 2023 Secure Boot certificates and boot manager now (the documented AvailableUpdates = 0x5944 trigger plus the Secure-Boot-Update task), instead of waiting for the staged rollout. Writes to firmware and cannot be undone; back up the BitLocker recovery key first. Finishes over one or more restarts. Run only with -Only SecureBootCerts.' }
)

function Repair-UFSecureBootCerts {
    [CmdletBinding()]
    param([hashtable] $Context)
    $s = Get-UFSecureBootState
    if ($s.Enabled -ne $true) {
        if ($script:UFDryRun) { return ('Would do nothing: Secure Boot is not on ({0}).' -f $(if ($s.Reason) { $s.Reason } else { 'off in firmware' })) }
        throw ('Secure Boot is not on, so the certificate update does not apply. {0}' -f $s.Reason)
    }
    $v = Get-UFSecureBootVerdict -SecureBoot $s
    if ($v.State -eq 'Done') { return 'The 2023 Secure Boot certificates are already applied.' }
    if ($null -ne $s.AvailableUpdatesPolicy) {
        throw 'Group Policy or Intune manages Secure Boot updates here (AvailableUpdatesPolicy is set); change it there.'
    }
    $current = 0
    if ($s.AvailableUpdates) { $current = [int64] $s.AvailableUpdates }
    if ($current -eq 0) {
        Invoke-UFStep -Description 'set SecureBoot\AvailableUpdates to 0x5944 (apply all 2023 certificates and the new boot manager)' -Action {
            Set-ItemProperty -LiteralPath $script:UFSecureBootKey -Name 'AvailableUpdates' -Value 0x5944 -Type DWord -ErrorAction Stop
        }
    } else {
        Write-UFLog -Level Info -Message ('An update request is already queued (AvailableUpdates = 0x{0:X}); running the task again.' -f $current)
    }
    Invoke-UFStep -Description 'run the \Microsoft\Windows\PI\Secure-Boot-Update task now' -Action {
        Start-ScheduledTask -TaskPath '\Microsoft\Windows\PI\' -TaskName 'Secure-Boot-Update' -ErrorAction Stop
    }
    $note = ''
    if ($v.State -eq 'Blocked') { $note = ' Earlier events say firmware or BitLocker blocks it; fix that first or it will fail again.' }
    if ($script:UFDryRun) { return ('Would request the Secure Boot certificate update.' + $note) }
    'Requested the Secure Boot certificate update. Restart (twice may be needed); event 1808 in the System log confirms it finished.' + $note
}
