# Memory and page file.
# Turning the page file off (a common "SSD tweak") or shrinking it makes large cumulative and feature updates,
# DISM and SFC fail with 0x8007000E (E_OUTOFMEMORY), 0x800705AF (ERROR_COMMITMENT_MINIMUM) or 0x80070008
# (ERROR_NOT_ENOUGH_MEMORY). The repair turns automatic page file management back on and records the old
# settings, so undo can put them back.
# Loaded after AdvancedRepairs.ps1, which defines the catalog this file appends to.

function Get-UFMemoryState {
    [CmdletBinding()]
    param()
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $usage = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction SilentlyContinue)
    $settings = @(Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction SilentlyContinue)
    [pscustomobject]@{
        TotalPhysicalBytes = [int64] $cs.TotalPhysicalMemory
        FreePhysicalBytes  = [int64] $os.FreePhysicalMemory * 1KB
        CommitLimitBytes   = [int64] $os.TotalVirtualMemorySize * 1KB
        FreeCommitBytes    = [int64] $os.FreeVirtualMemory * 1KB
        AutomaticPageFile  = [bool] $cs.AutomaticManagedPagefile
        PageFiles          = @($usage | ForEach-Object { [pscustomobject]@{ Name = $_.Name; AllocatedMB = [int64] $_.AllocatedBaseSize; CurrentMB = [int64] $_.CurrentUsage } })
        Settings           = @($settings | ForEach-Object { [pscustomobject]@{ Name = $_.Name; InitialSize = [int64] $_.InitialSize; MaximumSize = [int64] $_.MaximumSize } })
    }
}

function Test-UFMemoryFacts {
    <#
    .SYNOPSIS
    Flags a missing or tiny page file and an exhausted commit limit. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Memory)
    if (-not $Memory) { return }
    $ram = [int64] $Memory.TotalPhysicalBytes
    $pfMB = [int64] (@($Memory.PageFiles) | Measure-Object -Property AllocatedMB -Sum).Sum
    $ev = @(('Memory: {0}; page file: {1}; automatic: {2}' -f (Format-UFBytes $ram), $(if ($pfMB) { '{0} MB' -f $pfMB } else { 'none' }), $Memory.AutomaticPageFile))
    if (-not $Memory.AutomaticPageFile -and $pfMB -eq 0) {
        New-UFFinding -Id 'MEM-NO-PAGEFILE' -Severity Warning -Category 'Resources' -Title 'The page file is turned off' `
            -Detail 'Without a page file, big updates, DISM and SFC can run out of memory and fail with 0x8007000E, 0x800705AF or 0x80070008.' `
            -Evidence $ev -Recommends @('PageFile')
    } elseif (-not $Memory.AutomaticPageFile -and $pfMB -gt 0 -and $pfMB -lt 1024 -and $ram -lt 16GB) {
        New-UFFinding -Id 'MEM-SMALL-PAGEFILE' -Severity Warning -Category 'Resources' -Title ('The page file is very small ({0} MB)' -f $pfMB) `
            -Detail 'With less than 16 GB of memory, a page file under 1 GB can make big updates fail with out-of-memory errors.' `
            -Evidence $ev -Recommends @('PageFile')
    }
    if ($Memory.CommitLimitBytes -gt 0 -and $Memory.FreeCommitBytes -ge 0 -and $Memory.FreeCommitBytes -lt 512MB) {
        New-UFFinding -Id 'MEM-COMMIT-LOW' -Severity Warning -Category 'Resources' -Title 'Almost no memory is left right now' `
            -Detail ('Only {0} of {1} committable memory is free. Updates started now may fail with out-of-memory errors.' -f (Format-UFBytes $Memory.FreeCommitBytes), (Format-UFBytes $Memory.CommitLimitBytes)) `
            -Advice @('Close heavy applications or restart before updating.')
    }
}

$script:UFRepairCatalog += @(
    [pscustomobject]@{ Id = 'PageFile'; Order = 57; Level = 'Standard'; Manual = $false; Reversible = $true; Reboot = $true; Minutes = 1
        Name = 'Turn automatic page file management back on'
        Description = 'Lets Windows size the page file again, so large updates, DISM and SFC do not run out of memory. The old settings are recorded and undo puts them back. Takes effect after a restart.' }
)

function Repair-UFPageFile {
    [CmdletBinding()]
    param([hashtable] $Context)
    $m = Get-UFMemoryState
    if ($m.AutomaticPageFile) { return 'Windows already manages the page file.' }
    Invoke-UFStep -Description 'turn on automatic page file management' -Action {
        Add-UFChange -Type 'PageFileAuto' -RepairId 'PageFile' -Data @{
            PreviousAutomatic = $m.AutomaticPageFile
            Settings          = @($m.Settings | ForEach-Object { @{ Name = $_.Name; InitialSize = $_.InitialSize; MaximumSize = $_.MaximumSize } })
        }
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $true } -ErrorAction Stop
    }
    if ($script:UFDryRun) { return 'Would turn on automatic page file management.' }
    'Automatic page file management is on; restart for it to take effect.'
}

function Restore-UFPageFileSettings {
    <#
    .SYNOPSIS
    Undo for PageFile: turns automatic management off again and recreates the recorded page files.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Change)
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = [bool] $Change.PreviousAutomatic } -ErrorAction Stop
    if ([bool] $Change.PreviousAutomatic) { return }
    # Put back exactly the recorded set: Windows may leave its own entry behind when automatic management goes off.
    $keep = @($Change.Settings | Where-Object { $_ -and $_.Name } | ForEach-Object { ([string] $_.Name).ToLowerInvariant() })
    foreach ($e in @(Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction SilentlyContinue)) {
        if ($keep -notcontains ([string] $e.Name).ToLowerInvariant()) { Remove-CimInstance -InputObject $e -ErrorAction Stop }
    }
    foreach ($s in @($Change.Settings | Where-Object { $_ -and $_.Name })) {
        $existing = Get-CimInstance -ClassName Win32_PageFileSetting -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $s.Name }
        if (-not $existing) { $existing = New-CimInstance -ClassName Win32_PageFileSetting -Property @{ Name = [string] $s.Name } -ErrorAction Stop }
        Set-CimInstance -InputObject $existing -Property @{ InitialSize = [uint32] $s.InitialSize; MaximumSize = [uint32] $s.MaximumSize } -ErrorAction Stop
    }
}
