# Will this machine keep getting updates?
#   - End of servicing: once a Windows version leaves support, Windows Update stops offering it monthly
#     updates. No repair can change that; the fix is a feature update. People often read this as "Windows
#     Update is broken", so it is reported plainly.
#   - Feature update holds: Microsoft safeguard holds (known compatibility issues) and hardware requirement
#     blocks that keep a feature update from being offered.
# Dates come from the Microsoft lifecycle pages (Windows 11 Home and Pro, Windows 11 Enterprise and Education,
# Windows Server). They are the last day monthly security updates ship.

$script:UFServicingEnd = @(
    # Windows 11, general availability channel. Matched on DisplayVersion first, then on build.
    @{ Version = '21H2'; Build = 22000; HomePro = '2023-10-10'; Enterprise = '2024-10-08' }
    @{ Version = '22H2'; Build = 22621; HomePro = '2024-10-08'; Enterprise = '2025-10-14' }
    @{ Version = '23H2'; Build = 22631; HomePro = '2025-11-11'; Enterprise = '2026-11-10' }
    @{ Version = '24H2'; Build = 26100; HomePro = '2026-10-13'; Enterprise = '2027-10-12' }
    @{ Version = '25H2'; Build = 26200; HomePro = '2027-10-12'; Enterprise = '2028-10-10' }
    @{ Version = '26H1'; Build = 28000; HomePro = '2028-03-14'; Enterprise = '2029-03-13' }
    @{ Version = '26H2'; Build = $null; HomePro = '2028-10-09'; Enterprise = '2029-10-09' }
)

# Long-term servicing editions of Windows 11 and Windows Server, matched on build.
$script:UFLtscEnd = @(
    @{ Track = 'Ltsc';    Build = 26100; Name = 'Windows 11 Enterprise LTSC 2024';     End = '2029-10-09' }
    @{ Track = 'IoTLtsc'; Build = 26100; Name = 'Windows 11 IoT Enterprise LTSC 2024'; End = '2034-10-10' }
    @{ Track = 'Server';  Build = 20348; Name = 'Windows Server 2022';                 End = '2031-10-14' }
    @{ Track = 'Server';  Build = 25398; Name = 'Windows Server version 23H2';         End = '2025-10-24' }
    @{ Track = 'Server';  Build = 26100; Name = 'Windows Server 2025';                 End = '2034-11-14' }
)

function Get-UFServicingTrack {
    <#
    .SYNOPSIS
    Maps an edition to its servicing timeline. Pro Education and Pro for Workstations follow Home and Pro.
    #>
    [CmdletBinding()]
    param([AllowNull()] [string] $EditionId, [string] $InstallType = '')
    if ($InstallType -match '(?i)server' -or $EditionId -match '(?i)^Server(?!Rdsh)') { return 'Server' }
    if ($EditionId -match '(?i)^IoTEnterpriseS') { return 'IoTLtsc' }
    if ($EditionId -match '(?i)^EnterpriseS') { return 'Ltsc' }
    if ($EditionId -match '(?i)^(Enterprise|Education|IoTEnterprise|ServerRdsh)') { return 'Enterprise' }
    'HomePro'
}

function Get-UFLifecycle {
    <#
    .SYNOPSIS
    Works out when a platform stops getting monthly updates. Pure, so it is unit-tested.
    .OUTPUTS
    Known = $false when the version is newer than this table (assumed supported).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Platform, [datetime] $Today = (Get-Date))
    $track = Get-UFServicingTrack -EditionId $Platform.EditionId -InstallType ([string] $Platform.InstallType)
    $build = $Platform.Build
    $name = $null; $end = $null; $label = $null
    if ($track -eq 'HomePro' -or $track -eq 'Enterprise') {
        $row = $null
        if ($Platform.DisplayVersion) { $row = $script:UFServicingEnd | Where-Object { $_.Version -eq $Platform.DisplayVersion } | Select-Object -First 1 }
        if (-not $row -and $build) { $row = $script:UFServicingEnd | Where-Object { $_.Build -eq $build } | Select-Object -First 1 }
        if ($row) {
            $end = $row[$track]
            $label = if ($track -eq 'HomePro') { 'Home and Pro' } else { 'Enterprise and Education' }
            $name = 'Windows 11 version {0} ({1})' -f $row.Version, $label
        }
    } else {
        $row = $script:UFLtscEnd | Where-Object { $_.Track -eq $track -and $_.Build -eq $build } | Select-Object -First 1
        if ($row) { $end = $row.End; $name = $row.Name }
    }
    if (-not $end) {
        return [pscustomobject]@{ Known = $false; Name = $null; Track = $track; End = $null; DaysLeft = $null; Expired = $false }
    }
    $endDate = [datetime]::ParseExact($end, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $days = [int] [math]::Floor(($endDate - $Today.Date).TotalDays)
    [pscustomobject]@{ Known = $true; Name = $name; Track = $track; End = $end; DaysLeft = $days; Expired = ($days -lt 0) }
}

function Test-UFLifecycleFacts {
    [CmdletBinding()]
    param([AllowNull()] $Platform, [datetime] $Today = (Get-Date))
    if (-not $Platform -or -not $Platform.Build) { return }
    $l = Get-UFLifecycle -Platform $Platform -Today $Today
    if (-not $l.Known) { return }
    $how = if ($l.Track -eq 'Server') {
        'Move to a supported Windows Server release (in-place upgrade from media, or a new server).'
    } elseif ($l.Track -eq 'Ltsc' -or $l.Track -eq 'IoTLtsc') {
        'Move to a newer LTSC release with your volume licensing media.'
    } else {
        'Install the latest Windows 11 feature update: Settings > Windows Update, the Windows 11 Installation Assistant, or an in-place upgrade from Windows 11 media.'
    }
    if ($l.Expired) {
        New-UFFinding -Id 'OS-EOS' -Severity Critical -Category 'Platform' -Title ('{0} no longer gets updates (support ended {1})' -f $l.Name, $l.End) `
            -Detail 'Microsoft stopped monthly security and quality updates for this version. Windows Update will not offer new cumulative updates, and no repair can change that.' `
            -Advice @($how) -Reference 'https://learn.microsoft.com/lifecycle/products/'
    } elseif ($l.DaysLeft -le 90) {
        New-UFFinding -Id 'OS-EOS-SOON' -Severity Warning -Category 'Platform' -Title ('{0} stops getting updates on {1} ({2} days)' -f $l.Name, $l.End, $l.DaysLeft) `
            -Detail 'After that date Windows Update offers no more monthly updates for this version.' -Advice @($how) -Reference 'https://learn.microsoft.com/lifecycle/products/'
    }
}

# ---------------------------------------------------------------- feature update holds

$script:UFIndicatorsKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TargetVersionUpgradeExperienceIndicators'

# Hardware requirement tokens seen in RedReason, in plain words.
$script:UFRedReasonText = [ordered]@{
    'TPM'                = 'TPM 2.0 missing or off'
    'UEFISecureBoot'     = 'UEFI with Secure Boot capability missing'
    'SecureBoot'         = 'Secure Boot capability missing'
    'CpuFms'             = 'processor is not on the supported list'
    'CpuCores'           = 'processor has fewer than 2 cores'
    'CpuSpeed'           = 'processor is slower than 1 GHz'
    'CpuModel'           = 'processor is not on the supported list'
    'SSE4.2'             = 'processor lacks SSE4.2 (needed from version 24H2)'
    'PopCnt'             = 'processor lacks POPCNT (needed from version 24H2)'
    'Memory'             = 'less than 4 GB of memory'
    'SystemDriveSize'    = 'system drive is smaller than 64 GB'
    'SystemDriveTooFull' = 'not enough free space on the system drive'
    'DirectX'            = 'graphics does not support DirectX 12'
}

function ConvertTo-UFFlatText {
    param($Value)
    if ($null -eq $Value) { return '' }
    ((@($Value) | ForEach-Object { [string] $_ }) -join ' ').Trim()
}

function Get-UFUpgradeIndicators {
    <#
    .SYNOPSIS
    Reads the feature update readiness Windows records for each target version (one subkey per target).
    #>
    [CmdletBinding()]
    param()
    if (-not (Test-Path -LiteralPath $script:UFIndicatorsKey)) { return @() }
    @(foreach ($k in @(Get-ChildItem -LiteralPath $script:UFIndicatorsKey -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $v) { continue }
            [pscustomobject]@{
                Target             = $k.PSChildName
                GatedBlockId       = ConvertTo-UFFlatText $v.GatedBlockId
                GatedBlockReason   = ConvertTo-UFFlatText $v.GatedBlockReason
                RedReason          = ConvertTo-UFFlatText $v.RedReason
                UpgEx              = ConvertTo-UFFlatText $v.UpgEx
                DestBuildNum       = ConvertTo-UFFlatText $v.DestBuildNum
                SystemDriveTooFull = ConvertTo-UFFlatText $v.SystemDriveTooFull
            }
        })
}

function Test-UFNoneValue {
    param([string] $Value)
    (-not $Value) -or $Value -match '^(?i)\s*(none|0|)\s*$'
}

function ConvertFrom-UFRedReason {
    <#
    .SYNOPSIS
    Turns a RedReason value such as "TPM UEFISecureBoot CpuFms" into plain words. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] [string] $RedReason)
    if (Test-UFNoneValue $RedReason) { return @() }
    @(foreach ($t in ($RedReason -split '[\s,;|]+' | Where-Object { $_ -and $_ -notmatch '^(?i)none$' })) {
            $key = @($script:UFRedReasonText.Keys | Where-Object { $_ -eq $t }) | Select-Object -First 1
            if ($key) { $script:UFRedReasonText[$key] } else { $t }
        })
}

function Test-UFUpgradeFacts {
    <#
    .SYNOPSIS
    Reports safeguard holds and hardware blocks on feature updates newer than the running build.
    Warns instead of informing when the running version is already out of support.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Indicators, [AllowNull()] $Platform, [datetime] $Today = (Get-Date))
    $items = @($Indicators | Where-Object { $_ })
    if (-not $items) { return }
    $current = 0
    if ($Platform -and $Platform.Build) { $current = [int] $Platform.Build }
    $expired = $false
    if ($Platform -and $Platform.Build) { $expired = (Get-UFLifecycle -Platform $Platform -Today $Today).Expired }
    $sev = if ($expired) { 'Warning' } else { 'Info' }
    foreach ($i in $items) {
        $dest = 0
        if (-not [int]::TryParse(($i.DestBuildNum -split '\.')[0], [ref] $dest)) { $dest = 0 }
        if ($dest -and $current -and $dest -le $current) { continue }
        $target = $i.Target
        if (-not (Test-UFNoneValue $i.GatedBlockId)) {
            $ev = @('Safeguard hold ID(s): ' + $i.GatedBlockId)
            if (-not (Test-UFNoneValue $i.GatedBlockReason)) { $ev += 'Reason: ' + $i.GatedBlockReason }
            New-UFFinding -Id ('FEATURE-SAFEGUARD-' + ($target -replace '\W', '')) -Severity $sev -Category 'Platform' `
                -Title ('The feature update ({0}) is held back by a Microsoft safeguard hold' -f $target) `
                -Detail 'Microsoft found a compatibility problem with something on this PC (often a driver or an app) and is not offering the feature update until it is fixed. Monthly updates are not affected.' `
                -Evidence $ev -Advice @(
                'Look up the hold ID on the Windows release health known issues page. Updating the named driver or app often clears it at the next scan.',
                'Holds lift by themselves once Microsoft resolves the issue. Bypassing a hold risks the problem it protects against.') `
                -Reference 'https://learn.microsoft.com/windows/release-health/'
        }
        $red = @(ConvertFrom-UFRedReason -RedReason $i.RedReason)
        if ($i.SystemDriveTooFull -eq '1' -and $red -notcontains $script:UFRedReasonText['SystemDriveTooFull']) { $red += $script:UFRedReasonText['SystemDriveTooFull'] }
        if ($red) {
            New-UFFinding -Id ('FEATURE-HW-BLOCK-' + ($target -replace '\W', '')) -Severity $sev -Category 'Platform' `
                -Title ('This PC does not meet the requirements for the feature update ({0})' -f $target) `
                -Detail ('Windows Update will not offer it: {0}.' -f ($red -join '; ')) `
                -Evidence @('RedReason: ' + $i.RedReason) -Advice @(
                'Turn on TPM 2.0 and Secure Boot in the UEFI firmware settings if the hardware has them (they are often just switched off).',
                'Free space on the system drive if that is listed.')
        }
    }
}

# ---------------------------------------------------------------- version pinning and deferral policies

function Test-UFTargetVersionFacts {
    <#
    .SYNOPSIS
    Reports policies that hold a machine on a version (TargetReleaseVersion, ProductVersion) or delay updates
    (deferral days), and calls out a pin to a version that is out of support. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Policy, [AllowNull()] $Platform, [datetime] $Today = (Get-Date))
    if (-not $Policy) { return }
    $isServer = $Platform -and ((Get-UFServicingTrack -EditionId $Platform.EditionId -InstallType ([string] $Platform.InstallType)) -eq 'Server')
    $pin = [string] $Policy.TargetReleaseVersion
    $pinOn = ($Policy.TargetReleaseVersionOn -eq 1) -or ($null -eq $Policy.TargetReleaseVersionOn -and $pin)
    if ($pinOn -and $pin -and -not $isServer) {
        $track = 'HomePro'
        if ($Platform) { $track = Get-UFServicingTrack -EditionId $Platform.EditionId -InstallType ([string] $Platform.InstallType) }
        if ($track -ne 'HomePro' -and $track -ne 'Enterprise') { $track = 'Enterprise' }
        $row = $script:UFServicingEnd | Where-Object { $_.Version -eq $pin.Trim() } | Select-Object -First 1
        $product = if ($Policy.TargetProductVersion) { [string] $Policy.TargetProductVersion } else { 'Windows 11' }
        if ($row) {
            $end = [datetime]::ParseExact($row[$track], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            if ($end -lt $Today.Date) {
                New-UFFinding -Id 'POLICY-PIN-EOS' -Severity Warning -Category 'Policy' -Title ('Policy pins this PC to {0} {1}, which is out of support' -f $product, $pin) `
                    -Detail ('"Select the target Feature Update version" (TargetReleaseVersionInfo = {0}) keeps feature updates at a version whose updates ended {1:yyyy-MM-dd}.' -f $pin, $end) `
                    -Advice @('Change the policy to a supported version (for example 25H2) in Group Policy, Intune or the registry, then scan again.')
                $pin = $null
            }
        }
        if ($pin) {
            New-UFFinding -Id 'POLICY-PIN' -Severity Info -Category 'Policy' -Title ('Feature updates are pinned to {0} {1} by policy' -f $product, $pin) `
                -Detail 'Windows Update will not offer a newer feature update until the policy changes. Monthly updates are not affected.'
        }
    }
    if ($Policy.TargetProductVersion -and [string] $Policy.TargetProductVersion -match '(?i)Windows 10' -and $Platform -and -not $isServer) {
        New-UFFinding -Id 'POLICY-PIN-WIN10' -Severity Warning -Category 'Policy' -Title 'Policy asks for Windows 10 on a Windows 11 PC' `
            -Detail ('ProductVersion = "{0}". Windows 11 feature updates are not offered while it is set.' -f $Policy.TargetProductVersion) `
            -Advice @('Set ProductVersion to "Windows 11" (or remove the target version policy).')
    }
    $dq = 0; $df = 0
    if ($Policy.DeferQualityUpdatesDays) { $dq = [int] $Policy.DeferQualityUpdatesDays }
    if ($Policy.DeferFeatureUpdatesDays) { $df = [int] $Policy.DeferFeatureUpdatesDays }
    if ($dq -gt 0) {
        New-UFFinding -Id 'POLICY-DEFER-QUALITY' -Severity Info -Category 'Policy' -Title ('Monthly updates are deferred {0} days by policy' -f $dq) `
            -Detail 'The newest cumulative update is offered only after the deferral period, so this PC can look one update behind.'
    }
    if ($df -gt 0) {
        New-UFFinding -Id 'POLICY-DEFER-FEATURE' -Severity Info -Category 'Policy' -Title ('Feature updates are deferred {0} days by policy' -f $df)
    }
}
