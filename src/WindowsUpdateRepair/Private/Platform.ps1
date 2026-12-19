# Supported platforms: Windows 11 (build 22000 and later) and Windows Server 2022 (build 20348) and later.
# Anything older is refused, because the checks and repairs here assume the modern servicing stack
# (combined SSU+LCU, checkpoint cumulative updates, UsoSvc, Delivery Optimization).

$script:UFMinClientBuild = 22000
$script:UFMinServerBuild = 20348

function Get-UFPlatform {
    [CmdletBinding()]
    param()
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = Get-UFRegistryValue -Path $cv -Name 'CurrentBuildNumber'
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    [pscustomobject]@{
        Build          = if ($build) { [int] $build } else { $null }
        Ubr            = Get-UFRegistryValue -Path $cv -Name 'UBR'
        InstallType    = Get-UFRegistryValue -Path $cv -Name 'InstallationType'
        ProductName    = Get-UFRegistryValue -Path $cv -Name 'ProductName'
        EditionId      = Get-UFRegistryValue -Path $cv -Name 'EditionID'
        DisplayVersion = Get-UFRegistryValue -Path $cv -Name 'DisplayVersion'
        Architecture   = $arch
    }
}

function Test-UFSupportedPlatform {
    <#
    .SYNOPSIS
    Decides whether a platform is Windows 11 or Windows Server 2022 or later. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Platform)
    $isServer = [string] $Platform.InstallType -match '(?i)server'
    $name = 'Unknown Windows'
    $ok = $false
    if ($null -eq $Platform.Build) {
        $why = 'Could not read the Windows build number.'
    } elseif ($isServer) {
        $ok = $Platform.Build -ge $script:UFMinServerBuild
        $name = switch ($Platform.Build) {
            { $_ -ge 26100 } { 'Windows Server 2025 or later'; break }
            { $_ -ge 20348 } { 'Windows Server 2022'; break }
            { $_ -ge 17763 } { 'Windows Server 2019'; break }
            default { 'Windows Server 2016 or earlier' }
        }
        $why = if ($ok) { '' } else { ("{0} (build {1}) is not supported. This tool supports Windows 11 and Windows Server 2022 or later." -f $name, $Platform.Build) }
    } else {
        $ok = $Platform.Build -ge $script:UFMinClientBuild
        $name = if ($ok) { 'Windows 11' } else { 'Windows 10 or earlier' }
        $why = if ($ok) { '' } else { ("{0} (build {1}) is not supported. This tool supports Windows 11 and Windows Server 2022 or later." -f $name, $Platform.Build) }
    }
    [pscustomobject]@{ Supported = $ok; Family = $name; IsServer = $isServer; Reason = $why }
}

function Assert-UFSupportedPlatform {
    [CmdletBinding()]
    param()
    if (-not (Test-UFIsWindows)) { throw 'This command runs on Windows 11 and Windows Server 2022 or later only.' }
    $support = Test-UFSupportedPlatform -Platform (Get-UFPlatform)
    if (-not $support.Supported) { throw $support.Reason }
    $support
}
