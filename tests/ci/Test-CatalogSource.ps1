# CI check (Windows only): get the cumulative update that shipped a component from the Microsoft Update Catalog,
# unpack it the way ManifestRepair does, and check the component's clean manifest is in a folder DISM will be given.
# With -RunDism, also run DISM /RestoreHealth using only those sources.
param(
    [string] $Component,
    [Parameter(Mandatory)] [string] $WorkDir,
    [switch] $RunDism,
    [switch] $TryInstall
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../../src/WindowsUpdateRepair/WindowsUpdateRepair.psd1') -Force

if (-not $Component) {
    # Components carry the servicing branch's build, which differs from the OS build on enablement-package
    # releases (25H2 is build 26200 with 10.0.26100.x components).
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $arch = 'amd64'
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = 'arm64' }
    $builds = & (Get-Module WindowsUpdateRepair) { param($b) Get-UFServicingBuilds -Build $b } ([int] $cv.CurrentBuildNumber)
    foreach ($b in $builds) {
        $ver = '10.0.{0}.{1}' -f $b, $cv.UBR
        $Component = (Get-ChildItem "$env:windir\WinSxS\Manifests" -Filter "$($arch)_microsoft-windows-*_$($ver)_*.manifest" | Sort-Object Length | Select-Object -First 1).BaseName
        if ($Component) { break }
    }
    if (-not $Component) { throw ("No component manifest at build {0}, UBR {1}" -f ($builds -join ' or '), $cv.UBR) }
}
Write-Host "Component: $Component"
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

$t0 = Get-Date
$src = & (Get-Module WindowsUpdateRepair) {
    param($Component, $WorkDir)
    $v = Get-UFIdentityVersion -Identity $Component
    $damage = [pscustomobject]@{ Kind = 'ManifestCorrupt'; Identity = $Component; Build = $v.Build; Ubr = $v.Ubr; Kb = $null; Arch = $v.Arch; Fixed = $false }
    Get-UFRepairSources -Damage @($damage) -WorkDir $WorkDir
} $Component $WorkDir
Write-Host ("Took {0:N1} min" -f ((Get-Date) - $t0).TotalMinutes)
$src.Notes | ForEach-Object { Write-Host "Note: $_" }
Get-ChildItem -LiteralPath $WorkDir -File -Recurse | Where-Object Extension -EQ '.msu' | ForEach-Object { Write-Host ("Downloaded {0} ({1:N2} GB)" -f $_.Name, ($_.Length / 1GB)) }

# What the unpacked update looks like, so a format change is easy to see in the log.
$files = @(Get-ChildItem -LiteralPath $WorkDir -File -Recurse)
Write-Host ("Work folder: {0} files, {1:N2} GB" -f $files.Count, (($files | Measure-Object Length -Sum).Sum / 1GB))
$files | Group-Object Extension | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object {
    Write-Host ("  {0,-12} {1,7} files" -f $(if ($_.Name) { $_.Name } else { '(none)' }), $_.Count)
}
$files | Where-Object { $_.Extension -in '.cab', '.wim', '.psf', '.msu', '.xml', '.mum' } | Select-Object -First 25 | ForEach-Object {
    Write-Host ("  {0} ({1:N0} KB)" -f $_.FullName.Substring($WorkDir.Length), ($_.Length / 1KB))
}
$src.DismSources | ForEach-Object { Write-Host "Source: $_" }
$src.Packages | ForEach-Object { Write-Host ("Package: {0} {1}" -f $_.Kb, $_.Path) }

if (-not $src.DismSources) { throw 'No repair source came back from the catalog' }
if (-not $src.Packages) { throw 'No update package was selected for reinstalling' }
$hit = $files | Where-Object { $_.Name -eq "$Component.manifest" } | Select-Object -First 1
if (-not $hit) {
    $stem = ($Component -split '_')[1]
    $near = @($files | Where-Object { $_.Name -like "*$stem*" } | Select-Object -First 10)
    $near | ForEach-Object { Write-Host "  similar: $($_.FullName)" }
    throw "The unpacked update has no $Component.manifest"
}
Write-Host "Clean manifest: $($hit.FullName)"
if ($src.DismSources -notcontains $hit.DirectoryName) { throw "The folder with the manifest is not among the DISM sources: $($hit.DirectoryName)" }

if ($RunDism) {
    $dismArgs = @('/Online', '/English', '/Cleanup-Image', '/RestoreHealth') + @($src.DismSources | ForEach-Object { "/Source:$_" }) + '/LimitAccess'
    & dism.exe @dismArgs
    if ($LASTEXITCODE -ne 0) { throw "DISM /RestoreHealth with the catalog source returned $LASTEXITCODE" }
}
if ($TryInstall) {
    # The runner already has this update, so DISM should say it is installed or not applicable; either way this
    # runs the same install code CatalogInstall uses, against a real package with its checkpoint beside it.
    $lcu = ($src.Packages | Select-Object -First 1).Path
    $res = & (Get-Module WindowsUpdateRepair) { param($p) Install-UFCatalogPackage -Path $p } $lcu
    Write-Host ("Install-UFCatalogPackage: {0} ({1}) {2}" -f $res.Status, $res.ExitHex, $res.Message)
    if ($res.Status -notin 'Installed', 'NotApplicable') { throw "Installing the catalog package failed: $($res.Message)" }
}
Write-Host 'Catalog repair source OK'
