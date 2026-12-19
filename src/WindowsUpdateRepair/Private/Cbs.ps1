# CBS.log analysis: finds corrupt or missing manifests, payloads, package metadata (MUM/CAT) and packages whose
# manifest is missing from the store, and works out which Windows build/UBR (and so which update) each belongs to.
#
# Line shapes, from Microsoft's "Fix Windows Update corruptions and installation failures" and
# "Error 0x800f0831 installing update" articles and real Windows 11 / Server 2025 logs. Lines may carry the
# usual "2026-08-20 01:20:27, Info CBS" prefix; the flag column is sometimes missing; "(Fixed)" follows "(w)".
#   (p)  CSI Payload Corrupt   (n)   amd64_microsoft-windows-..._31bf3856ad364e35_10.0.19041.3636_none_<hash>\file.dll
#        Repair failed: Missing replacement payload.
#   (p)  CSI Payload Corrupt         amd64_microsoft-windows-t..enseserver-tlsbrand_31bf3856ad364e35_10.0.26100.32230_...
#   (p)  CSI Payload Corrupt   (w)   (Fixed)   amd64_microsoft-windows-t..enseserver-tlsbrand_...
#   (p)  CBS MUM Missing       (n)   Microsoft-Windows-Client-Features-Package~31bf3856ad364e35~amd64~~10.0.19045.4291
#        Repair failed: Missing replacement mum/cat pair.
#   (p)  CSI Manifest Corrupt  (w)   (Fixed)   wow64_microsoft-windows-audio-mmecore-acm_31bf3856ad364e35_10.0.19045.1_none_<hash>
#   Store corruption, manifest missing for package: Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.2506.1.7
#   Summary: ... Total Detected Corruption: 4 ... Total Repaired Corruption: 0 ... Operation result: 0x800f081f

function ConvertFrom-UFCbsLog {
    <#
    .SYNOPSIS
    Parses CBS.log lines into corruption entries and the last repair summary. Only the most recent scan is used.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Lines = @())

    # Use only the most recent health scan; older runs may have been fixed since.
    $start = 0
    for ($i = $Lines.Count - 1; $i -ge 0; $i--) {
        if ($Lines[$i] -match 'Checking System Update Readiness') { $start = $i; break }
    }

    $entries = New-Object System.Collections.ArrayList
    $seen = @{}
    $summary = [ordered]@{ Found = $false; OperationResult = $null; TotalDetected = $null; TotalRepaired = $null; ManifestCorruption = $null; PayloadCorruption = $null }
    $missingPackages = @{}

    # Install failures name packages whose manifest is missing (0x800F0831). These lines come from installs, not
    # scans, so they are read from the whole tail with their time; Get-UFCbsDamage drops stale or resolved ones.
    foreach ($l in $Lines) {
        if ($l -match 'Store corruption, manifest missing for package:\s*(\S+)') {
            $pkg = $Matches[1].Trim().TrimEnd(',')
            $time = ConvertFrom-UFCbsTime -Line $l
            if ($missingPackages.ContainsKey($pkg)) {
                if ($time) { $entries[$missingPackages[$pkg]].Time = $time }
                continue
            }
            $missingPackages[$pkg] = $entries.Count
            $v = Get-UFIdentityVersion -Identity $pkg
            [void] $entries.Add([pscustomobject]@{
                    Kind = 'PackageManifestMissing'; Identity = $pkg; Fixed = $false; RepairFailed = 'Manifest missing from the component store'
                    Build = $v.Build; Ubr = $v.Ubr; Kb = $v.Kb; Arch = $v.Arch; Time = $time
                })
        }
    }

    # "(p) <CSI|CBS> <kind words> [(flag)] [(Fixed)] <identity>". Kind words are separated by single spaces.
    $entryRe = '\(p\)\s+(CSI|CBS)\s+([A-Za-z]+(?: [A-Za-z]+)*)\s+(?:\((\w)\)\s+)?(\(Fixed\)\s+)?(\S.*?)\s*$'
    for ($k = $start; $k -lt $Lines.Count; $k++) {
        $l = $Lines[$k]
        if ($l -match $entryRe) {
            $kind = ConvertTo-UFCbsKind -Source $Matches[1] -Text $Matches[2]
            $identity = $Matches[5].Trim()
            $fixed = [bool] $Matches[4]
            $next = ''
            if ($k + 1 -lt $Lines.Count) { $next = $Lines[$k + 1] }
            # The next line belongs to this entry only if it is not another entry.
            if ($next -match '\(p\)\s+(CSI|CBS)\s') { $next = '' }
            if ($next -match '\(Fixed\)') { $fixed = $true }
            $repairFailed = $null
            if ($next -match 'Repair failed:\s*(.+?)\s*$') { $repairFailed = $Matches[1] }
            $key = "$kind|$identity"
            if ($seen.ContainsKey($key)) {
                # A later line for the same item wins (a repair pass reports it again).
                $entries[$seen[$key]].Fixed = $fixed
                if ($repairFailed) { $entries[$seen[$key]].RepairFailed = $repairFailed }
                continue
            }
            $v = Get-UFIdentityVersion -Identity $identity
            $seen[$key] = $entries.Count
            [void] $entries.Add([pscustomobject]@{
                    Kind = $kind; Identity = $identity; Fixed = $fixed; RepairFailed = $repairFailed
                    Build = $v.Build; Ubr = $v.Ubr; Kb = $v.Kb; Arch = $v.Arch; Time = (ConvertFrom-UFCbsTime -Line $l)
                })
            continue
        }
        if ($l -match 'Operation result:\s*(0x[0-9a-fA-F]{8})') { $summary.Found = $true; $summary.OperationResult = ConvertTo-UFErrorCode -Code $Matches[1] }
        elseif ($l -match 'Total Detected Corruption:\s*(\d+)') { $summary.Found = $true; $summary.TotalDetected = [int] $Matches[1] }
        elseif ($l -match 'Total Repaired Corruption:\s*(\d+)') { $summary.TotalRepaired = [int] $Matches[1] }
        elseif ($l -match 'CSI Manifest Corruption:\s*(\d+)') { $summary.ManifestCorruption = [int] $Matches[1] }
        elseif ($l -match 'CSI Payload Corruption:\s*(\d+)') { $summary.PayloadCorruption = [int] $Matches[1] }
    }
    [pscustomobject]@{
        Entries   = @($entries)
        Unfixed   = @($entries | Where-Object { -not $_.Fixed })
        Summary   = [pscustomobject]$summary
    }
}

function ConvertFrom-UFCbsTime {
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Line)
    if ($Line -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
        $t = [datetime]::MinValue
        if ([datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref] $t)) { return $t }
    }
    $null
}

function ConvertTo-UFCbsKind {
    [CmdletBinding()]
    param([string] $Source, [string] $Text)
    $t = ($Text -replace '\s+', ' ').Trim()
    switch -Regex ($t) {
        '^Manifest Corrupt' { return 'ManifestCorrupt' }
        '^Manifest Missing' { return 'ManifestMissing' }
        '^Payload Corrupt' { return 'PayloadCorrupt' }
        '^Payload Missing' { return 'PayloadMissing' }
        '^MUM Missing' { return 'MumMissing' }
        '^MUM Corrupt' { return 'MumCorrupt' }
        '^Catalog Missing|^CAT Missing' { return 'CatalogMissing' }
        '^Catalog Corrupt|^CAT Corrupt' { return 'CatalogCorrupt' }
        'Component Key|Store Metadata|Metadata Corrupt' { return 'MetadataCorrupt' }
    }
    return ('{0} {1}' -f $Source, $t)
}

function Get-UFIdentityVersion {
    <#
    .SYNOPSIS
    Pulls build, UBR, KB and architecture out of a component or package identity.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Identity)
    $build = $null; $ubr = $null; $kb = $null; $arch = $null
    # Component: ..._31bf3856ad364e35_10.0.22621.2506_none_...   Package: ...~~10.0.19045.4291 or ...~~22621.2506.1.7
    if ($Identity -match '_10\.0\.(\d{5})\.(\d+)_') { $build = [int] $Matches[1]; $ubr = [int] $Matches[2] }
    elseif ($Identity -match '~~(?:10\.0\.)?(\d{5})\.(\d+)') { $build = [int] $Matches[1]; $ubr = [int] $Matches[2] }
    if ($Identity -match '(?i)KB(\d{6,8})') { $kb = 'KB' + $Matches[1] }
    if ($Identity -match '(?i)^(amd64|wow64|x86|arm64|msil)_') { $arch = $Matches[1].ToLowerInvariant() }
    elseif ($Identity -match '(?i)~(amd64|x86|arm64|wow64)~') { $arch = $Matches[1].ToLowerInvariant() }
    [pscustomobject]@{ Build = $build; Ubr = $ubr; Kb = $kb; Arch = $arch }
}

function Get-UFCbsDamage {
    <#
    .SYNOPSIS
    Reads the tail of CBS.log and returns parsed corruption entries.
    #>
    [CmdletBinding()]
    param([string[]] $Lines, [int64] $MaxBytes = 16MB, [int] $StaleDays = 30)
    if ($null -eq $Lines) {
        $cbs = Join-Path $env:windir 'Logs\CBS\CBS.log'
        if (-not (Test-Path -LiteralPath $cbs)) { return ConvertFrom-UFCbsLog -Lines @() }
        $Lines = Read-UFFileTail -Path $cbs -MaxBytes $MaxBytes
    }
    $parsed = ConvertFrom-UFCbsLog -Lines $Lines
    # A package whose manifest was reported missing is resolved once it is installed, or if the report is old.
    $installed = $null
    foreach ($e in @($parsed.Entries | Where-Object { $_.Kind -eq 'PackageManifestMissing' })) {
        if ($e.Time -and $e.Time -lt (Get-Date).AddDays(-$StaleDays)) { $e.Fixed = $true; continue }
        if ($null -eq $installed) { $installed = Get-UFInstalledPackageNames }
        if ($installed -contains $e.Identity) { $e.Fixed = $true }
    }
    [pscustomobject]@{
        Entries = $parsed.Entries
        Unfixed = @($parsed.Entries | Where-Object { -not $_.Fixed })
        Summary = $parsed.Summary
    }
}

function Get-UFInstalledPackageNames {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Get-WindowsPackage -ErrorAction SilentlyContinue)) { return @() }
    try {
        @(Get-WindowsPackage -Online -ErrorAction Stop | Where-Object { [string] $_.PackageState -in 'Installed', 'Superseded' } | ForEach-Object { $_.PackageName })
    } catch { @() }
}

function Get-UFPackageState {
    <#
    .SYNOPSIS
    Lists servicing packages stuck in a pending or partial state.
    #>
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Get-WindowsPackage -ErrorAction SilentlyContinue)) { return @() }
    @(Get-WindowsPackage -Online -ErrorAction Stop |
            Where-Object { [string] $_.PackageState -in @('InstallPending', 'UninstallPending', 'PartiallyInstalled') } |
            ForEach-Object { [pscustomobject]@{ PackageName = $_.PackageName; State = [string] $_.PackageState; ReleaseType = [string] $_.ReleaseType } })
}
