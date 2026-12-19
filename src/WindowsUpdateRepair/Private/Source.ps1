# Repair sources: where DISM gets clean copies of manifests and payloads when Windows Update can't supply them.
#
# Order of preference:
#   1. What the admin passed with -Source: install.wim/.esd (with index), a mounted or unmounted ISO, a folder,
#      or an update package (.msu/.cab), which is expanded.
#   2. Windows media already attached to the machine whose build matches.
#   3. The cumulative update(s) that shipped the damaged components, downloaded from the Microsoft Update Catalog
#      and expanded (Microsoft's documented method for CSI/MUM corruption). The build/UBR -> KB mapping comes from
#      Microsoft's release information pages.

$script:UFReleaseInfoClient = 'https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information'
$script:UFReleaseInfoServer = 'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info'
$script:UFCatalogSearch = 'https://www.catalog.update.microsoft.com/Search.aspx?q={0}'
$script:UFCatalogDialog = 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx'

function Invoke-UFWeb {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [ValidateSet('Get', 'Post')] [string] $Method = 'Get',
        [hashtable] $Body,
        [int] $TimeoutSec = 60
    )
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { Write-Verbose 'TLS setting unchanged.' }
    # The catalog localises titles by the caller's language or location; ask for English so titles can be matched.
    $p = @{ Uri = $Uri; Method = $Method; TimeoutSec = $TimeoutSec; UseBasicParsing = $true; ErrorAction = 'Stop'; Headers = @{ 'Accept-Language' = 'en-US,en;q=0.9' } }
    if ($Body) { $p.Body = $Body; $p.ContentType = 'application/x-www-form-urlencoded' }
    (Invoke-WebRequest @p).Content
}

# ---------------------------------------------------------------- build/UBR -> KB

function ConvertFrom-UFReleaseInfo {
    <#
    .SYNOPSIS
    Parses a Microsoft release information page into build -> KB rows. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Html)
    $rows = New-Object System.Collections.ArrayList
    foreach ($tr in ($Html -split '(?i)<tr[\s>]')) {
        if ($tr -match '>\s*(\d{5})\.(\d{1,6})\s*<' -and $tr -match '(?i)KB\s*(\d{6,8})') {
            $b = $null; $u = $null
            if ($tr -match '>\s*(\d{5})\.(\d{1,6})\s*<') { $b = [int] $Matches[1]; $u = [int] $Matches[2] }
            $kb = $null
            if ($tr -match '(?i)>\s*KB\s*(\d{6,8})\s*<') { $kb = 'KB' + $Matches[1] } elseif ($tr -match '(?i)KB(\d{6,8})') { $kb = 'KB' + $Matches[1] }
            $type = $null
            if ($tr -match '>\s*(\d{4}-\d{2}\s+[A-Z]+[^<]*?)\s*<') { $type = $Matches[1].Trim() }
            [void] $rows.Add([pscustomobject]@{ Build = $b; Ubr = $u; Kb = $kb; Type = $type })
        }
    }
    @($rows)
}

# Releases that share one servicing branch: the same component versions and the same monthly update, with the
# newer release switched on by an enablement package. A 25H2 PC (build 26200) carries 10.0.26100.x components,
# and a 23H2 PC (22631) carries 10.0.22621.x ones.
$script:UFServicingSiblings = @{ 22621 = @(22631); 22631 = @(22621); 26100 = @(26200); 26200 = @(26100) }

function Get-UFServicingBuilds {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [int] $Build)
    @($Build) + @($script:UFServicingSiblings[$Build] | Where-Object { $_ })
}

function Test-UFSameServicing {
    <#
    .SYNOPSIS
    True when two builds share a servicing branch (equal, or enablement-package siblings). Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [int] $Build, [Parameter(Mandatory)] [int] $Other)
    (Get-UFServicingBuilds -Build $Build) -contains $Other
}

function Select-UFReleaseRowAny {
    <#
    .SYNOPSIS
    Like Select-UFReleaseRow, but also looks at sibling builds of the same servicing branch: an exact match on any
    of them first, then the nearest row by -Mode. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Rows = @(),
        [Parameter(Mandatory)] [int] $Build,
        [Parameter(Mandatory)] [int] $Ubr,
        [ValidateSet('Exact', 'AtLeast', 'AtMost')] [string] $Mode = 'Exact'
    )
    $builds = Get-UFServicingBuilds -Build $Build
    foreach ($b in $builds) {
        $r = Select-UFReleaseRow -Rows $Rows -Build $b -Ubr $Ubr -Mode Exact
        if ($r) { return $r }
    }
    if ($Mode -eq 'Exact') { return $null }
    foreach ($b in $builds) {
        $r = Select-UFReleaseRow -Rows $Rows -Build $b -Ubr $Ubr -Mode $Mode
        if ($r) { return $r }
    }
    $null
}

function Select-UFReleaseRow {
    <#
    .SYNOPSIS
    Picks the release row for build.UBR. Exact first; otherwise AtLeast takes the first update at or after the UBR
    (the one that shipped a component version) and AtMost the last one at or before it (what a machine is running).
    Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Rows = @(),
        [Parameter(Mandatory)] [int] $Build,
        [Parameter(Mandatory)] [int] $Ubr,
        [ValidateSet('Exact', 'AtLeast', 'AtMost')] [string] $Mode = 'Exact'
    )
    $same = @($Rows | Where-Object { $_.Build -eq $Build -and $_.Kb })
    $hit = $same | Where-Object { $_.Ubr -eq $Ubr } | Select-Object -First 1
    if ($hit -or $Mode -eq 'Exact') { return $hit }
    if ($Mode -eq 'AtLeast') { return $same | Where-Object { $_.Ubr -gt $Ubr } | Sort-Object Ubr | Select-Object -First 1 }
    $same | Where-Object { $_.Ubr -lt $Ubr } | Sort-Object Ubr -Descending | Select-Object -First 1
}

function Resolve-UFKbForBuild {
    <#
    .SYNOPSIS
    Finds the KB of the cumulative update that produced build.UBR, using Microsoft's release information pages.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int] $Build,
        [Parameter(Mandatory)] [int] $Ubr,
        [switch] $Server,
        [ValidateSet('Exact', 'AtLeast', 'AtMost')] [string] $Mode = 'Exact'
    )
    if (-not $script:UFReleaseCache) { $script:UFReleaseCache = @{} }
    $page = $script:UFReleaseInfoClient
    if ($Server) { $page = $script:UFReleaseInfoServer }
    if (-not $script:UFReleaseCache.ContainsKey($page)) {
        $script:UFReleaseCache[$page] = ConvertFrom-UFReleaseInfo -Html (Invoke-UFWeb -Uri $page)
    }
    $row = Select-UFReleaseRowAny -Rows $script:UFReleaseCache[$page] -Build $Build -Ubr $Ubr -Mode $Mode
    if ($row) { return $row.Kb }
    return $null
}

# ---------------------------------------------------------------- Microsoft Update Catalog

function ConvertFrom-UFCatalogSearch {
    <#
    .SYNOPSIS
    Parses catalog search results into update id + title rows. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Html)
    $out = New-Object System.Collections.ArrayList
    $seen = @{}
    $re = [regex] '(?s)<a[^>]*id=[''"]?([0-9a-fA-F-]{36})_link[''"]?[^>]*>(.*?)</a>'
    foreach ($m in $re.Matches($Html)) {
        $id = $m.Groups[1].Value
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $title = [System.Net.WebUtility]::HtmlDecode(($m.Groups[2].Value -replace '<[^>]+>', '' -replace '\s+', ' ').Trim())
        [void] $out.Add([pscustomobject]@{ UpdateId = $id; Title = $title })
    }
    @($out)
}

function Select-UFCatalogUpdate {
    <#
    .SYNOPSIS
    Picks the cumulative update row that matches this OS (Windows 11 vs Server) and architecture. Titles are
    normally English; if the catalog answered in another language, falls back to product and architecture,
    which stay in English, and takes the shortest title (Dynamic and other variants add words). Pure, so it is
    unit-tested.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Rows = @(),
        [Parameter(Mandatory)] [string] $Architecture,
        [switch] $Server,
        [string] $DisplayVersion
    )
    $archWord = 'x64'
    if ($Architecture -match '(?i)arm64') { $archWord = 'arm64' }
    $product = if ($Server) { '(?i)server operating system|Windows Server' } else { '(?i)Windows 11' }
    $notLcu = '(?i)Dynamic|Safe OS|SafeOS|Setup|\.NET|Hotpatch|Preview of Quality Rollup|Servicing Stack'
    # Not \b: translated titles can glue the word to the one before it (Dutch "voorx64 gebaseerde systemen").
    # x64 never matches arm64 titles and the reverse, so no left boundary is needed.
    $archRe = "(?i)$archWord(?![0-9a-z])"
    $mine = @($Rows | Where-Object { $_.Title -match $product -and $_.Title -match $archRe -and $_.Title -notmatch $notLcu })
    if ($DisplayVersion) {
        $ver = @($mine | Where-Object { $_.Title -match ("(?i)version {0}\b|\b{0}\b" -f [regex]::Escape($DisplayVersion)) })
        if ($ver) { $mine = $ver }
    }
    $english = @($mine | Where-Object { $_.Title -match '(?i)Cumulative Update' })
    if ($english) { return $english[0] }
    if (@($Rows | Where-Object { $_.Title -match '(?i)Cumulative Update' })) { return $null }
    $mine | Sort-Object { $_.Title.Length } | Select-Object -First 1
}

function ConvertFrom-UFCatalogDialog {
    <#
    .SYNOPSIS
    Pulls download URLs out of a catalog DownloadDialog response. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Html)
    $urls = New-Object System.Collections.ArrayList
    $re = [regex] "downloadInformation\[(\d+)\]\.files\[(\d+)\]\.url\s*=\s*'([^']+)'"
    foreach ($m in $re.Matches($Html)) {
        $u = $m.Groups[3].Value -replace 'www\.download\.windowsupdate', 'download.windowsupdate'
        if ($urls -notcontains $u) { [void] $urls.Add($u) }
    }
    @($urls)
}

function Get-UFCatalogFiles {
    <#
    .SYNOPSIS
    Finds the download URLs of a KB's cumulative update for this OS. For checkpoint-based releases this includes the
    checkpoint packages the catalog lists alongside it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Kb, [Parameter(Mandatory)] [string] $Architecture, [switch] $Server, [string] $DisplayVersion)
    $rows = ConvertFrom-UFCatalogSearch -Html (Invoke-UFWeb -Uri ($script:UFCatalogSearch -f $Kb))
    $pick = Select-UFCatalogUpdate -Rows $rows -Architecture $Architecture -Server:$Server -DisplayVersion $DisplayVersion
    if (-not $pick) {
        $seen = if ($rows) { ' It listed: ' + ((@($rows) | Select-Object -First 6 | ForEach-Object { $_.Title }) -join ' | ') } else { ' The search returned no results.' }
        throw ("The Microsoft Update Catalog has no matching cumulative update for {0}.{1}" -f $Kb, $seen)
    }
    $json = '[{"size":0,"languages":"","uidInfo":"' + $pick.UpdateId + '","updateID":"' + $pick.UpdateId + '"}]'
    $urls = ConvertFrom-UFCatalogDialog -Html (Invoke-UFWeb -Uri $script:UFCatalogDialog -Method Post -Body @{ updateIDs = $json })
    if (-not $urls) { throw ("The catalog returned no download links for {0}." -f $pick.Title) }
    [pscustomobject]@{ Kb = $Kb; Title = $pick.Title; UpdateId = $pick.UpdateId; Urls = @($urls) }
}

function Save-UFCatalogUpdate {
    <#
    .SYNOPSIS
    Downloads a KB's packages from the catalog with BITS (falls back to HTTP), into the run folder.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Kb, [Parameter(Mandatory)] [string] $Destination, [switch] $Server, [string] $Architecture = 'AMD64', [string] $DisplayVersion)
    $info = Get-UFCatalogFiles -Kb $Kb -Architecture $Architecture -Server:$Server -DisplayVersion $DisplayVersion
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    # Updates are several GB and unpack to a few times that; refuse rather than fill the disk.
    $total = [int64] 0
    foreach ($u in $info.Urls) { $total += Get-UFRemoteSize -Uri $u }
    $need = Get-UFSpaceNeeded -DownloadBytes $total
    $free = Get-UFFreeBytes -Path $Destination
    if ($null -ne $free -and $free -lt $need) {
        throw ("{0} needs about {1:N0} GB free to download and unpack, and {2} has {3:N1} GB. Free some space (-Only FreeSpace) or pass -Source with Windows media." -f $Kb, ($need / 1GB), ([IO.Path]::GetPathRoot($Destination)), ($free / 1GB))
    }
    $files = @()
    foreach ($u in $info.Urls) {
        $name = Split-Path -Leaf ([Uri] $u).AbsolutePath
        $target = Join-Path $Destination $name
        if (-not (Test-Path -LiteralPath $target)) {
            Write-UFLog -Level Info -Message ("Downloading {0} from Microsoft" -f $name)
            $done = $false
            if (Get-Command -Name Start-BitsTransfer -ErrorAction SilentlyContinue) {
                try { Start-BitsTransfer -Source $u -Destination $target -ErrorAction Stop; $done = $true } catch { Write-UFLog -Level Debug -Message "BITS download failed, using HTTP: $_" }
            }
            if (-not $done) {
                $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
                try { Invoke-WebRequest -Uri $u -OutFile $target -UseBasicParsing -TimeoutSec 3600 -ErrorAction Stop } finally { $ProgressPreference = $old }
            }
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $target
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') {
            Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
            throw ("{0} is not validly signed by Microsoft ({1}); deleted it." -f $name, $sig.Status)
        }
        $files += $target
    }
    [pscustomobject]@{ Kb = $Kb; Title = $info.Title; Files = $files }
}

function Get-UFRemoteSize {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Uri)
    try {
        $r = Invoke-WebRequest -Uri $Uri -Method Head -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
        $len = $r.Headers['Content-Length']
        if ($len -is [array]) { $len = $len[0] }
        if ($len) { return [int64] $len }
    } catch { Write-UFLog -Level Debug -Message "Size check for $Uri failed: $_" }
    [int64] 0
}

function Get-UFSpaceNeeded {
    <#
    .SYNOPSIS
    Free space needed to download and unpack updates of the given size. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([int64] $DownloadBytes)
    if ($DownloadBytes -le 0) { return [int64] 10GB }
    [int64] ($DownloadBytes * 4 + 2GB)
}

function Get-UFFreeBytes {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    try { return [int64] (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot((Resolve-Path -LiteralPath $Path).ProviderPath))).AvailableFreeSpace } catch { return $null }
}

# ---------------------------------------------------------------- preparing sources

function Test-UFWimFile {
    <#
    .SYNOPSIS
    True if the file is a WIM archive. On Windows 11 24H2 / Server 2025 the update .msu itself is a WIM.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $fs = $null
    try {
        $fs = [IO.File]::OpenRead($Path)
        $buf = New-Object byte[] 8
        $n = $fs.Read($buf, 0, 8)
        return ($n -ge 5 -and [Text.Encoding]::ASCII.GetString($buf, 0, 5) -eq 'MSWIM')
    } catch { return $false } finally { if ($fs) { $fs.Dispose() } }
}

function Expand-UFWim {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Destination)
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    $wim = $Path
    $temp = $null
    if ([IO.Path]::GetExtension($Path) -ne '.wim') {
        # DISM will not open a WIM named .msu, so give it a .wim name (a hard link when possible, to save space).
        $temp = Join-Path (Split-Path -Parent $Destination) (([IO.Path]::GetFileNameWithoutExtension($Path)) + '.wim')
        if (-not (Test-Path -LiteralPath $temp)) {
            try { New-Item -ItemType HardLink -Path $temp -Target $Path -ErrorAction Stop | Out-Null } catch { Copy-Item -LiteralPath $Path -Destination $temp -Force }
        }
        $wim = $temp
    }
    $r = Invoke-UFNative -FilePath 'dism.exe' -ArgumentList @('/Apply-Image', "/ImageFile:$wim", '/Index:1', "/ApplyDir:$Destination", '/English') -TimeoutSec 3600
    if ($temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    if ($r.ExitCode -ne 0) { throw ("Could not unpack {0} (DISM {1})." -f (Split-Path -Leaf $Path), $r.ExitHex) }
}

function Expand-UFPackage {
    <#
    .SYNOPSIS
    Unpacks an .msu or .cab, including WIM-format packages (24H2 and later) and every nested .cab or .wim, into
    folders DISM can use as repair sources. Returns the folders that hold component manifests or package metadata.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Destination)
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    if (Test-UFWimFile -Path $Path) {
        Expand-UFWim -Path $Path -Destination $Destination
    } else {
        $r = Invoke-UFNative -FilePath 'expand.exe' -ArgumentList @('-F:*', $Path, $Destination) -TimeoutSec 3600
        if ($r.ExitCode -ne 0) { throw ("expand {0} failed: {1}" -f (Split-Path -Leaf $Path), $r.Output.Trim()) }
    }
    # Nested containers: the update itself may be a .cab or a .wim inside the .msu, and cabs can nest.
    # The servicing stack, setup and scan cabs are not repair sources.
    $skip = '(?i)^wsusscan\.cab$|^SSU-|^DesktopDeployment|AggregatedMetadata'
    $done = @{}
    for ($pass = 0; $pass -lt 4; $pass++) {
        $inner = @(Get-ChildItem -LiteralPath $Destination -File -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in '.cab', '.wim' -and -not $done.ContainsKey($_.FullName) -and $_.Name -notmatch $skip })
        if (-not $inner) { break }
        foreach ($c in $inner) {
            $done[$c.FullName] = $true
            $sub = Join-Path $c.DirectoryName ([IO.Path]::GetFileNameWithoutExtension($c.Name))
            if ($c.Extension -eq '.wim' -or (Test-UFWimFile -Path $c.FullName)) {
                try { Expand-UFWim -Path $c.FullName -Destination $sub } catch { Write-UFLog -Level Debug -Message $_.Exception.Message }
                continue
            }
            New-Item -ItemType Directory -Path $sub -Force | Out-Null
            $x = Invoke-UFNative -FilePath 'expand.exe' -ArgumentList @('-F:*', $c.FullName, $sub) -TimeoutSec 3600
            if ($x.ExitCode -ne 0) { Write-UFLog -Level Debug -Message ("expand {0}: {1}" -f $c.Name, $x.Output.Trim()) }
        }
    }
    # DISM does not search subfolders of a /Source folder, so name every folder that holds manifests or .mum files,
    # busiest first, capped so the command line stays well under its length limit. (-Include is not used: with
    # -LiteralPath it is unreliable on Windows PowerShell 5.1.)
    $folders = @(Get-ChildItem -LiteralPath $Destination -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.manifest', '.mum' } |
            Group-Object DirectoryName | Sort-Object Count -Descending | Select-Object -First 32 | ForEach-Object { $_.Name })
    if (-not $folders) {
        Write-UFLog -Level Warn -Message ("{0} unpacked, but no component manifests were found in it." -f (Split-Path -Leaf $Path))
        $folders = @($Destination)
    }
    $folders
}

function Select-UFLcuFile {
    <#
    .SYNOPSIS
    From the files of a catalog download (the update plus any checkpoint updates), picks the update itself, which
    is what DISM /Add-Package wants; DISM finds the checkpoints in the same folder. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Files = @(), [Parameter(Mandatory)] [string] $Kb)
    $num = $Kb -replace '(?i)^KB', ''
    $own = @($Files | Where-Object { (Split-Path -Leaf $_) -match ("(?i)kb{0}(\D|$)" -f $num) })
    if ($own) { return $own[0] }
    if (@($Files).Count -eq 1) { return @($Files)[0] }
    $null
}

function Find-UFMedia {
    <#
    .SYNOPSIS
    Looks for attached Windows media (install.wim/.esd) whose build matches this machine.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [int] $Build, [string] $EditionId)
    $found = @()
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        if (-not $d.IsReady -or $d.DriveType -notin @('CDRom', 'Removable', 'Fixed')) { continue }
        foreach ($n in 'install.wim', 'install.esd') {
            $img = Join-Path $d.RootDirectory.FullName "sources\$n"
            if (Test-Path -LiteralPath $img) {
                $idx = Get-UFImageIndex -ImagePath $img -Build $Build -EditionId $EditionId -AllowSibling
                if ($idx) { $found += [pscustomobject]@{ ImagePath = $img; Index = $idx.Index; Build = $idx.Build; Edition = $idx.Edition } }
            }
        }
    }
    $found
}

function Get-UFImageIndex {
    <#
    .SYNOPSIS
    Returns the image index in a WIM/ESD that matches the build (and edition when given).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ImagePath, [Parameter(Mandatory)] [int] $Build, [string] $EditionId, [switch] $AllowNewer, [switch] $AllowSibling)
    if (-not (Get-Command -Name Get-WindowsImage -ErrorAction SilentlyContinue)) { return $null }
    $best = $null
    foreach ($i in @(Get-WindowsImage -ImagePath $ImagePath -ErrorAction SilentlyContinue)) {
        $d = Get-WindowsImage -ImagePath $ImagePath -Index $i.ImageIndex -ErrorAction SilentlyContinue
        if (-not $d) { continue }
        $imgBuild = $d.Version -replace '^\d+\.\d+\.(\d+).*$', '$1'
        $sameBuild = ([int] $imgBuild -eq $Build) -or ($AllowSibling -and (Test-UFSameServicing -Build $Build -Other ([int] $imgBuild)))
        $newer = ([int] $imgBuild -gt $Build)
        if (-not $sameBuild -and -not ($AllowNewer -and $newer)) { continue }
        $cand = [pscustomobject]@{ Index = $i.ImageIndex; Build = [int] $imgBuild; Edition = $d.EditionId; Name = $i.ImageName }
        if ($EditionId -and $d.EditionId -eq $EditionId) { return $cand }
        if (-not $best) { $best = $cand }
    }
    $best
}

function Resolve-UFUserSource {
    <#
    .SYNOPSIS
    Turns whatever the admin passed as -Source into DISM /Source values (and, for an ISO, the media root).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Source, [Parameter(Mandatory)] [int] $Build, [string] $EditionId, [string] $WorkDir)
    if ($Source -match '^(?i)(wim|esd):') { return [pscustomobject]@{ DismSources = @($Source); MediaRoot = $null } }
    $path = $Source -replace ':\d+$', ''
    if ($Source -match '^[A-Za-z]:\\?$') { $path = $Source.TrimEnd('\') + '\' }
    if (-not (Test-Path -LiteralPath $path)) { throw "Repair source not found: $path" }
    $ext = [IO.Path]::GetExtension($path).ToLowerInvariant()
    switch ($ext) {
        '.iso' {
            $root = Mount-UFIso -Path $path
            return Resolve-UFUserSource -Source $root -Build $Build -EditionId $EditionId -WorkDir $WorkDir
        }
        { $_ -in '.wim', '.esd' } {
            $idx = $null
            if ($Source -match ':(\d+)$' -and $Source -notmatch '^[A-Za-z]:\d') { $idx = [int] $Matches[1] }
            if (-not $idx) {
                $m = Get-UFImageIndex -ImagePath $path -Build $Build -EditionId $EditionId -AllowSibling
                if (-not $m) { throw ("{0} has no image of build {1}. Use media of the same Windows build." -f $path, $Build) }
                $idx = $m.Index
            }
            return [pscustomobject]@{ DismSources = @(ConvertTo-UFDismSource -Source ("{0}:{1}" -f $path, $idx)); MediaRoot = $null }
        }
        { $_ -in '.msu', '.cab' } {
            $dest = Join-Path $WorkDir ([IO.Path]::GetFileNameWithoutExtension($path))
            return [pscustomobject]@{ DismSources = @(Expand-UFPackage -Path $path -Destination $dest); MediaRoot = $null; PackagePath = $path }
        }
        default {
            # A folder: media root, a WinSxS folder, or an expanded update.
            foreach ($n in 'sources\install.wim', 'sources\install.esd') {
                $img = Join-Path $path $n
                if (Test-Path -LiteralPath $img) {
                    $m = Get-UFImageIndex -ImagePath $img -Build $Build -EditionId $EditionId -AllowSibling
                    if (-not $m) { throw ("The media at {0} is not build {1}. Use media of the same Windows build." -f $path, $Build) }
                    return [pscustomobject]@{ DismSources = @(ConvertTo-UFDismSource -Source ("{0}:{1}" -f $img, $m.Index)); MediaRoot = $path }
                }
            }
            return [pscustomobject]@{ DismSources = @($path); MediaRoot = $null }
        }
    }
}

function Mount-UFIso {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    $img = Get-DiskImage -ImagePath $Path -ErrorAction SilentlyContinue
    if (-not $img -or -not $img.Attached) {
        Write-UFLog -Level Info -Message ("Mounting {0}" -f $Path)
        $img = Mount-DiskImage -ImagePath $Path -PassThru -ErrorAction Stop
        if (-not $script:UFMountedIsos) { $script:UFMountedIsos = New-Object System.Collections.ArrayList }
        [void] $script:UFMountedIsos.Add($Path)
    }
    $vol = $img | Get-Volume -ErrorAction Stop | Select-Object -First 1
    if (-not $vol.DriveLetter) { throw "Mounted $Path but it has no drive letter." }
    ('{0}:\' -f $vol.DriveLetter)
}

function Get-UFRepairSources {
    <#
    .SYNOPSIS
    Builds the list of DISM repair sources for the damaged items: the admin's source, matching media, and the
    cumulative updates that shipped the damaged component versions (downloaded from the catalog).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Damage = @(),
        [string] $Source,
        [switch] $NoDownload,
        [Parameter(Mandatory)] [string] $WorkDir
    )
    $plat = Get-UFPlatform
    $support = Test-UFSupportedPlatform -Platform $plat
    $sources = New-Object System.Collections.ArrayList
    $packages = New-Object System.Collections.ArrayList
    $notes = New-Object System.Collections.ArrayList

    if ($Source) {
        $u = Resolve-UFUserSource -Source $Source -Build $plat.Build -EditionId $plat.EditionId -WorkDir $WorkDir
        foreach ($s in $u.DismSources) { [void] $sources.Add($s) }
        if ($u.PSObject.Properties['PackagePath'] -and $u.PackagePath) { [void] $packages.Add([pscustomobject]@{ Kb = $null; Path = $u.PackagePath }) }
    }
    foreach ($m in @(Find-UFMedia -Build $plat.Build -EditionId $plat.EditionId)) {
        $s = ConvertTo-UFDismSource -Source ("{0}:{1}" -f $m.ImagePath, $m.Index)
        if ($sources -notcontains $s) { [void] $sources.Add($s); [void] $notes.Add("Found matching media: $($m.ImagePath) index $($m.Index)") }
    }

    # Updates that shipped the damaged versions, plus the update that produced the current build.
    $versions = [ordered]@{}
    $rtm = $false
    foreach ($d in $Damage) {
        if ($null -eq $d.Build -or $null -eq $d.Ubr -or -not (Test-UFSameServicing -Build $plat.Build -Other $d.Build)) { continue }
        if ($d.Ubr -le 1 -and -not $d.Kb) { $rtm = $true; continue }
        $versions["$($d.Build).$($d.Ubr)"] = [pscustomobject]@{ Kb = $d.Kb; Mode = 'AtLeast' }
    }
    if ($rtm) { [void] $notes.Add('Some damaged files are from the original release, which no update carries; matching Windows media (-Source ISO) has them.') }
    if ($plat.Ubr -and -not $versions.Contains("$($plat.Build).$($plat.Ubr)")) { $versions["$($plat.Build).$($plat.Ubr)"] = [pscustomobject]@{ Kb = $null; Mode = 'AtMost' } }
    if ($NoDownload) {
        if ($versions.Count) { [void] $notes.Add('Downloads are off (-NoDownload); not fetching updates from the catalog.') }
    } else {
        $kbs = [ordered]@{}
        foreach ($v in $versions.Keys) {
            $kb = $versions[$v].Kb
            $parts = $v -split '\.'
            if (-not $kb) {
                try { $kb = Resolve-UFKbForBuild -Build ([int] $parts[0]) -Ubr ([int] $parts[1]) -Server:$support.IsServer -Mode $versions[$v].Mode } catch { [void] $notes.Add("Could not look up the update for build ${v}: $($_.Exception.Message)") }
            }
            if ($kb) { if (-not $kbs.Contains($kb)) { $kbs[$kb] = $v } } else { [void] $notes.Add("No published update found for build $v.") }
        }
        foreach ($kb in $kbs.Keys) {
            try {
                $dl = Save-UFCatalogUpdate -Kb $kb -Destination (Join-Path $WorkDir $kb) -Server:$support.IsServer -Architecture $plat.Architecture -DisplayVersion $plat.DisplayVersion
                [void] $notes.Add(("Downloaded {0}: {1}" -f $kb, $dl.Title))
                foreach ($f in $dl.Files) {
                    foreach ($exp in @(Expand-UFPackage -Path $f -Destination (Join-Path (Join-Path $WorkDir "$kb-expanded") ([IO.Path]::GetFileNameWithoutExtension($f))))) {
                        if ($sources -notcontains $exp) { [void] $sources.Add($exp) }
                    }
                }
                $lcu = Select-UFLcuFile -Files $dl.Files -Kb $kb
                if ($lcu) { [void] $packages.Add([pscustomobject]@{ Kb = $kb; Path = $lcu; Build = $kbs[$kb] }) }
            } catch {
                [void] $notes.Add(("Could not get {0} from the catalog: {1}" -f $kb, $_.Exception.Message))
            }
        }
    }
    [pscustomobject]@{ DismSources = @($sources); Packages = @($packages); Notes = @($notes) }
}

function Dismount-UFIsos {
    [CmdletBinding()]
    param()
    if (-not $script:UFMountedIsos) { return }
    foreach ($p in @($script:UFMountedIsos)) {
        try { Dismount-DiskImage -ImagePath $p -ErrorAction Stop | Out-Null; Write-UFLog -Level Debug -Message "Dismounted $p" } catch { Write-UFLog -Level Debug -Message "Dismount $p failed: $_" }
    }
    $script:UFMountedIsos.Clear()
}
