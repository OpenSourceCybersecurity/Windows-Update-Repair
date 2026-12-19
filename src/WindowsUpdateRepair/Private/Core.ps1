# Core helpers: logging, run state, findings, native command runner, registry access.
# Everything here works on Windows PowerShell 5.1 and PowerShell 7+.

$script:UFState = [ordered]@{
    RunId     = $null
    RunDir    = $null
    LogFile   = $null
    Manifest  = $null
    Quiet     = $false
}

function Get-UFDataRoot {
    [CmdletBinding()]
    param()
    $base = $env:ProgramData
    if (-not $base) { $base = [System.IO.Path]::GetTempPath() }
    Join-Path $base 'WindowsUpdateRepair'
}

function Initialize-UFRun {
    <#
    .SYNOPSIS
    Creates the folder for this run (logs, backups, undo manifest, reports).
    #>
    [CmdletBinding()]
    param(
        [string] $Root = (Get-UFDataRoot)
    )
    $runId = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $runDir = Join-Path (Join-Path $Root 'runs') $runId
    $suffix = 1
    while (Test-Path -LiteralPath $runDir) {
        $runDir = Join-Path (Join-Path $Root 'runs') ("{0}-{1}" -f $runId, $suffix)
        $suffix++
    }
    New-Item -ItemType Directory -Path $runDir -Force | Out-Null
    $script:UFState.RunId = Split-Path -Leaf $runDir
    $script:UFState.RunDir = $runDir
    $script:UFState.LogFile = Join-Path $runDir 'windowsupdaterepair.log'
    $script:UFState.Manifest = [ordered]@{
        Tool         = 'OS Windows Update Repair'
        Version      = $script:UFVersion
        RunId        = $script:UFState.RunId
        ComputerName = $env:COMPUTERNAME
        StartedUtc   = (Get-Date).ToUniversalTime().ToString('o')
        Changes      = New-Object System.Collections.ArrayList
    }
    Save-UFManifest
    Write-UFLog -Level Info -Message ("Run {0} started. Run folder: {1}" -f $script:UFState.RunId, $runDir)
    return $runDir
}

function Write-UFLog {
    [CmdletBinding()]
    param(
        [ValidateSet('Debug', 'Info', 'Ok', 'Warn', 'Error', 'Step')]
        [string] $Level = 'Info',
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Message
    )
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "{0} [{1}] {2}" -f $stamp, $Level.ToUpperInvariant().PadRight(5), $Message
    if ($script:UFState.LogFile) {
        try { Add-Content -LiteralPath $script:UFState.LogFile -Value $line -Encoding UTF8 } catch { Write-Verbose "Log write failed: $_" }
    }
    if ($Level -eq 'Debug') { Write-Verbose $Message; return }
    if ($script:UFState.Quiet) { return }
    $color = switch ($Level) {
        'Ok' { 'Green' } 'Warn' { 'Yellow' } 'Error' { 'Red' } 'Step' { 'Cyan' } default { 'Gray' }
    }
    $prefix = switch ($Level) {
        'Ok' { '[ OK ]' } 'Warn' { '[WARN]' } 'Error' { '[FAIL]' } 'Step' { '[ >> ]' } default { '[ .. ]' }
    }
    Write-Host ("{0} {1}" -f $prefix, $Message) -ForegroundColor $color
}

function Save-UFManifest {
    [CmdletBinding()]
    param()
    if (-not $script:UFState.RunDir -or -not $script:UFState.Manifest) { return }
    $path = Join-Path $script:UFState.RunDir 'undo-manifest.json'
    $script:UFState.Manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
}

function Add-UFChange {
    <#
    .SYNOPSIS
    Records a change in the undo manifest straight away, so a crash mid-repair still leaves a usable undo trail.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Type,
        [Parameter(Mandatory)] [string] $RepairId,
        [Parameter(Mandatory)] [hashtable] $Data
    )
    $entry = [ordered]@{
        Type     = $Type
        RepairId = $RepairId
        AtUtc    = (Get-Date).ToUniversalTime().ToString('o')
    }
    foreach ($k in $Data.Keys) { $entry[$k] = $Data[$k] }
    if ($script:UFState.Manifest) {
        [void] $script:UFState.Manifest.Changes.Add($entry)
        Save-UFManifest
    }
}

function New-UFFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [ValidateSet('Critical', 'Warning', 'Info', 'OK')] [string] $Severity,
        [Parameter(Mandatory)] [string] $Category,
        [Parameter(Mandatory)] [string] $Title,
        [string] $Detail = '',
        [object[]] $Evidence = @(),
        [string[]] $Recommends = @(),
        [string[]] $Advice = @(),
        [string] $Reference = ''
    )
    [pscustomobject]@{
        PSTypeName = 'UpdateFixer.Finding'
        Id         = $Id
        Severity   = $Severity
        Category   = $Category
        Title      = $Title
        Detail     = $Detail
        Evidence   = @($Evidence)
        Recommends = @($Recommends)
        Advice     = @($Advice)
        Reference  = $Reference
    }
}

function Test-UFIsWindows {
    [CmdletBinding()]
    param()
    if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
    return [bool] $IsWindows
}

function Test-UFIsAdmin {
    [CmdletBinding()]
    param()
    if (-not (Test-UFIsWindows)) { return $false }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-UFNative {
    <#
    .SYNOPSIS
    Runs a native program, captures its output and exit code, and enforces a timeout.
    .NOTES
    sfc.exe writes UTF-16 to a redirected stdout; pass -Encoding Unicode for it. Null characters are stripped either way.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $FilePath,
        [string[]] $ArgumentList = @(),
        [int] $TimeoutSec = 600,
        [ValidateSet('Default', 'Unicode', 'UTF8', 'OEM')] [string] $Encoding = 'OEM'
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = ($ArgumentList | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    switch ($Encoding) {
        'Unicode' { $psi.StandardOutputEncoding = [System.Text.Encoding]::Unicode }
        'UTF8' { $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8 }
        'OEM' {
            try { $psi.StandardOutputEncoding = [System.Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage) } catch { Write-Verbose 'OEM code page unavailable; using default.' }
        }
    }
    Write-UFLog -Level Debug -Message ("Running: {0} {1}" -f $FilePath, $psi.Arguments)
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $started = Get-Date
    [void] $proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $timedOut = -not $proc.WaitForExit($TimeoutSec * 1000)
    if ($timedOut) {
        try { $proc.Kill() } catch { Write-Verbose "Kill failed: $_" }
        [void] $proc.WaitForExit(5000)
    }
    $stdout = ''
    $stderr = ''
    try { $stdout = $outTask.Result } catch { Write-Verbose "stdout read failed: $_" }
    try { $stderr = $errTask.Result } catch { Write-Verbose "stderr read failed: $_" }
    $stdout = ($stdout -replace "`0", '')
    $stderr = ($stderr -replace "`0", '')
    $exit = -1
    if (-not $timedOut) { $exit = $proc.ExitCode }
    [pscustomobject]@{
        FilePath = $FilePath
        Arguments = $psi.Arguments
        ExitCode = $exit
        ExitHex  = ConvertTo-UFHex -Value $exit
        TimedOut = $timedOut
        Output   = $stdout
        Error    = $stderr
        Seconds  = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
    }
}

function ConvertTo-UFHex {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Value)
    if ($null -eq $Value) { return $null }
    try {
        $n = [int64] $Value
        if ($n -lt 0) { $n = $n + 4294967296 }
        return ('0x{0:X8}' -f $n)
    } catch {
        return [string] $Value
    }
}

function ConvertTo-UFErrorCode {
    <#
    .SYNOPSIS
    Normalises an error code given as hex text, signed or unsigned decimal, or an HRESULT integer to 0xXXXXXXXX.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Code)
    $c = $Code.Trim()
    if (-not $c) { return $null }
    $hasPrefix = $c -match '^0[xX]'
    $hasHexLetter = $c -match '[a-fA-F]'
    if ($c -match '^(?:0[xX])?([0-9a-fA-F]{1,8})$') {
        $digits = $Matches[1]
        if ($hasPrefix -or $hasHexLetter -or $c.Length -eq 8) {
            return ('0x{0}' -f $digits.PadLeft(8, '0').ToUpperInvariant())
        }
    }
    if ($c -match '^-?\d+$') {
        return ConvertTo-UFHex -Value ([int64] $c)
    }
    return $null
}

function Get-UFRegistryValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Name
    )
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Format-UFBytes {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Bytes)
    if ($null -eq $Bytes) { return 'unknown' }
    $b = [double] $Bytes
    if ($b -ge 1GB) { return ('{0:N1} GB' -f ($b / 1GB)) }
    if ($b -ge 1MB) { return ('{0:N1} MB' -f ($b / 1MB)) }
    if ($b -ge 1KB) { return ('{0:N0} KB' -f ($b / 1KB)) }
    return ('{0} bytes' -f [int64] $b)
}
