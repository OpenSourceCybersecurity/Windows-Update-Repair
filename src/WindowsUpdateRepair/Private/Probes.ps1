# Probes collect raw facts from the machine. They only read; nothing here changes the system.
# Each probe returns plain data so the analyzers (Analyzers.ps1) can be tested without Windows.

$script:UFServiceSpec = @(
    # Name, display, expected start mode(s), whether the tool may change its start mode.
    @{ Name = 'wuauserv';        Display = 'Windows Update';                         Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $true;  Managed = $true }
    @{ Name = 'BITS';            Display = 'Background Intelligent Transfer Service'; Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $true;  Managed = $true }
    @{ Name = 'CryptSvc';        Display = 'Cryptographic Services';                  Expected = @('Auto');           Default = 'Auto';   Required = $true;  Managed = $true }
    @{ Name = 'TrustedInstaller';Display = 'Windows Modules Installer';               Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $true;  Managed = $true }
    @{ Name = 'msiserver';       Display = 'Windows Installer';                       Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $true;  Managed = $true }
    @{ Name = 'UsoSvc';          Display = 'Update Orchestrator Service';             Expected = @('Manual', 'Auto'); Default = 'Auto';   Required = $false; Managed = $true }
    @{ Name = 'DoSvc';           Display = 'Delivery Optimization';                   Expected = @('Manual', 'Auto'); Default = 'Auto';   Required = $false; Managed = $true }
    @{ Name = 'WaaSMedicSvc';    Display = 'Windows Update Medic Service';            Expected = @('Manual', 'Auto'); Default = 'Manual'; Required = $false; Managed = $false }
    @{ Name = 'EventLog';        Display = 'Windows Event Log';                       Expected = @('Auto');           Default = 'Auto';   Required = $true;  Managed = $false }
    @{ Name = 'RpcSs';           Display = 'Remote Procedure Call (RPC)';             Expected = @('Auto');           Default = 'Auto';   Required = $true;  Managed = $false }
)

$script:UFEndpoints = @(
    @{ Host = 'sls.update.microsoft.com';            Port = 443; Purpose = 'Service locator' }
    @{ Host = 'fe2.update.microsoft.com';            Port = 443; Purpose = 'Update metadata' }
    @{ Host = 'download.windowsupdate.com';          Port = 443; Purpose = 'Update downloads' }
    @{ Host = 'tlu.dl.delivery.mp.microsoft.com';    Port = 443; Purpose = 'Delivery Optimization downloads' }
    @{ Host = 'ctldl.windowsupdate.com';             Port = 443; Purpose = 'Root certificate updates' }
)

function Get-UFOsInfo {
    [CmdletBinding()]
    param()
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = $null
    try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { Write-Verbose "Win32_OperatingSystem: $_" }
    $lastBoot = $null
    if ($os) { $lastBoot = $os.LastBootUpTime }
    [pscustomobject]@{
        ComputerName   = $env:COMPUTERNAME
        Caption        = if ($os) { $os.Caption } else { Get-UFRegistryValue -Path $cv -Name 'ProductName' }
        Version        = if ($os) { $os.Version } else { $null }
        Build          = Get-UFRegistryValue -Path $cv -Name 'CurrentBuildNumber'
        Ubr            = Get-UFRegistryValue -Path $cv -Name 'UBR'
        DisplayVersion = Get-UFRegistryValue -Path $cv -Name 'DisplayVersion'
        EditionId      = Get-UFRegistryValue -Path $cv -Name 'EditionID'
        InstallType    = Get-UFRegistryValue -Path $cv -Name 'InstallationType'
        LastBoot       = $lastBoot
        UptimeDays     = if ($lastBoot) { [math]::Round(((Get-Date) - $lastBoot).TotalDays, 1) } else { $null }
        IsAdmin        = Test-UFIsAdmin
        PSVersion      = $PSVersionTable.PSVersion.ToString()
    }
}

function Get-UFServiceState {
    [CmdletBinding()]
    param()
    foreach ($spec in $script:UFServiceSpec) {
        $svc = $null
        try { $svc = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $spec.Name) -ErrorAction Stop } catch { Write-Verbose "Win32_Service $($spec.Name): $_" }
        $delayed = Get-UFRegistryValue -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}" -f $spec.Name) -Name 'DelayedAutostart'
        [pscustomobject]@{
            Name      = $spec.Name
            Display   = $spec.Display
            Exists    = [bool] $svc
            StartMode = if ($svc) { $svc.StartMode } else { $null }
            State     = if ($svc) { $svc.State } else { $null }
            Delayed   = ($delayed -eq 1)
            Expected  = $spec.Expected
            Default   = $spec.Default
            Required  = $spec.Required
            Managed   = $spec.Managed
        }
    }
}

function Get-UFPendingReboot {
    [CmdletBinding()]
    param()
    $reasons = New-Object System.Collections.ArrayList
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { [void] $reasons.Add('Component Based Servicing: RebootPending') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending') { [void] $reasons.Add('Component Based Servicing: PackagesPending') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { [void] $reasons.Add('Windows Update: RebootRequired') }
    $pfro = Get-UFRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations'
    if ($pfro) { [void] $reasons.Add(('Pending file rename operations ({0} entries)' -f (@($pfro | Where-Object { $_ }).Count / 2))) }
    $pendingXml = Join-Path $env:windir 'WinSxS\pending.xml'
    $pendingXmlExists = Test-Path -LiteralPath $pendingXml
    if ($pendingXmlExists) { [void] $reasons.Add('WinSxS\pending.xml exists (servicing operations queued for next boot)') }
    [pscustomobject]@{
        Pending          = ($reasons.Count -gt 0)
        Reasons          = @($reasons)
        PendingXmlExists = $pendingXmlExists
    }
}

function Get-UFDiskState {
    [CmdletBinding()]
    param()
    $drive = $env:SystemDrive
    $free = $null; $size = $null
    try {
        $d = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $drive) -ErrorAction Stop
        $free = [int64] $d.FreeSpace; $size = [int64] $d.Size
    } catch { Write-Verbose "Win32_LogicalDisk: $_" }
    $sd = Join-Path $env:windir 'SoftwareDistribution'
    $sdSize = $null; $dlSize = $null; $dsSize = $null
    if (Test-Path -LiteralPath $sd) {
        $sdSize = Get-UFFolderSize -Path $sd
        $dlSize = Get-UFFolderSize -Path (Join-Path $sd 'Download')
        $edb = Join-Path $sd 'DataStore\DataStore.edb'
        if (Test-Path -LiteralPath $edb) { $dsSize = (Get-Item -LiteralPath $edb).Length }
    }
    [pscustomobject]@{
        Drive                = $drive
        FreeBytes            = $free
        SizeBytes            = $size
        SoftwareDistribution = $sdSize
        DownloadCache        = $dlSize
        DataStoreBytes       = $dsSize
    }
}

function Get-UFFolderSize {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    $sum = 0
    Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object { $sum += $_.Length }
    return [int64] $sum
}

function Get-UFUpdateHistory {
    <#
    .SYNOPSIS
    Reads Windows Update Agent install history through the COM API, which gives the exact HRESULT for each failure.
    #>
    [CmdletBinding()]
    param([int] $Max = 60)
    $items = New-Object System.Collections.ArrayList
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            $take = [math]::Min($count, $Max)
            foreach ($h in $searcher.QueryHistory(0, $take)) {
                $result = switch ([int] $h.ResultCode) { 0 { 'NotStarted' } 1 { 'InProgress' } 2 { 'Succeeded' } 3 { 'SucceededWithErrors' } 4 { 'Failed' } 5 { 'Aborted' } default { 'Unknown' } }
                $op = switch ([int] $h.Operation) { 1 { 'Install' } 2 { 'Uninstall' } 3 { 'Other' } default { 'Unknown' } }
                [void] $items.Add([pscustomobject]@{
                        Date      = $h.Date
                        Title     = $h.Title
                        Operation = $op
                        Result    = $result
                        HResult   = ConvertTo-UFHex -Value $h.HResult
                        Kb        = if ($h.Title -match '(KB\d{6,8})') { $Matches[1] } else { $null }
                    })
            }
        }
    } catch {
        Write-UFLog -Level Debug -Message "Update history unavailable: $_"
        return [pscustomobject]@{ Available = $false; Error = "$_"; Items = @() }
    }
    [pscustomobject]@{ Available = $true; Error = $null; Items = @($items) }
}

function Get-UFUpdateEvents {
    <#
    .SYNOPSIS
    Pulls Windows Update client failure events and extracts their error codes.
    #>
    [CmdletBinding()]
    param([int] $Days = 30)
    $since = (Get-Date).AddDays(-$Days)
    $events = New-Object System.Collections.ArrayList
    $queries = @(
        @{ LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = @(20, 25, 31); StartTime = $since }
        @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = @(20); StartTime = $since }
        @{ LogName = 'Setup'; Id = @(3, 4); StartTime = $since }
    )
    foreach ($q in $queries) {
        try {
            Get-WinEvent -FilterHashtable $q -MaxEvents 100 -ErrorAction Stop | ForEach-Object {
                $code = $null
                if ($_.Message -match '0x[0-9a-fA-F]{8}') { $code = ConvertTo-UFErrorCode -Code $Matches[0] }
                # Setup log event 3 is success; keep only those with an error code.
                if ($q.LogName -eq 'Setup' -and -not $code) { return }
                [void] $events.Add([pscustomobject]@{
                        Time    = $_.TimeCreated
                        Log     = $q.LogName
                        EventId = $_.Id
                        Code    = $code
                        Message = (($_.Message -split "`r?`n")[0])
                    })
            }
        } catch {
            Write-UFLog -Level Debug -Message ("No events from {0}: {1}" -f $q.LogName, $_.Exception.Message)
        }
    }
    @($events | Sort-Object Time -Descending)
}

function Get-UFPolicyState {
    [CmdletBinding()]
    param()
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $au = Join-Path $wu 'AU'
    $state = [ordered]@{
        PolicyKeyExists          = Test-Path $wu
        WUServer                 = Get-UFRegistryValue -Path $wu -Name 'WUServer'
        WUStatusServer           = Get-UFRegistryValue -Path $wu -Name 'WUStatusServer'
        UseWUServer              = Get-UFRegistryValue -Path $au -Name 'UseWUServer'
        NoAutoUpdate             = Get-UFRegistryValue -Path $au -Name 'NoAutoUpdate'
        AUOptions                = Get-UFRegistryValue -Path $au -Name 'AUOptions'
        DisableWUAccess          = Get-UFRegistryValue -Path $wu -Name 'DisableWindowsUpdateAccess'
        DoNotConnectToWU         = Get-UFRegistryValue -Path $wu -Name 'DoNotConnectToWindowsUpdateInternetLocations'
        SetDisableUXWUAccess     = Get-UFRegistryValue -Path $wu -Name 'SetDisableUXWUAccess'
        DeferQualityUpdatesDays  = Get-UFRegistryValue -Path $wu -Name 'DeferQualityUpdatesPeriodInDays'
        DeferFeatureUpdatesDays  = Get-UFRegistryValue -Path $wu -Name 'DeferFeatureUpdatesPeriodInDays'
        TargetReleaseVersion     = Get-UFRegistryValue -Path $wu -Name 'TargetReleaseVersionInfo'
        RepairContentServerSource = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Servicing' -Name 'RepairContentServerSource'
        SusClientId              = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientId'
        PauseUpdatesExpiry       = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -Name 'PauseUpdatesExpiryTime'
    }
    $state.UsesWsus = ($state.UseWUServer -eq 1 -and [bool] $state.WUServer)
    [pscustomobject]$state
}

function Test-UFTcp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $HostName,
        [Parameter(Mandatory)] [int] $Port,
        [int] $TimeoutMs = 4000
    )
    $result = [ordered]@{ Host = $HostName; Port = $Port; Dns = $false; Addresses = @(); Tcp = $false; Error = $null }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($HostName)
        $result.Dns = $true
        $result.Addresses = @($addrs | ForEach-Object { $_.IPAddressToString } | Select-Object -First 3)
    } catch {
        $result.Error = 'DNS: ' + $_.Exception.InnerException.Message
        if (-not $result.Error -or $result.Error -eq 'DNS: ') { $result.Error = 'DNS: ' + $_.Exception.Message }
        return [pscustomobject]$result
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $client.Connected) {
            $client.EndConnect($iar)
            $result.Tcp = $true
        } else {
            $result.Error = 'TCP: timed out'
        }
    } catch {
        $result.Error = 'TCP: ' + $_.Exception.Message
    } finally {
        $client.Close()
    }
    [pscustomobject]$result
}

function Get-UFWinHttpProxy {
    [CmdletBinding()]
    param()
    $r = Invoke-UFNative -FilePath 'netsh.exe' -ArgumentList @('winhttp', 'show', 'proxy') -TimeoutSec 30
    ConvertFrom-UFWinHttpProxy -Text $r.Output
}

function ConvertFrom-UFWinHttpProxy {
    <#
    .SYNOPSIS
    Parses "netsh winhttp show proxy" output. English output is parsed fully; other languages fall back to Direct detection.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Text)
    $server = $null; $bypass = $null
    if ($Text -match '(?im)^\s*Proxy Server\(s\)\s*:\s*(.+?)\s*$') { $server = $Matches[1] }
    if ($Text -match '(?im)^\s*Bypass List\s*:\s*(.+?)\s*$') { $bypass = $Matches[1] }
    $direct = ($Text -match '(?i)Direct access \(no proxy server\)') -or (-not $server)
    if ($direct) { $server = $null; $bypass = $null }
    [pscustomobject]@{ Direct = [bool] $direct; Server = $server; Bypass = $bypass; Raw = $Text }
}

function Get-UFNetworkState {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)
    $targets = @()
    if ($Policy.UsesWsus) {
        try {
            $u = [Uri] $Policy.WUServer
            $targets += @{ Host = $u.Host; Port = $u.Port; Purpose = 'WSUS server' }
        } catch {
            Write-UFLog -Level Debug -Message "WUServer is not a valid URL: $($Policy.WUServer)"
        }
    }
    if (-not $Policy.UsesWsus -or -not $Policy.DoNotConnectToWU) { $targets += $script:UFEndpoints }
    $results = foreach ($t in $targets) {
        $r = Test-UFTcp -HostName $t.Host -Port $t.Port
        $r | Add-Member -NotePropertyName Purpose -NotePropertyValue $t.Purpose -PassThru
    }
    $proxy = $null
    try { $proxy = Get-UFWinHttpProxy } catch { Write-UFLog -Level Debug -Message "WinHTTP proxy read failed: $_" }
    [pscustomobject]@{ Endpoints = @($results); WinHttpProxy = $proxy }
}

function Get-UFTimeState {
    <#
    .SYNOPSIS
    Compares the local clock with the Date header of a plain-HTTP Microsoft endpoint. HTTP so a skewed clock can't break the check itself.
    #>
    [CmdletBinding()]
    param()
    $skew = $null; $source = 'http://www.msftconnecttest.com/connecttest.txt'; $err = $null
    try {
        $req = [System.Net.WebRequest]::Create($source)
        $req.Method = 'HEAD'
        $req.Timeout = 5000
        $resp = $req.GetResponse()
        $dateHeader = $resp.Headers['Date']
        $resp.Close()
        if ($dateHeader) {
            $remote = [DateTime]::Parse($dateHeader, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
            $skew = [math]::Round(((Get-Date).ToUniversalTime() - $remote).TotalSeconds, 0)
        }
    } catch { $err = $_.Exception.Message }
    $w32 = $null
    try { $w32 = (Invoke-UFNative -FilePath 'w32tm.exe' -ArgumentList @('/query', '/source') -TimeoutSec 15).Output.Trim() } catch { Write-Verbose "w32tm: $_" }
    [pscustomobject]@{ SkewSeconds = $skew; Reference = $source; TimeSource = $w32; Error = $err }
}

function Get-UFComponentStoreState {
    <#
    .SYNOPSIS
    Runs DISM /CheckHealth (fast, reads the corruption flag) and scans the tail of CBS.log for corruption markers.
    #>
    [CmdletBinding()]
    param([switch] $SkipDism)
    $dismState = 'NotChecked'; $dismExit = $null
    if (-not $SkipDism) {
        $r = Invoke-UFNative -FilePath 'dism.exe' -ArgumentList @('/Online', '/Cleanup-Image', '/CheckHealth', '/English') -TimeoutSec 600
        $dismExit = $r.ExitHex
        $dismState = ConvertFrom-UFDismHealth -Text $r.Output -ExitCode $r.ExitCode
    }
    $cbs = Join-Path $env:windir 'Logs\CBS\CBS.log'
    $markers = @()
    if (Test-Path -LiteralPath $cbs) {
        try {
            $markers = Find-UFCbsCorruption -Lines (Read-UFFileTail -Path $cbs -MaxBytes 8MB)
        } catch { Write-UFLog -Level Debug -Message "CBS.log read failed: $_" }
    }
    [pscustomobject]@{ DismHealth = $dismState; DismExit = $dismExit; CbsMarkers = @($markers) }
}

function ConvertFrom-UFDismHealth {
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Text, [int] $ExitCode = 0)
    if ($Text -match '(?i)No component store corruption detected') { return 'Healthy' }
    if ($Text -match '(?i)component store is repairable') { return 'Repairable' }
    if ($Text -match '(?i)component store cannot be repaired|not repairable') { return 'NotRepairable' }
    if ($ExitCode -ne 0) { return 'Error' }
    return 'Unknown'
}

function Read-UFFileTail {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path, [int64] $MaxBytes = 8MB)
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $start = [math]::Max(0, $fs.Length - $MaxBytes)
        [void] $fs.Seek($start, [System.IO.SeekOrigin]::Begin)
        $sr = New-Object System.IO.StreamReader($fs)
        $text = $sr.ReadToEnd()
        return ($text -split "`r?`n")
    } finally {
        $fs.Dispose()
    }
}

function Find-UFCbsCorruption {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Lines = @())
    $patterns = 'CSI Payload Corrupt|Corruption detected|ERROR_SXS_COMPONENT_STORE_CORRUPT|STATUS_SXS_COMPONENT_STORE_CORRUPT|Repair failed: Missing replacement|Checker: .* corrupt|CBS_E_SOURCE_MISSING|0x800f081f'
    $seen = @{}
    $out = New-Object System.Collections.ArrayList
    foreach ($l in $Lines) {
        if ($l -match $patterns) {
            $key = ($l -replace '^\S+\s+\S+\s*', '').Trim()
            if ($key.Length -gt 220) { $key = $key.Substring(0, 220) }
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                [void] $out.Add($key)
                if ($out.Count -ge 15) { break }
            }
        }
    }
    @($out)
}

function Get-UFSecurityProducts {
    [CmdletBinding()]
    param()
    try {
        @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop |
                ForEach-Object { $_.displayName } | Where-Object { $_ })
    } catch {
        @() # Server SKUs have no SecurityCenter2.
    }
}

function Get-UFRecoveryState {
    <#
    .SYNOPSIS
    Reads WinRE status; relevant to 0x80070643 on WinRE updates.
    #>
    [CmdletBinding()]
    param()
    try {
        $r = Invoke-UFNative -FilePath 'reagentc.exe' -ArgumentList @('/info') -TimeoutSec 60
        $enabled = $null
        if ($r.Output -match '(?im)Windows RE status:\s*(\w+)') { $enabled = ($Matches[1] -match '(?i)enabled') }
        $location = $null
        if ($r.Output -match '(?im)Windows RE location:\s*(\S.*)$') { $location = $Matches[1].Trim() }
        [pscustomobject]@{ Available = $true; Enabled = $enabled; Location = $location }
    } catch {
        [pscustomobject]@{ Available = $false; Enabled = $null; Location = $null }
    }
}

function Get-UFFacts {
    <#
    .SYNOPSIS
    Runs every probe. A failing probe is recorded and the rest still run.
    #>
    [CmdletBinding()]
    param([switch] $SkipNetwork, [switch] $SkipDism, [int] $Days = 30)
    $facts = [ordered]@{ CollectedUtc = (Get-Date).ToUniversalTime().ToString('o'); ProbeErrors = @() }
    $steps = [ordered]@{
        Os         = { Get-UFOsInfo }
        Services   = { @(Get-UFServiceState) }
        Reboot     = { Get-UFPendingReboot }
        Disk       = { Get-UFDiskState }
        History    = { Get-UFUpdateHistory }
        Events     = { @(Get-UFUpdateEvents -Days $Days) }
        Policy     = { Get-UFPolicyState }
        Time       = { if ($SkipNetwork) { $null } else { Get-UFTimeState } }
        Store      = { Get-UFComponentStoreState -SkipDism:$SkipDism }
        Security   = { @(Get-UFSecurityProducts) }
        Recovery   = { Get-UFRecoveryState }
    }
    foreach ($name in $steps.Keys) {
        Write-UFLog -Level Step -Message ("Checking {0}" -f $name.ToLowerInvariant())
        try {
            $facts[$name] = & $steps[$name]
        } catch {
            $facts[$name] = $null
            $facts.ProbeErrors += ("{0}: {1}" -f $name, $_.Exception.Message)
            Write-UFLog -Level Warn -Message ("Could not check {0}: {1}" -f $name, $_.Exception.Message)
        }
    }
    if (-not $SkipNetwork -and $facts.Policy) {
        Write-UFLog -Level Step -Message 'Checking network reachability of update servers'
        try { $facts.Network = Get-UFNetworkState -Policy $facts.Policy } catch {
            $facts.ProbeErrors += "Network: $($_.Exception.Message)"
        }
    }
    [pscustomobject]$facts
}
