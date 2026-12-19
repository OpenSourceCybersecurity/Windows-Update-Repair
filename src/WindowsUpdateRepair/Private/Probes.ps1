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

function Get-UFPendingRenameCount {
    <#
    .SYNOPSIS
    How many files PendingFileRenameOperations moves or deletes. Entries are pairs (source, then destination,
    which is empty for a delete), and a trailing empty destination can be dropped when read. Pure.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [string[]] $Value)
    $v = @($Value)
    if (-not $v.Count) { return 0 }
    [int] [math]::Ceiling($v.Count / 2)
}

function Get-UFPendingReboot {
    [CmdletBinding()]
    param()
    $reasons = New-Object System.Collections.ArrayList
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { [void] $reasons.Add('Component Based Servicing: RebootPending') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending') { [void] $reasons.Add('Component Based Servicing: PackagesPending') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { [void] $reasons.Add('Windows Update: RebootRequired') }
    $pfro = Get-UFRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations'
    if ($pfro) { [void] $reasons.Add(('Pending file rename operations ({0} file(s))' -f (Get-UFPendingRenameCount -Value $pfro))) }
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
        TargetReleaseVersionOn   = Get-UFRegistryValue -Path $wu -Name 'TargetReleaseVersion'
        TargetProductVersion     = Get-UFRegistryValue -Path $wu -Name 'ProductVersion'
        RepairContentServerSource = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Servicing' -Name 'RepairContentServerSource'
        SusClientId              = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientId'
        PauseUpdatesExpiry       = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -Name 'PauseUpdatesExpiryTime'
    }
    $state.UsesWsus = ($state.UseWUServer -eq 1 -and [bool] $state.WUServer)
    $state.WsusBypassPending = [bool] (Test-UFWsusBypassPending)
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
    <#
    .SYNOPSIS
    Reads the machine-wide WinHTTP proxy from the registry, which reads the same in every Windows language
    (netsh output is translated). No value means direct access, the Windows default.
    #>
    [CmdletBinding()]
    param()
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
    $bin = Get-UFRegistryValue -Path $key -Name 'WinHttpSettings'
    if ($null -eq $bin) { return [pscustomobject]@{ Direct = $true; Server = $null; Bypass = $null; Raw = $null } }
    ConvertFrom-UFWinHttpSettings -Bytes ([byte[]] $bin)
}

function ConvertFrom-UFWinHttpSettings {
    <#
    .SYNOPSIS
    Decodes the WinHttpSettings registry blob: flags at offset 8 (1 direct, 3 proxy), then a length-prefixed
    proxy string at 12 and a length-prefixed bypass list after it. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [byte[]] $Bytes = @())
    $server = $null; $bypass = $null
    if ($Bytes.Length -ge 16) {
        $len = [BitConverter]::ToInt32($Bytes, 12)
        if ($len -gt 0 -and 16 + $len -le $Bytes.Length) {
            $server = [Text.Encoding]::ASCII.GetString($Bytes, 16, $len)
            $at = 16 + $len
            if ($at + 4 -le $Bytes.Length) {
                $blen = [BitConverter]::ToInt32($Bytes, $at)
                if ($blen -gt 0 -and $at + 4 + $blen -le $Bytes.Length) { $bypass = [Text.Encoding]::ASCII.GetString($Bytes, $at + 4, $blen) }
            }
        }
    }
    $direct = -not $server
    if ($Bytes.Length -ge 9 -and -not ($Bytes[8] -band 2)) { $direct = $true }
    if ($direct) { $server = $null; $bypass = $null }
    [pscustomobject]@{ Direct = [bool] $direct; Server = $server; Bypass = $bypass; Raw = $null }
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
    $damage = $null
    if (Test-Path -LiteralPath $cbs) {
        try {
            $lines = Read-UFFileTail -Path $cbs -MaxBytes 16MB
            $markers = Find-UFCbsCorruption -Lines $lines
            $damage = Get-UFCbsDamage -Lines $lines
        } catch { Write-UFLog -Level Debug -Message "CBS.log read failed: $_" }
    }
    [pscustomobject]@{ DismHealth = $dismState; DismExit = $dismExit; CbsMarkers = @($markers); Damage = $damage }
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
        # Summary counters such as "CSI Payload Corruption: 0" mean nothing was found.
        if ($l -match $patterns -and $l -notmatch ':\s*0\s*$') {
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
        if ($null -eq $enabled) {
            # reagentc output is translated on non-English Windows; ReAgent.xml is not.
            $xml = Join-Path $env:windir 'System32\Recovery\ReAgent.xml'
            if (Test-Path -LiteralPath $xml) { $enabled = ConvertFrom-UFReAgentXml -Text ([IO.File]::ReadAllText($xml)) }
        }
        [pscustomobject]@{ Available = $true; Enabled = $enabled; Location = $location }
    } catch {
        [pscustomobject]@{ Available = $false; Enabled = $null; Location = $null }
    }
}

function ConvertFrom-UFReAgentXml {
    <#
    .SYNOPSIS
    WinRE is enabled when ReAgent.xml points at a WinRE boot entry (a non-zero WinreBCD id). Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Text)
    if ($Text -match '(?i)<WinreBCD\s+id="\{([0-9a-f-]{36})\}"') { return ($Matches[1] -ne '00000000-0000-0000-0000-000000000000') }
    $null
}

function Get-UFFacts {
    <#
    .SYNOPSIS
    Runs every probe. A failing probe is recorded and the rest still run.
    #>
    [CmdletBinding()]
    param([switch] $SkipNetwork, [switch] $SkipDism, [int] $Days = 30)
    $facts = [ordered]@{ CollectedUtc = (Get-Date).ToUniversalTime().ToString('o'); ProbeErrors = @(); Platform = $null }
    try { $facts.Platform = Get-UFPlatform } catch { Write-UFLog -Level Debug -Message "Platform read failed: $_" }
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
        Packages   = { if ($SkipDism) { $null } else { @(Get-UFPackageState) } }
        Hosts      = { Get-UFHostsState }
        Tls        = { Get-UFTlsState }
        Tasks      = { @(Get-UFUpdateTaskState) }
        ServiceReg = { @(Get-UFServiceRegistryState) }
        BootPart   = { Get-UFBootPartitionState }
        Setup      = { Get-UFSetupState }
        Ifeo       = { @(Get-UFIfeoState) }
        Firewall   = { @(Get-UFFirewallBlockState) }
        Metered    = { Get-UFMeteredState }
        SecureBoot = { Get-UFSecureBootState }
        Upgrade    = { @(Get-UFUpgradeIndicators) }
        Memory     = { Get-UFMemoryState }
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

# ---------------------------------------------------------------- extra probes for common real-world causes

$script:UFUpdateHostPattern = '(?i)(^|\.)(windowsupdate\.com|windowsupdate\.microsoft\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com|dl\.delivery\.mp\.microsoft\.com|download\.microsoft\.com|ctldl\.windowsupdate\.com|catalog\.update\.microsoft\.com|wustat\.windows\.com|ntservicepack\.microsoft\.com|go\.microsoft\.com|msftconnecttest\.com|sls\.update\.microsoft\.com|fe2\.update\.microsoft\.com|fe3\.delivery\.mp\.microsoft\.com|tsfe\.trafficshaping\.dsp\.mp\.microsoft\.com)$'

$script:UFServiceRegistrySpec = @(
    @{ Name = 'wuauserv';         Group = 'netsvcs';        Dll = 'wuaueng.dll' }
    @{ Name = 'BITS';             Group = 'netsvcs';        Dll = 'qmgr.dll' }
    @{ Name = 'UsoSvc';           Group = 'netsvcs';        Dll = 'usosvc.dll' }
    @{ Name = 'CryptSvc';         Group = 'NetworkService'; Dll = 'cryptsvc.dll' }
    @{ Name = 'TrustedInstaller'; Group = $null;            Dll = $null; Exe = 'servicing\TrustedInstaller.exe' }
)

function ConvertFrom-UFHosts {
    <#
    .SYNOPSIS
    Finds active hosts-file entries that redirect Windows Update hosts. Pure, so it is unit-tested.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Lines = @())
    $hits = @()
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        $l = $Lines[$i]
        $body = ($l -split '#', 2)[0].Trim()
        if (-not $body) { continue }
        $parts = $body -split '\s+'
        if ($parts.Count -lt 2) { continue }
        foreach ($h in $parts[1..($parts.Count - 1)]) {
            if ($h -match $script:UFUpdateHostPattern) { $hits += [pscustomobject]@{ Line = $i + 1; Text = $l.Trim(); Host = $h; Address = $parts[0] }; break }
        }
    }
    $hits
}

function Get-UFHostsState {
    [CmdletBinding()]
    param()
    $path = Join-Path $env:windir 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $path)) { return [pscustomobject]@{ Path = $path; Entries = @() } }
    [pscustomobject]@{ Path = $path; Entries = @(ConvertFrom-UFHosts -Lines (Get-Content -LiteralPath $path -ErrorAction Stop)) }
}

function Get-UFTlsState {
    <#
    .SYNOPSIS
    Reads the SChannel and WinHTTP settings that can switch off TLS 1.2/1.3 for Windows Update.
    #>
    [CmdletBinding()]
    param()
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $state = [ordered]@{}
    foreach ($v in 'TLS 1.2', 'TLS 1.3') {
        $k = Join-Path $base "$v\Client"
        $state[$v] = [pscustomobject]@{
            Enabled = Get-UFRegistryValue -Path $k -Name 'Enabled'
            DisabledByDefault = Get-UFRegistryValue -Path $k -Name 'DisabledByDefault'
        }
    }
    $state.WinHttpDefaultSecureProtocols = Get-UFRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' -Name 'DefaultSecureProtocols'
    [pscustomobject]$state
}

function Get-UFUpdateTaskState {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue)) { return @() }
    @(foreach ($p in '\Microsoft\Windows\UpdateOrchestrator\', '\Microsoft\Windows\WindowsUpdate\', '\Microsoft\Windows\WaaSMedic\') {
            Get-ScheduledTask -TaskPath $p -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Path = $_.TaskPath; Name = $_.TaskName; State = [string] $_.State }
            }
        })
}

function Get-UFServiceRegistryState {
    [CmdletBinding()]
    param()
    foreach ($s in $script:UFServiceRegistrySpec) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        $image = Get-UFRegistryValue -Path $key -Name 'ImagePath'
        $dll = Get-UFRegistryValue -Path (Join-Path $key 'Parameters') -Name 'ServiceDll'
        $dllPath = if ($dll) { [Environment]::ExpandEnvironmentVariables($dll) } else { $null }
        [pscustomobject]@{
            Name = $s.Name; KeyExists = (Test-Path $key); ImagePath = $image; ServiceDll = $dll
            ServiceDllExists = if ($dllPath) { Test-Path -LiteralPath $dllPath } else { $null }
            ExpectedGroup = $s.Group; ExpectedDll = $s.Dll; ExpectedExe = $s.Exe
        }
    }
}

function Get-UFBootPartitionState {
    <#
    .SYNOPSIS
    Free space on the EFI system partition (or MBR System Reserved). Too little causes 0x800F0922.
    #>
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Get-Partition -ErrorAction SilentlyContinue)) { return $null }
    $esp = Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or ($_.IsActive -and $_.IsSystem) } | Select-Object -First 1
    if (-not $esp) { return $null }
    $vol = $esp | Get-Volume -ErrorAction SilentlyContinue
    if (-not $vol) { return $null }
    [pscustomobject]@{ Kind = if ($esp.GptType) { 'EFI' } else { 'System Reserved' }; SizeBytes = [int64] $vol.Size; FreeBytes = [int64] $vol.SizeRemaining }
}

# setuperr.log lines that show up on every healthy install or upgrade and mean nothing for update failures.
$script:UFSetupBenign = '(?i)winre|reagent|SPRemoveUpgradeRegTree'

function ConvertFrom-UFSetupLog {
    <#
    .SYNOPSIS
    Pulls error codes (including 0xC1900101-0x4000D style extended codes) from Windows Setup logs. Pure.
    .PARAMETER Strict
    Only count setup result codes (0xC19xxxxx and extended pairs). Used for C:\Windows\Panther, which also holds
    the logs of a successful installation, full of harmless errors with ordinary Win32 codes.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]] $Lines = @(), [switch] $Strict)
    $codes = @{}
    $samples = @()
    foreach ($l in $Lines) {
        if ($l -match $script:UFSetupBenign) { continue }
        if ($l -match '(0x[0-9A-Fa-f]{8})\s*-\s*(0x[0-9A-Fa-f]{4,8})') {
            $k = ('{0} - 0x{1}' -f (ConvertTo-UFErrorCode -Code $Matches[1]), $Matches[2].Substring(2).ToUpperInvariant())
            $codes[$k] = 1 + [int] $codes[$k]
        } elseif ($l -match '(?i)\b(error|fail)' -and $l -match '(0x[Cc]19[0-9A-Fa-f]{5})') {
            $k = ConvertTo-UFErrorCode -Code $Matches[1]
            $codes[$k] = 1 + [int] $codes[$k]
        } elseif (-not $Strict -and $l -match '(?i)\b(error|fail)' -and $l -match '(0x8007[0-9A-Fa-f]{4}|0x800[Ff][0-9A-Fa-f]{4})') {
            $k = ConvertTo-UFErrorCode -Code $Matches[1]
            $codes[$k] = 1 + [int] $codes[$k]
        }
        if ($l -match '(?i)\berror\b' -and $samples.Count -lt 5) { $samples += $l.Trim() }
    }
    if (-not $codes.Count) { $samples = @() }
    [pscustomobject]@{ Codes = $codes; Samples = $samples }
}

function Get-UFSetupState {
    [CmdletBinding()]
    param()
    # $WINDOWS.~BT only exists around an upgrade attempt; Windows\Panther also keeps the logs of the original
    # installation, so only setup result codes count there.
    $logs = @(
        @{ Path = (Join-Path $env:SystemDrive '$WINDOWS.~BT\Sources\Panther\setuperr.log'); Strict = $false }
        @{ Path = (Join-Path $env:SystemDrive '$WINDOWS.~BT\Sources\Rollback\setuperr.log'); Strict = $false }
        @{ Path = (Join-Path $env:windir 'Panther\setuperr.log'); Strict = $true }
        @{ Path = (Join-Path $env:windir 'Panther\NewOs\Panther\setuperr.log'); Strict = $true }
    ) | Where-Object { (Test-Path -LiteralPath $_.Path) -and (Get-Item -LiteralPath $_.Path).LastWriteTime -gt (Get-Date).AddDays(-30) }
    if (-not $logs) { return $null }
    $codes = @{}; $samples = @()
    foreach ($l in $logs) {
        $parsed = ConvertFrom-UFSetupLog -Lines @(Get-Content -LiteralPath $l.Path -Tail 400 -ErrorAction SilentlyContinue) -Strict:$l.Strict
        foreach ($k in $parsed.Codes.Keys) { $codes[$k] = [int] $codes[$k] + $parsed.Codes[$k] }
        $samples += @($parsed.Samples)
    }
    [pscustomobject]@{ Logs = @($logs | ForEach-Object { $_.Path }); Codes = $codes; Samples = @($samples | Select-Object -First 5) }
}
