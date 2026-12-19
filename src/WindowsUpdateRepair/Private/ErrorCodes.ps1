# Known Windows Update, servicing (CBS/DISM), BITS, network and setup error codes.
# Each entry maps a code to its symbolic name, what it usually means on a real machine, and the repairs that address it.
# Repairs are ids from the repair catalog (see Repairs.ps1). Advice is for steps the tool won't do on its own.
#
# Sources: Microsoft "Windows Update error codes by component", "Windows Update common errors and mitigation",
# winerror.h, and wuerror.h. Causes reflect what fixes these in the field; they are likely causes, not certainties.

$script:UFRefErrors = 'https://learn.microsoft.com/windows/deployment/update/windows-update-error-reference'
$script:UFRefCommon = 'https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors'
$script:UFRefDism = 'https://learn.microsoft.com/windows-hardware/manufacture/desktop/repair-a-windows-image'
$script:UFRefSetup = 'https://learn.microsoft.com/troubleshoot/windows-client/setup-upgrade-and-drivers/windows-10-upgrade-resolution-procedures'

$script:UFErrorCodes = @{
    # ---- Win32 errors surfaced as HRESULTs ----
    '0x80070002' = @{ Name = 'ERROR_FILE_NOT_FOUND'; Category = 'Cache'
        Meaning = 'A file Windows Update expected is missing.'
        Cause = 'Interrupted or partial download in SoftwareDistribution, or a cleanup tool removed cached files.'
        Repairs = @('ResetComponents', 'DismRestore') }
    '0x80070003' = @{ Name = 'ERROR_PATH_NOT_FOUND'; Category = 'Cache'
        Meaning = 'A folder Windows Update expected is missing.'
        Cause = 'Damaged SoftwareDistribution folder or a removed cache path.'
        Repairs = @('ResetComponents') }
    '0x80070005' = @{ Name = 'E_ACCESSDENIED'; Category = 'Permissions'
        Meaning = 'Access denied.'
        Cause = 'Broken service permissions, security software blocking servicing, or wrong ACLs on update folders.'
        Repairs = @('ResetComponents', 'ServiceSecurity')
        Advice = @('If third-party antivirus is installed, pause it or test in a clean boot and retry.') }
    '0x8007000D' = @{ Name = 'ERROR_INVALID_DATA'; Category = 'Cache'
        Meaning = 'Data in an update or its metadata is invalid.'
        Cause = 'Corrupt download or datastore.'
        Repairs = @('ResetComponents', 'DismRestore') }
    '0x8007000E' = @{ Name = 'E_OUTOFMEMORY'; Category = 'Resources'
        Meaning = 'Not enough memory or resources to finish.'
        Cause = 'Low memory, a huge update datastore, or a long uptime with leaked resources.'
        Repairs = @('ResetComponents')
        Advice = @('Restart the computer, close heavy applications and retry.') }
    '0x80070020' = @{ Name = 'ERROR_SHARING_VIOLATION'; Category = 'Interference'
        Meaning = 'A file is locked by another process.'
        Cause = 'Antivirus, backup or indexing software holding update files open.'
        Repairs = @('ResetComponents')
        Advice = @('Restart, then retry. If it repeats, test in a clean boot (msconfig, hide Microsoft services, disable the rest).') }
    '0x80070057' = @{ Name = 'E_INVALIDARG'; Category = 'Cache'
        Meaning = 'An invalid parameter was passed during update processing.'
        Cause = 'Corrupt update metadata or bad registry values under the update policy keys.'
        Repairs = @('ResetComponents') }
    '0x80070070' = @{ Name = 'ERROR_DISK_FULL'; Category = 'Disk'
        Meaning = 'Not enough disk space.'
        Cause = 'The system drive is too full to stage the update.'
        Repairs = @('FreeSpace', 'ComponentCleanup')
        Advice = @('Quality updates need about 10 GB free on the system drive; feature updates need about 20 GB.') }
    '0x80070103' = @{ Name = 'ERROR_NO_MORE_ITEMS (driver)'; Category = 'Driver'
        Meaning = 'The driver being offered is already installed or is not a better match.'
        Cause = 'Windows Update keeps offering a driver the device already has. Usually harmless.'
        Repairs = @()
        Advice = @('Hide that driver update (wushowhide or Group Policy "Do not include drivers with Windows Updates") if it keeps failing.') }
    '0x80070422' = @{ Name = 'ERROR_SERVICE_DISABLED'; Category = 'Services'
        Meaning = 'A required service is disabled.'
        Cause = 'Windows Update, BITS or a related service was disabled by a tool, script or policy.'
        Repairs = @('Services') }
    '0x80070490' = @{ Name = 'ERROR_NOT_FOUND'; Category = 'ComponentStore'
        Meaning = 'An element was not found, usually a missing manifest in the component store.'
        Cause = 'Component store (WinSxS) corruption.'
        Repairs = @('DismRestore', 'Sfc') }
    '0x800705B4' = @{ Name = 'ERROR_TIMEOUT'; Category = 'Network'
        Meaning = 'The operation timed out.'
        Cause = 'Slow or filtered connection to the update source, or a stuck service.'
        Repairs = @('ResetComponents', 'BitsQueue') }
    '0x80070643' = @{ Name = 'ERROR_INSTALL_FAILURE'; Category = 'Installer'
        Meaning = 'A fatal error during installation.'
        Cause = 'MSI-based update failed (.NET, Defender platform), or the WinRE recovery partition is too small for a WinRE update such as KB5034441.'
        Repairs = @('Services', 'ResetComponents')
        Advice = @('If the failing update is a "Windows Recovery Environment" update, the recovery partition likely needs about 250 MB more space. See KB5028997.', 'For .NET Framework updates, run the .NET Framework Repair Tool.')
        Reference = 'https://support.microsoft.com/topic/kb5028997-instructions-to-manually-resize-your-partition-to-install-the-winre-update-400faa27-9343-461c-ada9-24c8229763bf' }
    '0x80070652' = @{ Name = 'ERROR_INSTALL_ALREADY_RUNNING'; Category = 'Reboot'
        Meaning = 'Another installation is already in progress.'
        Cause = 'An MSI install or a previous update is still running or waiting for a restart.'
        Repairs = @()
        Advice = @('Restart the computer and retry.') }
    '0x800706BA' = @{ Name = 'RPC_S_SERVER_UNAVAILABLE'; Category = 'Services'
        Meaning = 'The RPC server is unavailable.'
        Cause = 'A Windows Update service crashed or is stopped.'
        Repairs = @('Services', 'ResetComponents') }
    '0x80070BC2' = @{ Name = 'ERROR_SUCCESS_REBOOT_REQUIRED'; Category = 'Reboot'
        Meaning = 'The update installed and needs a restart to finish.'
        Cause = 'Not a failure. A restart is pending.'
        Repairs = @()
        Advice = @('Restart the computer.') }
    '0x80070BC9' = @{ Name = 'ERROR_FAIL_REBOOT_REQUIRED'; Category = 'Reboot'
        Meaning = 'A restart from an earlier update is required before this one can install.'
        Cause = 'Pending servicing operations.'
        Repairs = @()
        Advice = @('Restart the computer, then retry. If restarts never clear it, run the tool again with -Level Standard.') }
    '0x80071A91' = @{ Name = 'ERROR_TRANSACTION_NOT_ACTIVE / TxF'; Category = 'FileSystem'
        Meaning = 'Transactional NTFS (TxF) support is not available.'
        Cause = 'The file system transaction log on the system drive is damaged.'
        Repairs = @('TxfReset') }
    '0x80073712' = @{ Name = 'ERROR_SXS_COMPONENT_STORE_CORRUPT'; Category = 'ComponentStore'
        Meaning = 'The component store is corrupt.'
        Cause = 'Damaged or missing files in WinSxS.'
        Repairs = @('DismRestore', 'Sfc')
        Reference = $script:UFRefDism }
    '0x800736B3' = @{ Name = 'ERROR_SXS_ASSEMBLY_NOT_FOUND'; Category = 'ComponentStore'
        Meaning = 'A referenced assembly is not installed.'
        Cause = 'Component store corruption.'
        Repairs = @('DismRestore', 'Sfc') }
    '0x8007371B' = @{ Name = 'ERROR_SXS_TRANSACTION_CLOSURE_INCOMPLETE'; Category = 'ComponentStore'
        Meaning = 'One or more required members of the transaction are missing.'
        Cause = 'Component store corruption, often after a failed earlier update.'
        Repairs = @('DismRestore', 'Sfc') }

    # ---- CBS / servicing ----
    '0x800F081F' = @{ Name = 'CBS_E_SOURCE_MISSING'; Category = 'ComponentStore'
        Meaning = 'The source files for the repair or feature could not be found.'
        Cause = 'DISM could not download repair files (WSUS or blocked internet) and no local source was given.'
        Repairs = @('DismRestore')
        Advice = @('Mount a Windows ISO of the same build and language, then run again with -Source "D:\sources\install.wim:1" (or install.esd).')
        Reference = $script:UFRefDism }
    '0x800F0831' = @{ Name = 'CBS_E_STORE_CORRUPTION'; Category = 'ComponentStore'
        Meaning = 'The manifest of a previous update is missing.'
        Cause = 'A previous cumulative update was not fully installed or its files were removed.'
        Repairs = @('DismRestore', 'ResetComponents')
        Advice = @('If repair does not help, install the latest cumulative update manually from the Microsoft Update Catalog.') }
    '0x800F0900' = @{ Name = 'CBS_E_XML_PARSER_FAILURE'; Category = 'ComponentStore'
        Meaning = 'An unexpected internal XML parser error.'
        Cause = 'A corrupt manifest in the component store.'
        Repairs = @('DismRestore') }
    '0x800F0922' = @{ Name = 'CBS_E_INSTALLERS_FAILED'; Category = 'Installer'
        Meaning = 'Processing advanced installers and generic commands failed.'
        Cause = 'The System Reserved or EFI partition is full, the machine could not reach the update service (VPN, proxy), or .NET Framework 3.5 install failed.'
        Repairs = @('ResetComponents', 'DismRestore')
        Advice = @('Check free space on the System Reserved or EFI partition (it needs at least 15 MB free).', 'Disconnect from VPN and retry.') }
    '0x800F0986' = @{ Name = 'PSFX_E_APPLY_FORWARD_DELTA_FAILED'; Category = 'ComponentStore'
        Meaning = 'Applying a forward delta failed.'
        Cause = 'The base files the delta update builds on are damaged.'
        Repairs = @('DismRestore', 'ResetComponents') }
    '0x800F0988' = @{ Name = 'PSFX_E_INVALID_DELTA_COMBINATION'; Category = 'ComponentStore'
        Meaning = 'An invalid delta combination.'
        Cause = 'Superseded components in WinSxS are confusing servicing.'
        Repairs = @('ComponentCleanup', 'ResetComponents') }

    # ---- Windows Update Agent ----
    '0x80240016' = @{ Name = 'WU_E_INSTALL_NOT_ALLOWED'; Category = 'Reboot'
        Meaning = 'Another install is in progress or a restart is pending.'
        Cause = 'Pending restart or another installer running.'
        Repairs = @()
        Advice = @('Restart the computer and retry.') }
    '0x80240017' = @{ Name = 'WU_E_NOT_APPLICABLE'; Category = 'Applicability'
        Meaning = 'The update is not applicable to this computer.'
        Cause = 'Wrong architecture, edition or language, a missing prerequisite (often the servicing stack update), or the update is already superseded or installed.'
        Repairs = @()
        Advice = @('Install the latest servicing stack update first, and check the update matches this build, edition and architecture.') }
    '0x8024001E' = @{ Name = 'WU_E_SERVICE_STOP'; Category = 'Services'
        Meaning = 'The operation did not finish because the service or system was being shut down.'
        Cause = 'Windows Update service stopped mid-operation.'
        Repairs = @('Services', 'ResetComponents') }
    '0x80240022' = @{ Name = 'WU_E_ALL_UPDATES_FAILED'; Category = 'Cache'
        Meaning = 'The operation failed for all the updates.'
        Cause = 'Damaged update cache or component store.'
        Repairs = @('ResetComponents', 'DismRestore') }
    '0x8024002E' = @{ Name = 'WU_E_WU_DISABLED'; Category = 'Policy'
        Meaning = 'Access to an unmanaged server is not allowed.'
        Cause = 'Group Policy points the machine at WSUS and blocks Microsoft Update.'
        Repairs = @()
        Advice = @('Check the Windows Update policies (gpresult /h report.html). The WSUS server must approve the update, or the policy must allow Microsoft Update.') }
    '0x80240034' = @{ Name = 'WU_E_DOWNLOAD_FAILED'; Category = 'Network'
        Meaning = 'The update failed to download.'
        Cause = 'BITS or Delivery Optimization failure, proxy problems, or a corrupt partial download.'
        Repairs = @('BitsQueue', 'ResetComponents') }
    '0x80240438' = @{ Name = 'WU_E_PT_ENDPOINT_UNREACHABLE'; Category = 'Network'
        Meaning = 'There is no route or network connectivity to the endpoint.'
        Cause = 'Firewall, proxy or DNS blocks the update service.'
        Repairs = @('WinHttpProxy')
        Advice = @('Allow the Windows Update endpoints through the firewall and proxy.') }
    '0x80240FFF' = @{ Name = 'WU_E_UNEXPECTED'; Category = 'Cache'
        Meaning = 'An unexpected Windows Update Agent error.'
        Cause = 'Corrupt datastore. On WSUS this often follows syncing the "Upgrades" classification to old servers.'
        Repairs = @('ResetComponents') }
    '0x8024200B' = @{ Name = 'WU_E_UH_INSTALLERFAILURE'; Category = 'Installer'
        Meaning = 'The update handler failed to install the update.'
        Cause = 'Servicing or component store problem.'
        Repairs = @('DismRestore', 'ResetComponents') }
    '0x80242016' = @{ Name = 'WU_E_UH_POSTREBOOTUNEXPECTEDSTATE'; Category = 'Reboot'
        Meaning = 'The state of the update after its post-reboot operation was unexpected.'
        Cause = 'The restart that finishes the update was interrupted or rolled back.'
        Repairs = @('ResetComponents', 'DismRestore') }
    '0x80244007' = @{ Name = 'WU_E_PT_SOAPCLIENT_SOAPFAULT'; Category = 'Network'
        Meaning = 'The update server returned a SOAP fault.'
        Cause = 'Clock skew, an expired cookie, or a WSUS server problem.'
        Repairs = @('TimeSync', 'ResetComponents') }
    '0x80244010' = @{ Name = 'WU_E_PT_EXCEEDED_MAX_SERVER_TRIPS'; Category = 'Wsus'
        Meaning = 'Exceeded the maximum number of round trips to the server.'
        Cause = 'Too many updates to sync in one pass, common on new or long-offline machines against WSUS.'
        Repairs = @()
        Advice = @('Run the scan again; each pass gets further. Decline superseded updates on the WSUS server.') }
    '0x80244018' = @{ Name = 'WU_E_PT_HTTP_STATUS_FORBIDDEN'; Category = 'Network'
        Meaning = 'HTTP 403 from the update server.'
        Cause = 'A proxy or firewall is refusing the request.'
        Repairs = @('WinHttpProxy') }
    '0x80244019' = @{ Name = 'WU_E_PT_HTTP_STATUS_NOT_FOUND'; Category = 'Wsus'
        Meaning = 'HTTP 404 from the update server.'
        Cause = 'Wrong WSUS URL in policy, or the WSUS content virtual directory is missing.'
        Repairs = @()
        Advice = @('Check the WUServer policy value and that http(s)://server:port/selfupdate is reachable.') }
    '0x80244022' = @{ Name = 'WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL'; Category = 'Wsus'
        Meaning = 'HTTP 503 from the update server.'
        Cause = 'The WSUS IIS application pool (WsusPool) has stopped, usually from memory limits.'
        Repairs = @()
        Advice = @('On the WSUS server, start WsusPool in IIS and raise its private memory limit.') }
    '0x8024402C' = @{ Name = 'WU_E_PT_WINHTTP_NAME_NOT_RESOLVED'; Category = 'Network'
        Meaning = 'The update server name could not be resolved.'
        Cause = 'DNS failure or a stale WinHTTP proxy setting.'
        Repairs = @('WinHttpProxy')
        Advice = @('Check DNS resolution of the update server name.') }
    '0x8024402F' = @{ Name = 'WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS'; Category = 'Network'
        Meaning = 'External cab file processing finished with errors.'
        Cause = 'Content filtering or SSL inspection altering downloads.'
        Repairs = @('ResetComponents')
        Advice = @('Exclude Windows Update endpoints from SSL inspection and web filtering.') }
    '0x8024A000' = @{ Name = 'WU_E_AU_NOSERVICE'; Category = 'Services'
        Meaning = 'Automatic Updates was unable to service incoming requests.'
        Cause = 'Windows Update service is not running correctly.'
        Repairs = @('Services', 'ResetComponents') }
    '0x80246007' = @{ Name = 'WU_E_DM_NOTDOWNLOADED'; Category = 'Network'
        Meaning = 'The update has not been downloaded.'
        Cause = 'BITS download failed or the cache was cleared mid-install.'
        Repairs = @('BitsQueue', 'ResetComponents') }
    '0x80246008' = @{ Name = 'WU_E_DM_FAILTOCONNECTTOBITS'; Category = 'Services'
        Meaning = 'Could not connect to BITS.'
        Cause = 'BITS is disabled, broken or has a corrupt job queue.'
        Repairs = @('Services', 'BitsQueue', 'ServiceSecurity') }
    '0x80200053' = @{ Name = 'BG_E_VALIDATION_FAILED'; Category = 'Network'
        Meaning = 'BITS could not validate the downloaded file.'
        Cause = 'A proxy or filter changed the download.'
        Repairs = @('BitsQueue', 'ResetComponents')
        Advice = @('Exclude Windows Update endpoints from web filtering.') }

    # ---- Network / TLS ----
    '0x80072EE2' = @{ Name = 'ERROR_INTERNET_TIMEOUT'; Category = 'Network'
        Meaning = 'The connection to the update server timed out.'
        Cause = 'Firewall, proxy or a slow link.'
        Repairs = @('WinHttpProxy') }
    '0x80072EE7' = @{ Name = 'ERROR_INTERNET_NAME_NOT_RESOLVED'; Category = 'Network'
        Meaning = 'The server name could not be resolved.'
        Cause = 'DNS failure or bad hosts file entries.'
        Repairs = @()
        Advice = @('Check DNS, and look for update hosts in C:\Windows\System32\drivers\etc\hosts.') }
    '0x80072EFD' = @{ Name = 'ERROR_INTERNET_CANNOT_CONNECT'; Category = 'Network'
        Meaning = 'Could not connect to the update server.'
        Cause = 'Firewall or proxy blocking, or the WSUS server is down.'
        Repairs = @('WinHttpProxy') }
    '0x80072EFE' = @{ Name = 'ERROR_INTERNET_CONNECTION_ABORTED'; Category = 'Network'
        Meaning = 'The connection was aborted.'
        Cause = 'TLS interception, a proxy dropping connections, or disabled TLS 1.2.'
        Repairs = @('WinHttpProxy') }
    '0x80072F8F' = @{ Name = 'ERROR_INTERNET_SECURE_FAILURE'; Category = 'Network'
        Meaning = 'A secure (TLS) connection could not be made.'
        Cause = 'The system clock is wrong, root certificates are out of date, or SSL inspection is breaking the chain.'
        Repairs = @('TimeSync')
        Advice = @('Check the clock and time zone, and that ctldl.windowsupdate.com is reachable for root certificate updates.') }

    # ---- Crypto / trust ----
    '0x80092004' = @{ Name = 'CRYPT_E_NOT_FOUND'; Category = 'Crypto'
        Meaning = 'A cryptographic value was not found.'
        Cause = 'Catalog database (catroot2) damage, or a required servicing stack update is missing.'
        Repairs = @('ResetComponents') }
    '0x80096004' = @{ Name = 'TRUST_E_CERT_SIGNATURE'; Category = 'Crypto'
        Meaning = 'The signature of the certificate cannot be verified.'
        Cause = 'Corrupt catalog database or SSL inspection rewriting certificates.'
        Repairs = @('ResetComponents') }
    '0x800B0101' = @{ Name = 'CERT_E_EXPIRED'; Category = 'Crypto'
        Meaning = 'A certificate is outside its validity period.'
        Cause = 'The system clock is wrong.'
        Repairs = @('TimeSync') }
    '0x800B0109' = @{ Name = 'CERT_E_UNTRUSTEDROOT'; Category = 'Crypto'
        Meaning = 'The certificate chain ends in an untrusted root.'
        Cause = 'Out-of-date root certificates or SSL inspection.'
        Repairs = @()
        Advice = @('Let the machine reach ctldl.windowsupdate.com, or deploy the root certificates by policy.') }

    # ---- Feature update / setup ----
    '0xC1900101' = @{ Name = 'SETUP_ROLLBACK (driver)'; Category = 'Setup'
        Meaning = 'A driver caused the feature update to roll back.'
        Cause = 'An incompatible driver, often storage, display, or antivirus filter drivers.'
        Repairs = @()
        Advice = @('Update drivers and BIOS, unplug non-essential USB devices, and uninstall third-party antivirus before retrying.', 'Look in C:\$WINDOWS.~BT\Sources\Panther\setuperr.log for the failing driver.')
        Reference = $script:UFRefSetup }
    '0xC1900200' = @{ Name = 'SETUP_HARDWARE_NOT_MET'; Category = 'Setup'
        Meaning = 'The computer does not meet the minimum requirements.'
        Cause = 'CPU, TPM, Secure Boot, RAM or disk requirements not met.'
        Repairs = @()
        Advice = @('Check the hardware requirements for the target Windows version.') }
    '0xC1900208' = @{ Name = 'SETUP_INCOMPATIBLE_APP'; Category = 'Setup'
        Meaning = 'An incompatible app is blocking the upgrade.'
        Cause = 'An installed application is known to be incompatible.'
        Repairs = @()
        Advice = @('Find the app in C:\$WINDOWS.~BT\Sources\Panther\compat*.xml and remove or update it.') }
}

function Get-UFErrorInfo {
    <#
    .SYNOPSIS
    Looks up an error code. Unknown codes are still decoded into facility and code so the result is never empty.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Code)
    $norm = ConvertTo-UFErrorCode -Code $Code
    if (-not $norm) {
        return [pscustomobject]@{ Code = $Code; Known = $false; Name = 'Unrecognised'; Category = 'Unknown'
            Meaning = 'Not a valid error code.'; Cause = ''; Repairs = @(); Advice = @(); Reference = $script:UFRefErrors; Facility = $null }
    }
    $n = [Convert]::ToUInt32($norm.Substring(2), 16)
    $facilityNum = ($n -shr 16) -band 0x1FFF
    $facility = switch ($facilityNum) {
        7 { 'Win32' } 9 { 'Security' } 11 { 'Certificates/Trust' } 12 { 'Internet (WinINet/WinHTTP)' }
        15 { 'Setup API / CBS' } 32 { 'BITS' } 36 { 'Windows Update' } default { "0x{0:X}" -f $facilityNum }
    }
    if (($n -shr 16) -eq 0xC190) { $facility = 'Windows Setup' }
    $entry = $script:UFErrorCodes[$norm]
    if ($entry) {
        $ref = $script:UFRefCommon
        if ($entry.Reference) { $ref = $entry.Reference }
        $advice = @()
        if ($entry.Advice) { $advice = @($entry.Advice) }
        return [pscustomobject]@{
            Code = $norm; Known = $true; Name = $entry.Name; Category = $entry.Category; Facility = $facility
            Meaning = $entry.Meaning; Cause = $entry.Cause; Repairs = @($entry.Repairs); Advice = $advice; Reference = $ref
        }
    }
    # Generic guidance by facility for codes we don't list individually.
    $repairs = @()
    $cause = 'No specific guidance for this code.'
    switch ($facilityNum) {
        36 { $repairs = @('ResetComponents'); $cause = 'A Windows Update Agent error. Resetting the update components is the usual first fix.' }
        15 { $repairs = @('DismRestore', 'Sfc'); $cause = 'A servicing (CBS) error. Component store repair is the usual first fix.' }
        12 { $repairs = @('WinHttpProxy'); $cause = 'A network error reaching the update service.' }
        32 { $repairs = @('BitsQueue'); $cause = 'A BITS download error.' }
    }
    [pscustomobject]@{
        Code = $norm; Known = $false; Name = 'Not in catalog'; Category = 'Unknown'; Facility = $facility
        Meaning = ('Facility {0}, code 0x{1:X4}.' -f $facility, ($n -band 0xFFFF)); Cause = $cause
        Repairs = $repairs; Advice = @(); Reference = $script:UFRefErrors
    }
}
