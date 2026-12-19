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
        Repairs = @('ResetComponents', 'ManifestRepair') }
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
        Repairs = @('ResetComponents', 'ManifestRepair') }
    '0x8007000E' = @{ Name = 'E_OUTOFMEMORY'; Category = 'Resources'
        Meaning = 'Not enough memory or resources to finish.'
        Cause = 'The page file is off or tiny, low memory, a huge update datastore, or a long uptime with leaked resources.'
        Repairs = @('PageFile', 'ResetComponents')
        Advice = @('Restart the computer, close heavy applications and retry.', 'If the page file was turned off, turn automatic page file management back on and restart.') }
    '0x80070008' = @{ Name = 'ERROR_NOT_ENOUGH_MEMORY'; Category = 'Resources'
        Meaning = 'Not enough memory to finish the operation.'
        Cause = 'The page file is off or tiny, or memory is exhausted by other programs.'
        Repairs = @('PageFile')
        Advice = @('Restart the computer, close heavy applications and retry.') }
    '0x800705AF' = @{ Name = 'ERROR_COMMITMENT_MINIMUM'; Category = 'Resources'
        Meaning = 'The paging file is too small for this operation to finish.'
        Cause = 'The page file is off, fixed at a small size, or on a nearly full drive.'
        Repairs = @('PageFile', 'FreeSpace')
        Advice = @('Let Windows manage the page file size, free space on the system drive and restart.') }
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
        Repairs = @('ManifestRepair', 'Sfc') }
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
        Repairs = @('ManifestRepair', 'Sfc')
        Reference = $script:UFRefDism }
    '0x800736B3' = @{ Name = 'ERROR_SXS_ASSEMBLY_NOT_FOUND'; Category = 'ComponentStore'
        Meaning = 'A referenced assembly is not installed.'
        Cause = 'Component store corruption.'
        Repairs = @('ManifestRepair', 'Sfc') }
    '0x8007371B' = @{ Name = 'ERROR_SXS_TRANSACTION_CLOSURE_INCOMPLETE'; Category = 'ComponentStore'
        Meaning = 'One or more required members of the transaction are missing.'
        Cause = 'Component store corruption, often after a failed earlier update.'
        Repairs = @('ManifestRepair', 'Sfc') }

    # ---- CBS / servicing ----
    '0x800F081F' = @{ Name = 'CBS_E_SOURCE_MISSING'; Category = 'ComponentStore'
        Meaning = 'The source files for the repair or feature could not be found.'
        Cause = 'DISM could not download repair files (WSUS or blocked internet) and no local source was given.'
        Repairs = @('ManifestRepair')
        Advice = @('Mount a Windows ISO of the same build and language, then run again with -Source "D:\sources\install.wim:1" (or install.esd).')
        Reference = $script:UFRefDism }
    '0x800F0831' = @{ Name = 'CBS_E_STORE_CORRUPTION'; Category = 'ComponentStore'
        Meaning = 'The manifest of a previous update is missing.'
        Cause = 'A previous cumulative update was not fully installed or its files were removed.'
        Repairs = @('ManifestRepair', 'ResetComponents')
        Advice = @('If repair does not help, install the latest cumulative update manually from the Microsoft Update Catalog.') }
    '0x800F0900' = @{ Name = 'CBS_E_XML_PARSER_FAILURE'; Category = 'ComponentStore'
        Meaning = 'An unexpected internal XML parser error.'
        Cause = 'A corrupt manifest in the component store.'
        Repairs = @('ManifestRepair') }
    '0x800F0922' = @{ Name = 'CBS_E_INSTALLERS_FAILED'; Category = 'Installer'
        Meaning = 'Processing advanced installers and generic commands failed.'
        Cause = 'The System Reserved or EFI partition is full, the machine could not reach the update service (VPN, proxy), or .NET Framework 3.5 install failed.'
        Repairs = @('ResetComponents', 'ManifestRepair')
        Advice = @('Check free space on the System Reserved or EFI partition (it needs at least 15 MB free).', 'Disconnect from VPN and retry.') }
    '0x800F0986' = @{ Name = 'PSFX_E_APPLY_FORWARD_DELTA_FAILED'; Category = 'ComponentStore'
        Meaning = 'Applying a forward delta failed.'
        Cause = 'The base files the delta update builds on are damaged.'
        Repairs = @('ManifestRepair', 'ResetComponents') }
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
        Repairs = @('ResetComponents', 'ManifestRepair') }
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
        Repairs = @('ManifestRepair', 'ResetComponents') }
    '0x80242016' = @{ Name = 'WU_E_UH_POSTREBOOTUNEXPECTEDSTATE'; Category = 'Reboot'
        Meaning = 'The state of the update after its post-reboot operation was unexpected.'
        Cause = 'The restart that finishes the update was interrupted or rolled back.'
        Repairs = @('ResetComponents', 'ManifestRepair') }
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

    # ---- More codes reported in the field ----
    '0x800736CC' = @{ Name = 'ERROR_SXS_FILE_HASH_MISMATCH'; Category = 'ComponentStore'
        Meaning = 'A component file does not match the verification information in its manifest.'
        Cause = 'A file in WinSxS was changed or damaged (disk errors, tweaking tools, failed update).'
        Repairs = @('ManifestRepair', 'Sfc') }
    '0x80073701' = @{ Name = 'ERROR_SXS_ASSEMBLY_MISSING'; Category = 'ComponentStore'
        Meaning = 'A referenced assembly could not be found.'
        Cause = 'A component the update builds on is missing, often after a language pack or feature was removed by hand.'
        Repairs = @('ManifestRepair', 'Sfc')
        Advice = @('If a language pack was removed, reinstall it and retry, or repair with -Source from matching media.') }
    '0x80073715' = @{ Name = 'ERROR_SXS_MANIFEST_IDENTITY_SAME_BUT_CONTENTS_DIFFERENT'; Category = 'ComponentStore'
        Meaning = 'Two manifests have the same identity but different contents.'
        Cause = 'A corrupt or tampered manifest in the component store.'
        Repairs = @('ManifestRepair') }
    '0x800736B5' = @{ Name = 'ERROR_SXS_MANIFEST_PARSE_ERROR'; Category = 'ComponentStore'
        Meaning = 'A manifest file contains syntax errors.'
        Cause = 'A corrupt manifest in WinSxS\Manifests.'
        Repairs = @('ManifestRepair', 'Sfc') }
    '0x8007370D' = @{ Name = 'ERROR_SXS_IDENTITY_PARSE_ERROR'; Category = 'ComponentStore'
        Meaning = 'An identity string is malformed.'
        Cause = 'A corrupt manifest or package metadata.'
        Repairs = @('ManifestRepair') }
    '0x800705B9' = @{ Name = 'ERROR_XML_PARSE_ERROR'; Category = 'ComponentStore'
        Meaning = 'Windows could not read XML data.'
        Cause = 'A corrupt manifest, MUM or update metadata file.'
        Repairs = @('ManifestRepair', 'ResetComponents') }
    '0x800F0805' = @{ Name = 'CBS_E_INVALID_PACKAGE'; Category = 'Installer'
        Meaning = 'The package is not a valid servicing package.'
        Cause = 'The wrong package for this Windows version or architecture, or a damaged download.'
        Repairs = @('ResetComponents')
        Advice = @('Check the package matches this Windows version and architecture. For 24H2 and later, install with DISM, not by double-clicking the .msu.') }
    '0x800F080D' = @{ Name = 'CBS_E_MANIFEST_INVALID_ITEM'; Category = 'ComponentStore'
        Meaning = 'A package manifest contains an invalid item.'
        Cause = 'A corrupt manifest in the update or in the component store.'
        Repairs = @('ManifestRepair', 'ResetComponents') }
    '0x800F0823' = @{ Name = 'CBS_E_NEW_SERVICING_STACK_REQUIRED'; Category = 'Installer'
        Meaning = 'A newer servicing stack is required.'
        Cause = 'The servicing stack is older than the update needs, or a checkpoint update is missing.'
        Repairs = @('ResetComponents')
        Advice = @('Install the latest cumulative update through Windows Update (it carries the servicing stack). For 24H2 and later, install the checkpoint update first.') }
    '0x800F0906' = @{ Name = 'CBS_E_DOWNLOAD_FAILURE'; Category = 'ComponentStore'
        Meaning = 'Repair or feature files could not be downloaded.'
        Cause = 'No internet access for DISM, or WSUS without "download repair content from Windows Update".'
        Repairs = @('ManifestRepair')
        Advice = @('Allow repair content from Windows Update by policy, or give -Source with matching media.') }
    '0x800F0950' = @{ Name = 'CBS_E_INVALID_WINDOWS_UPDATE_COUNT'; Category = 'ComponentStore'
        Meaning = 'Servicing could not get the files it needs (often .NET 3.5 or a Feature on Demand).'
        Cause = 'The source for the feature or repair is not available.'
        Repairs = @('ManifestRepair')
        Advice = @('For .NET 3.5: DISM /Online /Enable-Feature /FeatureName:NetFx3 /All /Source:<media>\sources\sxs /LimitAccess') }
    '0x800F0954' = @{ Name = 'CBS_E_INVALID_WINDOWS_UPDATE_COUNT_WSUS'; Category = 'Policy'
        Meaning = 'Servicing could not get the files it needs from WSUS.'
        Cause = 'WSUS does not host repair content or Features on Demand.'
        Repairs = @('ManifestRepair')
        Advice = @('Enable the policy "Specify settings for optional component installation and component repair" with "Download repair content directly from Windows Update", or give -Source.') }
    '0x800F0982' = @{ Name = 'PSFX_E_MATCHING_COMPONENT_NOT_FOUND'; Category = 'ComponentStore'
        Meaning = 'The component the update builds on could not be identified.'
        Cause = 'The base version of a component is missing, often after a language pack change.'
        Repairs = @('ManifestRepair', 'ResetComponents') }
    '0x800F0984' = @{ Name = 'PSFX_E_MATCHING_BINARY_MISSING'; Category = 'ComponentStore'
        Meaning = 'A component directory exists but its file is missing.'
        Cause = 'A file was removed from WinSxS (cleanup tools) or lost to disk errors.'
        Repairs = @('ManifestRepair', 'Sfc') }
    '0x80242017' = @{ Name = 'WU_E_UH_NEW_SERVICING_STACK_REQUIRED'; Category = 'Installer'
        Meaning = 'The servicing stack must be updated first.'
        Cause = 'A prerequisite servicing stack or checkpoint update is missing.'
        Repairs = @('ResetComponents')
        Advice = @('Install the latest cumulative update (and for 24H2 and later its checkpoint) first.') }
    '0x8024401B' = @{ Name = 'WU_E_PT_HTTP_STATUS_PROXY_AUTH_REQ'; Category = 'Network'
        Meaning = 'HTTP 407: the proxy requires authentication.'
        Cause = 'The Windows Update service runs as SYSTEM and cannot authenticate to the proxy.'
        Repairs = @('WinHttpProxy')
        Advice = @('Allow unauthenticated access to Windows Update URLs on the proxy, or use WSUS.') }
    '0x80244017' = @{ Name = 'WU_E_PT_HTTP_STATUS_DENIED'; Category = 'Network'
        Meaning = 'HTTP 401: authentication required.'
        Cause = 'A proxy or WSUS server requires credentials the SYSTEM account does not have.'
        Repairs = @('WinHttpProxy') }
    '0x80072F19' = @{ Name = 'ERROR_INTERNET_SEC_CERT_REV_FAILED'; Category = 'Crypto'
        Meaning = 'Certificate revocation could not be checked.'
        Cause = 'CRL or OCSP endpoints are blocked by the firewall or proxy.'
        Repairs = @('RootCerts')
        Advice = @('Allow crl.microsoft.com, ocsp.digicert.com and www.microsoft.com/pkiops on port 80.') }
    '0x80072F0D' = @{ Name = 'ERROR_INTERNET_INVALID_CA'; Category = 'Crypto'
        Meaning = 'The certificate authority is not trusted.'
        Cause = 'Root certificates are out of date, or a proxy is intercepting TLS.'
        Repairs = @('RootCerts')
        Advice = @('Exclude Windows Update URLs from TLS inspection.') }
    '0x80D02002' = @{ Name = 'DO_E_DOWNLOAD_NO_PROGRESS'; Category = 'Network'
        Meaning = 'Delivery Optimization made no download progress.'
        Cause = 'A proxy, firewall or very slow link stalls Delivery Optimization downloads.'
        Repairs = @('ResetComponents', 'WinHttpProxy')
        Advice = @('Set Delivery Optimization to HTTP only (DODownloadMode=0) by policy if peer traffic is blocked.') }
    '0x80D05001' = @{ Name = 'DO_E_HTTP_BLOCKSIZE_MISMATCH'; Category = 'Network'
        Meaning = 'Delivery Optimization got an unexpected response size.'
        Cause = 'A proxy or caching appliance is altering range requests.'
        Repairs = @('WinHttpProxy')
        Advice = @('Exclude Windows Update URLs from proxy caching.') }
    '0x80070570' = @{ Name = 'ERROR_FILE_CORRUPT'; Category = 'Disk'
        Meaning = 'A file or directory is corrupted and unreadable.'
        Cause = 'File system or disk errors.'
        Repairs = @('ResetComponents', 'ManifestRepair')
        Advice = @('Run chkdsk C: /scan, and check the disk health (SMART).') }
    '0x80070017' = @{ Name = 'ERROR_CRC'; Category = 'Disk'
        Meaning = 'Data error (cyclic redundancy check).'
        Cause = 'A failing disk or a damaged download.'
        Repairs = @('ResetComponents')
        Advice = @('Run chkdsk C: /scan and check the disk health before anything else.') }
    '0x8007139F' = @{ Name = 'ERROR_INVALID_STATE'; Category = 'Services'
        Meaning = 'The group or resource is not in the correct state.'
        Cause = 'Update services or the update cache are in an inconsistent state.'
        Repairs = @('Services', 'ResetComponents') }
    '0x80070424' = @{ Name = 'ERROR_SERVICE_DOES_NOT_EXIST'; Category = 'Services'
        Meaning = 'A required service does not exist.'
        Cause = 'An update service was deleted or its registration damaged.'
        Repairs = @('ServiceRegistry', 'ManifestRepair')
        Advice = @('If repair cannot restore it, run a repair install (InPlaceRepair).') }
    '0x8007041D' = @{ Name = 'ERROR_SERVICE_REQUEST_TIMEOUT'; Category = 'Services'
        Meaning = 'A service did not respond in time.'
        Cause = 'A hung update service or a very slow system.'
        Repairs = @('Services', 'ResetComponents') }
    '0x8007045B' = @{ Name = 'ERROR_SHUTDOWN_IN_PROGRESS'; Category = 'Reboot'
        Meaning = 'A system shutdown is in progress.'
        Cause = 'The update ran while the machine was shutting down.'
        Repairs = @()
        Advice = @('Let the restart finish, then retry.') }
    '0x800705AA' = @{ Name = 'ERROR_NO_SYSTEM_RESOURCES'; Category = 'Resources'
        Meaning = 'Insufficient system resources.'
        Cause = 'Low memory or exhausted kernel resources.'
        Repairs = @()
        Advice = @('Restart, close heavy workloads and retry.') }
    '0x80070308' = @{ Name = 'ERROR_REQUEST_OUT_OF_SEQUENCE'; Category = 'Reboot'
        Meaning = 'The request is out of sequence.'
        Cause = 'An earlier update is waiting for a restart.'
        Repairs = @()
        Advice = @('Restart the computer and retry.') }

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
    # Reported widely in 2025-2026 forums and Microsoft Q&A for Windows 11 24H2/25H2 and Server 2025 updates.
    '0x800F0991' = @{ Name = 'Update staging failure (no public symbol)'; Category = 'ComponentStore'
        Meaning = 'A cumulative update could not be staged.'
        Cause = 'Seen on 24H2 and later monthly and preview updates: component store damage, a missing dependency, or a stuck update service. DISM /RestoreHealth can fail with the same code.'
        Repairs = @('ResetComponents', 'ManifestRepair', 'CatalogInstall')
        Advice = @('If DISM itself fails with 0x800F0991, run -Only InPlaceRepair -Source <ISO of the same version>.', 'On Windows 11 N editions, install the Media Feature Pack under Optional features first.')
        Reference = $script:UFRefCommon }
    '0x800F0993' = @{ Name = 'Update install failure (no public symbol)'; Category = 'ComponentStore'
        Meaning = 'A cumulative update failed to install.'
        Cause = 'Reported on 24H2 to 26H2 cumulative updates, including a November 2026 known issue Microsoft resolved within a week. Often component store damage; sometimes a known issue in that month''s update.'
        Repairs = @('ManifestRepair', 'Sfc', 'CatalogInstall')
        Advice = @('Check the Windows release health page for a known issue with that update before going further.', 'Run winver: if the build already matches the update, it installed and the error is from an earlier attempt.')
        Reference = 'https://learn.microsoft.com/windows/release-health/' }
    '0x80240069' = @{ Name = 'WSUS feature update download failure'; Category = 'Agent'
        Meaning = 'Windows Update failed while downloading an update from WSUS.'
        Cause = 'Seen in 2025 when WSUS offered the Windows 11 24H2 feature update (the update service stopped during download). Fixed in later cumulative updates.'
        Repairs = @('ResetComponents', 'CatalogInstall')
        Advice = @('Install the latest cumulative update first; it carries the fix. Managed fleets can also apply the Known Issue Rollback policy Microsoft published.')
        Reference = 'https://learn.microsoft.com/windows/release-health/' }
    '0x80248007' = @{ Name = 'WU_E_DS_NODATA'; Category = 'Cache'
        Meaning = 'The information requested is not in the update data store.'
        Cause = 'A damaged or incomplete DataStore.edb, often after an interrupted scan.'
        Repairs = @('ResetComponents') }
    '0x800F0806' = @{ Name = 'CBS_E_PENDING'; Category = 'Reboot'
        Meaning = 'A restart is pending, so servicing cannot continue.'
        Cause = 'An earlier update or feature change is waiting for a restart.'
        Repairs = @()
        Advice = @('Restart the computer (a real restart, not shut down and start), then retry.') }
    '0x80242006' = @{ Name = 'WU_E_UH_INVALIDMETADATA'; Category = 'Cache'
        Meaning = 'The update handler found invalid metadata in the update.'
        Cause = 'Corrupt or partial update metadata in the download cache.'
        Repairs = @('ResetComponents') }
    '0x800F0820' = @{ Name = 'CBS_E_CANCEL'; Category = 'Installer'
        Meaning = 'The servicing operation was cancelled.'
        Cause = 'The install was interrupted, usually by a shutdown, sleep or power loss during the install.'
        Repairs = @('ResetComponents')
        Advice = @('Keep the computer on and plugged in until the update finishes, then retry.') }
    '0x8000FFFF' = @{ Name = 'E_UNEXPECTED'; Category = 'Agent'
        Meaning = 'Catastrophic failure.'
        Cause = 'A generic failure, most often a damaged update cache or component store, sometimes wrong permissions on update folders.'
        Repairs = @('ResetComponents', 'ManifestRepair') }
    '0xC1900204' = @{ Name = 'MOSETUP_E_COMPAT_MIGCHOICE_BLOCK'; Category = 'Setup'
        Meaning = 'Setup cannot keep apps and files with this media.'
        Cause = 'The media is a different edition, language or architecture than the installed Windows.'
        Repairs = @('SetupDiag')
        Advice = @('Use media of the same edition, language and architecture as the installed Windows.')
        Reference = $script:UFRefSetup }
    '0xC1900223' = @{ Name = 'MOSETUP_E_UA_DOWNLOAD_FAILED'; Category = 'Setup'
        Meaning = 'There was a problem downloading or installing the feature update.'
        Cause = 'The download was blocked or interrupted: a VPN, a DNS filter, a proxy, or a firewall that blocks update servers.'
        Repairs = @('ResetComponents', 'WinHttpProxy')
        Advice = @('Disconnect VPNs and DNS filters while the feature update downloads, or use the Installation Assistant or media instead.')
        Reference = $script:UFRefSetup }
    '0xC1900107' = @{ Name = 'MOSETUP_E_CLEANUP_PENDING'; Category = 'Setup'
        Meaning = 'A cleanup from an earlier upgrade attempt is still pending.'
        Cause = 'The previous feature update attempt has not finished cleaning up.'
        Repairs = @('FreeSpace')
        Advice = @('Restart the computer and retry. If it persists, run Disk Cleanup and remove "Previous Windows installation(s)" and "Temporary Windows installation files".')
        Reference = $script:UFRefSetup }
    '0x80070780' = @{ Name = 'ERROR_CANT_ACCESS_FILE'; Category = 'ComponentStore'
        Meaning = 'The file cannot be accessed by the system.'
        Cause = 'A damaged system or update file, or a file system problem on the system drive.'
        Repairs = @('ManifestRepair', 'Sfc')
        Advice = @('If repairs do not help, run chkdsk C: /scan.') }
    '0x8007045D' = @{ Name = 'ERROR_IO_DEVICE'; Category = 'Disk'
        Meaning = 'The request could not be performed because of an I/O device error.'
        Cause = 'A failing disk, a loose cable, or unreliable USB media or storage driver.'
        Repairs = @('ResetComponents')
        Advice = @('Check the disk: chkdsk C: /scan and the drive''s SMART status. Back up first if the disk is failing.') }
    '0x800706BE' = @{ Name = 'RPC_S_CALL_FAILED'; Category = 'ComponentStore'
        Meaning = 'The remote procedure call failed.'
        Cause = 'The servicing worker (TiWorker) or DISM host stopped mid-operation, often on component store damage or low memory.'
        Repairs = @('ManifestRepair')
        Advice = @('Restart first, close heavy applications, then repair.') }
    '0x80073D02' = @{ Name = 'ERROR_PACKAGES_IN_USE'; Category = 'Installer'
        Meaning = 'An app package cannot be updated because it is in use.'
        Cause = 'A Microsoft Store or inbox app is running while it is being updated.'
        Repairs = @()
        Advice = @('Close the app (or sign out and back in) and retry. This is an app update, not a Windows update.') }
    '0x8009001D' = @{ Name = 'NTE_PROVIDER_DLL_FAIL'; Category = 'Crypto'
        Meaning = 'A cryptographic provider failed to load.'
        Cause = 'Cryptographic Services or its catalog database (catroot2) is damaged.'
        Repairs = @('Services', 'ResetComponents') }
    '0x80070426' = @{ Name = 'ERROR_SERVICE_NOT_ACTIVE'; Category = 'Services'
        Meaning = 'The service has not been started.'
        Cause = 'A required update service (Windows Update, BITS, Cryptographic Services) is disabled or stopped.'
        Repairs = @('Services') }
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
        15 { 'Setup API / CBS' } 32 { 'BITS' } 36 { 'Windows Update' } 25 { 'BITS (HTTP)' } 208 { 'Delivery Optimization' } default { "0x{0:X}" -f $facilityNum }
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
    # Not individually documented: use the full name table, the range rules, and the Windows message text.
    $named = $script:UFErrorNames[$norm]
    $range = Get-UFErrorRange -Code $norm
    $sysMsg = Get-UFSystemMessage -HResult $n
    $name = 'Not in catalog'
    if ($named) { $name = $named.Name }
    $meaning = ('Facility {0}, code 0x{1:X4}.' -f $facility, ($n -band 0xFFFF))
    if ($named) { $meaning = $named.Meaning } elseif ($sysMsg) { $meaning = $sysMsg }
    $cause = 'No specific guidance for this code.'
    $repairs = @()
    $category = 'Unknown'
    if ($range) { $cause = $range.Cause; $repairs = @($range.Repairs); $category = $range.Category }
    [pscustomobject]@{
        Code = $norm; Known = [bool] $named; Name = $name; Category = $category; Facility = $facility
        Meaning = $meaning; Cause = $cause; Repairs = $repairs; Advice = @(); Reference = $script:UFRefErrors
    }
}
