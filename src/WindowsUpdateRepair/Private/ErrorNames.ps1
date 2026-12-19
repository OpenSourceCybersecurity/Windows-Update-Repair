# Symbolic names for the full Windows Update Agent (wuerror.h), CBS/PSFX servicing, side-by-side (SxS), WinINet,
# BITS and Delivery Optimization ranges, plus range rules that give any code a likely cause and first repair.
# Codes with field-tested guidance live in ErrorCodes.ps1 and take precedence over this table.

$script:UFErrorNameText = @'
0x80240001 WU_E_NO_SERVICE|Windows Update Agent was unable to provide the service.
0x80240002 WU_E_MAX_CAPACITY_REACHED|The maximum capacity of the service was exceeded.
0x80240003 WU_E_UNKNOWN_ID|An ID cannot be found.
0x80240004 WU_E_NOT_INITIALIZED|The object could not be initialized.
0x80240005 WU_E_RANGEOVERLAP|The update handler requested a byte range overlapping a previously requested range.
0x80240006 WU_E_TOOMANYRANGES|The requested number of byte ranges exceeds the maximum.
0x80240007 WU_E_INVALIDINDEX|The index to a collection was invalid.
0x80240008 WU_E_ITEMNOTFOUND|The key for the item queried could not be found.
0x80240009 WU_E_OPERATIONINPROGRESS|Another conflicting operation was in progress.
0x8024000A WU_E_COULDNOTCANCEL|Cancellation of the operation was not allowed.
0x8024000B WU_E_CALL_CANCELLED|The operation was cancelled.
0x8024000C WU_E_NOOP|No operation was required.
0x8024000D WU_E_XML_MISSINGDATA|Windows Update Agent could not find required information in the update's XML data.
0x8024000E WU_E_XML_INVALID|Windows Update Agent found invalid information in the update's XML data.
0x8024000F WU_E_CYCLE_DETECTED|Circular update relationships were detected in the metadata.
0x80240010 WU_E_TOO_DEEP_RELATION|Update relationships too deep to evaluate were evaluated.
0x80240011 WU_E_INVALID_RELATIONSHIP|An invalid update relationship was detected.
0x80240012 WU_E_REG_VALUE_INVALID|An invalid registry value was read.
0x80240013 WU_E_DUPLICATE_ITEM|An item was added that already exists.
0x80240016 WU_E_INSTALL_NOT_ALLOWED|An install was not allowed: another install is running or a restart is pending.
0x80240017 WU_E_NOT_APPLICABLE|The update is not applicable to this computer.
0x80240018 WU_E_NO_USERTOKEN|The operation needs a signed-in user token.
0x80240019 WU_E_EXCLUSIVE_INSTALL_CONFLICT|An exclusive update cannot be installed with other updates at the same time.
0x8024001A WU_E_POLICY_NOT_SET|A policy value was not set.
0x8024001B WU_E_SELFUPDATE_IN_PROGRESS|The Windows Update Agent is updating itself.
0x8024001D WU_E_INVALID_UPDATE|An update contains invalid metadata.
0x8024001E WU_E_SERVICE_STOP|The operation stopped because the service or system was being shut down.
0x8024001F WU_E_NO_CONNECTION|The operation failed because no network connection was available.
0x80240020 WU_E_NO_INTERACTIVE_USER|The operation needs an interactive user, and none is signed in.
0x80240021 WU_E_TIME_OUT|The operation timed out.
0x80240022 WU_E_ALL_UPDATES_FAILED|The operation failed for all the updates.
0x80240023 WU_E_EULAS_DECLINED|The license terms for all updates were declined.
0x80240024 WU_E_NO_UPDATE|There are no updates.
0x80240025 WU_E_USER_ACCESS_DISABLED|Group Policy settings prevented access to Windows Update.
0x80240026 WU_E_INVALID_UPDATE_TYPE|The type of update is invalid.
0x80240027 WU_E_URL_TOO_LONG|The URL exceeded the maximum length.
0x80240028 WU_E_UNINSTALL_NOT_ALLOWED|The update could not be uninstalled because the request did not come from a Windows Update server.
0x80240029 WU_E_INVALID_PRODUCT_LICENSE|Search may have missed updates; only some products are licensed.
0x8024002A WU_E_MISSING_HANDLER|A component required to detect applicable updates was missing.
0x8024002B WU_E_LEGACYSERVER|An operation did not complete because it needs a newer server version.
0x8024002C WU_E_BIN_SOURCE_ABSENT|A delta-compressed update could not be installed because it needed the source.
0x8024002D WU_E_SOURCE_ABSENT|A full-file update could not be installed because it needed the source.
0x8024002E WU_E_WU_DISABLED|Access to an unmanaged server is not allowed.
0x8024002F WU_E_CALL_CANCELLED_BY_POLICY|The operation was cancelled because DisableWindowsUpdateAccess is set.
0x80240030 WU_E_INVALID_PROXY_SERVER|The format of the proxy list was invalid.
0x80240031 WU_E_INVALID_FILE|The file is in the wrong format.
0x80240032 WU_E_INVALID_CRITERIA|The search criteria string was invalid.
0x80240033 WU_E_EULA_UNAVAILABLE|License terms could not be downloaded.
0x80240034 WU_E_DOWNLOAD_FAILED|The update failed to download.
0x80240035 WU_E_UPDATE_NOT_PROCESSED|The update was not processed.
0x80240036 WU_E_INVALID_OPERATION|The object's current state did not allow the operation.
0x80240037 WU_E_NOT_SUPPORTED|The functionality is not supported.
0x80240038 WU_E_WINHTTP_INVALID_FILE|The downloaded file has an unexpected content type.
0x80240039 WU_E_TOO_MANY_RESYNC|The agent was asked to synchronize too many times.
0x80240040 WU_E_NO_SERVER_CORE_SUPPORT|The method is not supported on Server Core.
0x80240041 WU_E_SYSPREP_IN_PROGRESS|The service is not available while sysprep is running.
0x80240042 WU_E_UNKNOWN_SERVICE|The update service is no longer registered with Automatic Updates.
0x80240043 WU_E_NO_UI_SUPPORT|There is no support for the Windows Update UI.
0x80240044 WU_E_PER_MACHINE_UPDATE_ACCESS_DENIED|Only administrators can perform this operation on per-machine updates.
0x80240045 WU_E_UNSUPPORTED_SEARCHSCOPE|A search was attempted with an unsupported scope.
0x80240046 WU_E_BAD_FILE_URL|The URL does not point to a file.
0x80240047 WU_E_REVERT_NOT_ALLOWED|The update cannot be reverted.
0x80240048 WU_E_INVALID_NOTIFICATION_INFO|The featured update notification info returned by the server is invalid.
0x80240049 WU_E_OUTOFRANGE|The data is out of range.
0x8024004A WU_E_SETUP_IN_PROGRESS|Windows Update agent operations are not available while OS setup is running.
0x8024004B WU_E_ORPHANED_DOWNLOAD_JOB|An orphaned download job was found with no active callers.
0x8024004C WU_E_LOW_BATTERY|An update could not be installed because the system battery power level is too low.
0x8024004D WU_E_INFRASTRUCTUREFILE_INVALID_FORMAT|The downloaded infrastructure file is incorrectly formatted.
0x8024004E WU_E_INFRASTRUCTUREFILE_REQUIRES_SSL|The infrastructure file must be downloaded over SSL.
0x8024004F WU_E_IDLESHUTDOWN_OPCOUNT_DISCOVERY|Idle shutdown happened during discovery.
0x80240FFF WU_E_UNEXPECTED|An operation failed for an unexpected reason.
0x80241001 WU_E_MSI_WRONG_VERSION|Search may have missed updates: Windows Installer is older than required.
0x80241002 WU_E_MSI_NOT_CONFIGURED|Search may have missed updates: Windows Installer is not configured.
0x80241003 WU_E_MSP_DISABLED|Search may have missed updates: patching through Windows Installer is turned off by policy.
0x80241004 WU_E_MSI_WRONG_APP_CONTEXT|An update could not be applied because the application is installed per-user.
0x80241FFF WU_E_MSP_UNEXPECTED|Search may have missed updates because of a Windows Installer failure.
0x80242000 WU_E_UH_REMOTEUNAVAILABLE|A remote update handler could not be created because one already exists.
0x80242001 WU_E_UH_LOCALONLY|A remote update handler could not be created for a local-only handler.
0x80242002 WU_E_UH_UNKNOWNHANDLER|An update handler for the update could not be found.
0x80242003 WU_E_UH_REMOTEALREADYACTIVE|A remote update handler is already running.
0x80242004 WU_E_UH_DOESNOTSUPPORTACTION|The update handler does not support the requested action.
0x80242005 WU_E_UH_WRONGHANDLER|The update handler was used for an update it does not handle.
0x80242006 WU_E_UH_INVALIDMETADATA|The update handler found invalid metadata in the update.
0x80242007 WU_E_UH_INSTALLERHUNG|The installer took too long and was stopped.
0x80242008 WU_E_UH_OPERATIONCANCELLED|The operation was cancelled by the update handler.
0x80242009 WU_E_UH_BADHANDLERXML|The XML in the update's handler-specific data was invalid.
0x8024200A WU_E_UH_CANREQUIREINPUT|The update may need user input, so it can't be installed silently.
0x8024200B WU_E_UH_INSTALLERFAILURE|The installer failed to install one or more updates.
0x8024200C WU_E_UH_FALLBACKTOSELFCONTAINED|The update handler should download the self-contained content instead of delta.
0x8024200D WU_E_UH_NEEDANOTHERDOWNLOAD|The update handler did not install the update because it needs to be downloaded again.
0x8024200E WU_E_UH_NOTIFYFAILURE|The update handler did not install the update because the notification failed.
0x8024200F WU_E_UH_INCONSISTENT_FILE_NAMES|The file names in the update metadata do not match the downloaded files.
0x80242010 WU_E_UH_FALLBACKERROR|The update handler failed to fall back to the self-contained content.
0x80242011 WU_E_UH_TOOMANYDOWNLOADREQUESTS|The update handler exceeded the maximum number of download requests.
0x80242012 WU_E_UH_UNEXPECTEDCBSRESPONSE|The update handler got an unexpected response from servicing (CBS).
0x80242013 WU_E_UH_BADCBSPACKAGEID|The update metadata contains an invalid servicing package identifier.
0x80242014 WU_E_UH_POSTREBOOTSTILLPENDING|The post-reboot operation for the update is still in progress.
0x80242015 WU_E_UH_POSTREBOOTRESULTUNKNOWN|The result of the post-reboot operation could not be determined.
0x80242016 WU_E_UH_POSTREBOOTUNEXPECTEDSTATE|The state of the update after its post-reboot operation was unexpected.
0x80242017 WU_E_UH_NEW_SERVICING_STACK_REQUIRED|The OS servicing stack must be updated before this update is downloaded or installed.
0x80242FFF WU_E_UH_UNEXPECTED|An update handler error not covered by another code.
0x80243001 WU_E_INSTALLATION_RESULTS_UNKNOWN_VERSION|The installation results could not be read because the registry data is in an unknown format.
0x80243002 WU_E_INSTALLATION_RESULTS_INVALID_DATA|The installation results could not be read because the registry data is invalid.
0x80243003 WU_E_INSTALLATION_RESULTS_NOT_FOUND|The installation results could not be read because the registry data was not found.
0x80243004 WU_E_TRAYICON_FAILURE|A failure occurred when trying to create an icon in the notification area.
0x80243FFD WU_E_NON_UI_MODE|Unable to show UI when in non-UI mode.
0x80243FFE WU_E_WUCLTUI_UNSUPPORTED_VERSION|Unsupported version of the Windows Update client UI exported functions.
0x80243FFF WU_E_AUCLIENT_UNEXPECTED|An unexpected error in the Windows Update UI.
0x80244000 WU_E_PT_SOAPCLIENT_BASE|The SOAP client failed (base error).
0x80244001 WU_E_PT_SOAPCLIENT_INITIALIZE|The SOAP client failed to initialize.
0x80244002 WU_E_PT_SOAPCLIENT_OUTOFMEMORY|The SOAP client ran out of memory.
0x80244003 WU_E_PT_SOAPCLIENT_GENERATE|The SOAP client failed to generate the request.
0x80244004 WU_E_PT_SOAPCLIENT_CONNECT|The SOAP client failed to connect to the server.
0x80244005 WU_E_PT_SOAPCLIENT_SEND|The SOAP client failed to send a message.
0x80244006 WU_E_PT_SOAPCLIENT_SERVER|The SOAP client failed because of a server error.
0x80244007 WU_E_PT_SOAPCLIENT_SOAPFAULT|The server returned a SOAP fault.
0x80244008 WU_E_PT_SOAPCLIENT_PARSEFAULT|The SOAP client failed to parse a SOAP fault.
0x80244009 WU_E_PT_SOAPCLIENT_READ|The SOAP client failed while reading the server response.
0x8024400A WU_E_PT_SOAPCLIENT_PARSE|The SOAP client failed to parse the server response.
0x8024400B WU_E_PT_SOAP_VERSION|The server returned a SOAP version mismatch.
0x8024400C WU_E_PT_SOAP_MUST_UNDERSTAND|The server did not understand a mandatory element.
0x8024400D WU_E_PT_SOAP_CLIENT|The server reported a problem with the client message.
0x8024400E WU_E_PT_SOAP_SERVER|The server failed to process the message.
0x8024400F WU_E_PT_WMI_ERROR|There was an unspecified Windows Management Instrumentation (WMI) error.
0x80244010 WU_E_PT_EXCEEDED_MAX_SERVER_TRIPS|The number of round trips to the server exceeded the maximum limit.
0x80244011 WU_E_PT_SUS_SERVER_NOT_SET|WUServer policy value is missing in the registry.
0x80244012 WU_E_PT_DOUBLE_INITIALIZATION|Initialization failed because the object was already initialized.
0x80244013 WU_E_PT_INVALID_COMPUTER_NAME|The computer name could not be determined.
0x80244015 WU_E_PT_REFRESH_CACHE_REQUIRED|The reply from the server indicates the server was changed or the cookie was invalid.
0x80244016 WU_E_PT_HTTP_STATUS_BAD_REQUEST|HTTP 400: the server could not process the request.
0x80244017 WU_E_PT_HTTP_STATUS_DENIED|HTTP 401: the requested resource requires user authentication.
0x80244018 WU_E_PT_HTTP_STATUS_FORBIDDEN|HTTP 403: the server refused the request.
0x80244019 WU_E_PT_HTTP_STATUS_NOT_FOUND|HTTP 404: the server cannot find the requested URL.
0x8024401A WU_E_PT_HTTP_STATUS_BAD_METHOD|HTTP 405: the HTTP method is not allowed.
0x8024401B WU_E_PT_HTTP_STATUS_PROXY_AUTH_REQ|HTTP 407: proxy authentication is required.
0x8024401C WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT|HTTP 408: the server timed out waiting for the request.
0x8024401D WU_E_PT_HTTP_STATUS_CONFLICT|HTTP 409: the request conflicts with the current state of the server.
0x8024401E WU_E_PT_HTTP_STATUS_GONE|HTTP 410: the requested resource is no longer available.
0x8024401F WU_E_PT_HTTP_STATUS_SERVER_ERROR|HTTP 500: an error internal to the server.
0x80244020 WU_E_PT_HTTP_STATUS_NOT_SUPPORTED|HTTP 501: the server does not support the request.
0x80244021 WU_E_PT_HTTP_STATUS_BAD_GATEWAY|HTTP 502: a proxy or gateway got an invalid response from upstream.
0x80244022 WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL|HTTP 503: the service is temporarily overloaded.
0x80244023 WU_E_PT_HTTP_STATUS_GATEWAY_TIMEOUT|HTTP 504: the request timed out waiting for a gateway.
0x80244024 WU_E_PT_HTTP_STATUS_VERSION_NOT_SUP|HTTP 505: the server does not support the HTTP version.
0x80244025 WU_E_PT_FILE_LOCATIONS_CHANGED|The update server's file locations changed; the client must resync.
0x80244026 WU_E_PT_REGISTRATION_NOT_SUPPORTED|The service does not support registration.
0x80244027 WU_E_PT_NO_AUTH_PLUGINS_REQUESTED|The server returned an empty authentication information list.
0x80244028 WU_E_PT_NO_AUTH_COOKIES_CREATED|No authentication cookies could be created.
0x80244029 WU_E_PT_INVALID_CONFIG_PROP|A configuration property value was wrong.
0x8024402A WU_E_PT_CONFIG_PROP_MISSING|A configuration property value was missing.
0x8024402B WU_E_PT_HTTP_STATUS_NOT_MAPPED|The HTTP request returned a status the agent does not map.
0x8024402C WU_E_PT_WINHTTP_NAME_NOT_RESOLVED|The proxy or target server name could not be resolved.
0x8024402F WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS|External cab file processing completed with some errors.
0x80244030 WU_E_PT_ECP_INIT_FAILED|The external cab processor initialization did not complete.
0x80244031 WU_E_PT_ECP_INVALID_FILE_FORMAT|The format of a metadata file was invalid.
0x80244032 WU_E_PT_ECP_INVALID_METADATA|External cab processor found invalid metadata.
0x80244033 WU_E_PT_ECP_FAILURE_TO_EXTRACT_DIGEST|The file digest could not be extracted from an external cab file.
0x80244034 WU_E_PT_ECP_FAILURE_TO_DECOMPRESS_CAB_FILE|An external cab file could not be decompressed.
0x80244035 WU_E_PT_ECP_FILE_LOCATION_ERROR|External cab processor was unable to get file locations.
0x80244FFF WU_E_PT_UNEXPECTED|A communication error not covered by another code.
0x80245001 WU_E_REDIRECTOR_LOAD_XML|The redirector XML document could not be loaded.
0x80245002 WU_E_REDIRECTOR_S_FALSE|The redirector XML document is missing required information.
0x80245003 WU_E_REDIRECTOR_ID_SMALLER|The redirector ID in the downloaded file is not newer than the current one.
0x8024502D WU_E_PT_SAME_REDIR_ID|The agent failed to download a redirector cabinet file with a new redirector ID.
0x8024502E WU_E_PT_NO_MANAGED_RECOVER|A redirector recovery action did not complete because the server is managed.
0x80245FFF WU_E_REDIRECTOR_UNEXPECTED|The redirector failed for reasons not covered by another code.
0x80246001 WU_E_DM_URLNOTAVAILABLE|A download manager operation could not complete because the requested file has no URL.
0x80246002 WU_E_DM_INCORRECTFILEHASH|The downloaded file's digest does not match the expected one.
0x80246003 WU_E_DM_UNKNOWNALGORITHM|The file metadata uses an unrecognized hash algorithm.
0x80246004 WU_E_DM_NEEDDOWNLOADREQUEST|An operation could not complete because a download request is required.
0x80246005 WU_E_DM_NONETWORK|A download manager operation could not complete because the network connection was unavailable.
0x80246006 WU_E_DM_WRONGBITSVERSION|The download manager could not find a supported version of BITS.
0x80246007 WU_E_DM_NOTDOWNLOADED|The update has not been downloaded.
0x80246008 WU_E_DM_FAILTOCONNECTTOBITS|The download manager failed to connect to BITS.
0x80246009 WU_E_DM_BITSTRANSFERERROR|BITS hit an unspecified transfer error.
0x8024600A WU_E_DM_DOWNLOADLOCATIONCHANGED|The download location changed; the download must restart.
0x8024600B WU_E_DM_CONTENTCHANGED|The content of the update changed; the download must restart.
0x8024600C WU_E_DM_DOWNLOADLIMITEDBYUPDATESIZE|The download was limited by the update size and policy.
0x8024600E WU_E_DM_UNAUTHORIZED|The download failed because the client was denied authorization.
0x8024600F WU_E_DM_BG_ERROR_TOKEN_REQUIRED|The download failed because the user token associated with the BITS job no longer exists.
0x80246010 WU_E_DM_DOWNLOADSANDBOXNOTFOUND|The sandbox directory for the downloaded update was not found.
0x80246011 WU_E_DM_DOWNLOADFILEPATHUNKNOWN|The downloaded update has an unknown file path.
0x80246012 WU_E_DM_DOWNLOADFILEMISSING|One or more of the files for the downloaded update is missing.
0x80246013 WU_E_DM_UPDATEREMOVED|An attempt was made to access a downloaded update that has already been removed.
0x80246014 WU_E_DM_READRANGEFAILED|Windows Update couldn't find a needed portion of a downloaded update's file.
0x80246016 WU_E_DM_UNAUTHORIZED_NO_USER|The download failed because the client was denied authorization (no user signed in).
0x80246017 WU_E_DM_UNAUTHORIZED_LOCAL_USER|The download failed: the local user was denied authorization.
0x80246018 WU_E_DM_UNAUTHORIZED_DOMAIN_USER|The download failed: the domain user was denied authorization.
0x80246019 WU_E_DM_UNAUTHORIZED_MSA_USER|The download failed: the Microsoft account was denied authorization.
0x8024601A WU_E_DM_FALLINGBACKTOBITS|The download will continue with BITS.
0x8024601B WU_E_DM_DOWNLOAD_VOLUME_CONFLICT|Another caller requested the download to a different volume.
0x8024601C WU_E_DM_SANDBOX_HASH_MISMATCH|The hash of the update's sandbox does not match.
0x8024601D WU_E_DM_HARDRESERVEID_CONFLICT|The hard reserve ID specified conflicts with an ID from another caller.
0x8024601E WU_E_DM_DOSVC_REQUIRED|The update has to be downloaded through Delivery Optimization.
0x80246FFF WU_E_DM_UNEXPECTED|A download manager error not covered by another code.
0x80247001 WU_E_OL_INVALID_SCANFILE|An operation could not complete because the scan package was invalid.
0x80247002 WU_E_OL_NEWCLIENT_REQUIRED|An operation could not complete because the scan package requires a newer agent.
0x80247003 WU_E_INVALID_EVENT_PAYLOAD|An invalid event payload was specified.
0x80247004 WU_E_INVALID_EVENT_PAYLOADSIZE|The size of the event payload is invalid.
0x80247005 WU_E_SERVICE_NOT_REGISTERED|The service is not registered.
0x80247FFF WU_E_OL_UNEXPECTED|Search using the scan package failed.
0x80248000 WU_E_DS_SHUTDOWN|An operation failed because the Windows Update service is shutting down.
0x80248001 WU_E_DS_INUSE|An operation failed because the data store was in use.
0x80248002 WU_E_DS_INVALID|The current and expected states of the data store do not match.
0x80248003 WU_E_DS_TABLEMISSING|The data store is missing a table.
0x80248004 WU_E_DS_TABLEINCORRECT|The data store contains a table with unexpected columns.
0x80248005 WU_E_DS_INVALIDTABLENAME|A table could not be opened because the table is not in the data store.
0x80248006 WU_E_DS_BADVERSION|The current and expected versions of the data store do not match.
0x80248007 WU_E_DS_NODATA|The information requested is not in the data store.
0x80248008 WU_E_DS_MISSINGDATA|The data store is missing required information or has a NULL in a required column.
0x80248009 WU_E_DS_MISSINGREF|The data store is missing required information or has a reference to missing license terms.
0x8024800A WU_E_DS_UNKNOWNHANDLER|The update was not processed because its handler could not be recognized.
0x8024800B WU_E_DS_CANTDELETE|The update was not deleted because it is still referenced by other services.
0x8024800C WU_E_DS_LOCKTIMEOUTEXPIRED|The data store section could not be locked within the allotted time.
0x8024800D WU_E_DS_NOCATEGORIES|The category was not added because it has no parent categories.
0x8024800E WU_E_DS_ROWEXISTS|The row was not added because an existing row has the same primary key.
0x8024800F WU_E_DS_STOREFILELOCKED|The data store could not be initialized because it was locked by another process.
0x80248010 WU_E_DS_CANNOTREGISTER|The data store is not allowed to be registered with COM in the current process.
0x80248011 WU_E_DS_UNABLETOSTART|Could not create a data store object in another process.
0x80248013 WU_E_DS_DUPLICATEUPDATEID|The server sent the same update to the client with two different revision IDs.
0x80248014 WU_E_DS_UNKNOWNSERVICE|An operation did not complete because the service is not in the data store.
0x80248015 WU_E_DS_SERVICEEXPIRED|An operation did not complete because the registration of the service has expired.
0x80248016 WU_E_DS_DECLINENOTALLOWED|A request to hide an update was declined because it is a mandatory update.
0x80248017 WU_E_DS_TABLESESSIONMISMATCH|A table was not closed because it is not associated with the session.
0x80248018 WU_E_DS_SESSIONLOCKMISMATCH|A table was not closed because it is not associated with the session lock.
0x80248019 WU_E_DS_NEEDWINDOWSSERVICE|A request to remove the Windows Update service or to unregister it was declined.
0x8024801A WU_E_DS_INVALIDOPERATION|A request was declined because the operation is not allowed.
0x8024801B WU_E_DS_SCHEMAMISMATCH|The schema of the current data store and the schema of a table in a backup XML document do not match.
0x8024801C WU_E_DS_RESETREQUIRED|The data store requires a session reset; release the session and retry with a new session.
0x8024801D WU_E_DS_IMPERSONATED|A data store operation did not complete because it was requested with an impersonated identity.
0x80248FFF WU_E_DS_UNEXPECTED|A data store error not covered by another code.
0x80249001 WU_E_INVENTORY_PARSEFAILED|Parsing of the rule file failed.
0x80249002 WU_E_INVENTORY_GET_INVENTORY_TYPE_FAILED|Failed to get the requested inventory type from the server.
0x80249003 WU_E_INVENTORY_RESULT_UPLOAD_FAILED|Failed to upload inventory result to the server.
0x80249004 WU_E_INVENTORY_UNEXPECTED|There was an inventory error not covered by another code.
0x80249005 WU_E_INVENTORY_WMI_ERROR|A WMI error occurred when enumerating the instances for a particular class.
0x8024A000 WU_E_AU_NOSERVICE|Automatic Updates was unable to service incoming requests.
0x8024A002 WU_E_AU_NONLEGACYSERVER|The old version of Automatic Updates stopped because the WSUS server has been upgraded.
0x8024A003 WU_E_AU_LEGACYCLIENTDISABLED|The old version of Automatic Updates was disabled.
0x8024A004 WU_E_AU_PAUSED|Automatic Updates was unable to process incoming requests because it was paused.
0x8024A005 WU_E_AU_NO_REGISTERED_SERVICE|No unmanaged service is registered with Automatic Updates.
0x8024A006 WU_E_AU_DETECT_SVCID_MISMATCH|The default service registered with Automatic Updates changed during the search.
0x8024A007 WU_E_REBOOT_IN_PROGRESS|A system restart is in progress.
0x8024A008 WU_E_AU_OOBE_IN_PROGRESS|Out-of-box experience is still running.
0x8024AFFF WU_E_AU_UNEXPECTED|An Automatic Updates error not covered by another code.
0x8024C001 WU_E_DRV_PRUNED|A driver was skipped.
0x8024C002 WU_E_DRV_NOPROP_OR_LEGACY|A property for the driver could not be found, or it is a legacy driver.
0x8024C003 WU_E_DRV_REG_MISMATCH|The registry type read for the driver does not match the expected type.
0x8024C004 WU_E_DRV_NO_METADATA|The driver update is missing metadata.
0x8024C005 WU_E_DRV_MISSING_ATTRIBUTE|The driver update is missing a required attribute.
0x8024C006 WU_E_DRV_SYNC_FAILED|Driver synchronization failed.
0x8024C007 WU_E_DRV_NO_PRINTER_CONTENT|Information required for the synchronization of applicable printers is missing.
0x8024C008 WU_E_DRV_DEVICE_PROBLEM|After installing a driver update, the device reported a problem.
0x8024CFFF WU_E_DRV_UNEXPECTED|A driver error not covered by another code.
0x8024D001 WU_E_SETUP_INVALID_INFDATA|Windows Update Agent could not be updated because an INF file contains invalid information.
0x8024D002 WU_E_SETUP_INVALID_IDENTDATA|Windows Update Agent could not be updated because the wuident.cab file contains invalid information.
0x8024D003 WU_E_SETUP_ALREADY_INITIALIZED|Windows Update Agent could not be updated because of an internal error.
0x8024D004 WU_E_SETUP_NOT_INITIALIZED|Windows Update Agent could not be updated because setup initialization never completed.
0x8024D005 WU_E_SETUP_SOURCE_VERSION_MISMATCH|Windows Update Agent could not be updated because the versions in the INF do not match.
0x8024D006 WU_E_SETUP_TARGET_VERSION_GREATER|Windows Update Agent could not be updated because a newer version is already installed.
0x8024D007 WU_E_SETUP_REGISTRATION_FAILED|Windows Update Agent could not be updated because regsvr32.exe returned an error.
0x8024D009 WU_E_SETUP_SKIP_UPDATE|An update to the Windows Update Agent was skipped.
0x8024D00A WU_E_SETUP_UNSUPPORTED_CONFIGURATION|Windows Update Agent could not be updated because the current system configuration is not supported.
0x8024D00B WU_E_SETUP_BLOCKED_CONFIGURATION|Windows Update Agent could not be updated because the system is configured to block the update.
0x8024D00C WU_E_SETUP_REBOOT_TO_FIX|Windows Update Agent could not be updated because a restart of the system is required.
0x8024D00D WU_E_SETUP_IN_PROGRESS|Windows Update Agent setup is already running.
0x8024D00E WU_E_SETUP_REBOOTREQUIRED|Windows Update Agent setup package requires a reboot to complete installation.
0x8024D00F WU_E_SETUP_HANDLER_EXEC_FAILURE|Windows Update Agent could not be updated because the setup handler failed during execution.
0x8024D010 WU_E_SETUP_INVALID_REGISTRY_DATA|Windows Update Agent could not be updated because the registry contains invalid information.
0x8024D013 WU_E_SETUP_WRONG_SERVER_VERSION|Windows Update Agent could not be updated because the server does not contain update information for this version.
0x8024D014 WU_E_SETUP_DEFERRABLE_REBOOT_PENDING|Windows Update Agent is successfully updated, but a reboot is required to complete the setup.
0x8024D015 WU_E_SETUP_NON_DEFERRABLE_REBOOT_PENDING|Windows Update Agent is successfully updated, but a reboot is required to complete the setup.
0x8024D016 WU_E_SETUP_FAIL|Windows Update Agent could not be updated because of an unknown error.
0x8024DFFF WU_E_SETUP_UNEXPECTED|Windows Update Agent could not be updated because of an error not covered by another code.
0x8024E001 WU_E_EE_UNKNOWN_EXPRESSION|An expression evaluator operation could not be completed because an expression was unrecognized.
0x8024E002 WU_E_EE_INVALID_EXPRESSION|An expression evaluator operation could not be completed because an expression was invalid.
0x8024E003 WU_E_EE_MISSING_METADATA|An expression evaluator operation could not be completed because an expression contains an incorrect number of metadata nodes.
0x8024E004 WU_E_EE_INVALID_VERSION|An expression evaluator operation could not be completed because the version of the serialized expression data is invalid.
0x8024E005 WU_E_EE_NOT_INITIALIZED|The expression evaluator could not be initialized.
0x8024E006 WU_E_EE_INVALID_ATTRIBUTEDATA|An expression evaluator operation could not be completed because there was an invalid attribute.
0x8024E007 WU_E_EE_CLUSTER_ERROR|An expression evaluator operation could not be completed because the cluster state of the computer could not be determined.
0x8024EFFF WU_E_EE_UNEXPECTED|There was an expression evaluator error not covered by another code.
0x8024F001 WU_E_REPORTER_EVENTCACHECORRUPT|The event cache file was defective.
0x8024F002 WU_E_REPORTER_EVENTNAMESPACEPARSEFAILED|The XML in the event namespace descriptor could not be parsed.
0x8024F003 WU_E_INVALID_EVENT|The event is invalid.
0x8024F004 WU_E_SERVER_BUSY|The server rejected an event because the server was too busy.
0x8024F005 WU_E_CALLBACK_COOKIE_NOT_FOUND|The specified callback cookie is not found.
0x8024FFFF WU_E_REPORTER_UNEXPECTED|There was a reporter error not covered by another code.
0x800F0801 CBS_E_NOT_INITIALIZED|The servicing session was not initialized.
0x800F0802 CBS_E_ALREADY_INITIALIZED|The servicing session was already initialized.
0x800F0803 CBS_E_INVALID_PARAMETER|An invalid parameter was passed to servicing.
0x800F0804 CBS_E_OPEN_FAILED|Servicing could not open the package.
0x800F0805 CBS_E_INVALID_PACKAGE|The update package was not a valid servicing package.
0x800F0806 CBS_E_PENDING|The operation could not complete because a restart is pending.
0x800F0807 CBS_E_NOT_INSTALLABLE|The package is not installable.
0x800F0808 CBS_E_IMAGE_NOT_ACCESSIBLE|The Windows image could not be accessed.
0x800F0809 CBS_E_ARRAY_ELEMENT_MISSING|An element in a servicing array is missing.
0x800F080A CBS_E_REESTABLISH_SESSION|The servicing session must be re-established.
0x800F080B CBS_E_PROPERTY_NOT_AVAILABLE|A requested package property is not available.
0x800F080C CBS_E_UNKNOWN_UPDATE|The named update or feature is not recognized.
0x800F080D CBS_E_MANIFEST_INVALID_ITEM|A package manifest contains an invalid item.
0x800F080E CBS_E_MANIFEST_VALIDATION_DUPLICATE_ATTRIBUTES|A package manifest has duplicate attributes.
0x800F080F CBS_E_MANIFEST_VALIDATION_DUPLICATE_ELEMENT|A package manifest has a duplicate element.
0x800F0810 CBS_E_MANIFEST_VALIDATION_MISSING_REQUIRED_ATTRIBUTES|A package manifest is missing required attributes.
0x800F0811 CBS_E_MANIFEST_VALIDATION_MISSING_REQUIRED_ELEMENTS|A package manifest is missing required elements.
0x800F0812 CBS_E_MANIFEST_VALIDATION_UPDATES_PARENT_MISSING|A package manifest refers to a parent update that is missing.
0x800F0813 CBS_E_INVALID_INSTALL_STATE|The package is in an invalid install state.
0x800F0814 CBS_E_INVALID_CONFIG_VALUE|An invalid servicing configuration value was found.
0x800F0815 CBS_E_INVALID_CARDINALITY|Invalid cardinality in servicing metadata.
0x800F0816 CBS_E_DPX_JOB_STATE_SAVED|The package expander job state was saved; the operation must resume.
0x800F0817 CBS_E_PACKAGE_DELETED|The package was deleted.
0x800F0818 CBS_E_IDENTITY_MISMATCH|The package identity does not match.
0x800F0819 CBS_E_DUPLICATE_UPDATENAME|Two updates in the package have the same name.
0x800F081A CBS_E_INVALID_DRIVER_OPERATION_KEY|An invalid driver operation key was found.
0x800F081B CBS_E_UNEXPECTED_PROCESSOR_ARCHITECTURE|The package is for a different processor architecture.
0x800F081C CBS_E_EXCESSIVE_EVALUATION|Servicing hit too many evaluations.
0x800F081D CBS_E_CYCLE_EVALUATION|A dependency cycle was found while evaluating packages.
0x800F081E CBS_E_NOT_APPLICABLE|The package is not applicable to this image.
0x800F081F CBS_E_SOURCE_MISSING|The source files for the package or file could not be found.
0x800F0820 CBS_E_CANCEL|The servicing operation was cancelled.
0x800F0821 CBS_E_ABORT|The servicing operation was aborted (often a timeout).
0x800F0822 CBS_E_ILLEGAL_COMPONENT_UPDATE|An illegal component update was attempted.
0x800F0823 CBS_E_NEW_SERVICING_STACK_REQUIRED|A newer servicing stack is required to install this package.
0x800F0824 CBS_E_SOURCE_NOT_IN_LIST|The source is not in the list of allowed sources.
0x800F0825 CBS_E_CANNOT_UNINSTALL|The package cannot be uninstalled.
0x800F0826 CBS_E_PENDING_VICTIM|The package failed because of another pending operation.
0x800F0827 CBS_E_STACK_SHUTDOWN_REQUIRED|The servicing stack must shut down to continue.
0x800F0828 CBS_E_INSUFFICIENT_DISK_SPACE|There is not enough disk space to install the package.
0x800F0829 CBS_E_AC_POWER_REQUIRED|The device must be on AC power to install the package.
0x800F082A CBS_E_STACK_UPDATE_FAILED_REBOOT_REQUIRED|A servicing stack update failed and a restart is required.
0x800F082C CBS_E_DEPENDENT_FAILURE|A package the update depends on failed.
0x800F082D CBS_E_PAC_ERROR|A package applicability check failed.
0x800F0831 CBS_E_STORE_CORRUPTION|The component store is corrupted: the manifest of a previous package is missing.
0x800F0900 CBS_E_XML_PARSER_FAILURE|Unexpected internal XML parser error.
0x800F0901 CBS_E_MANIFEST_VALIDATION_MULTIPLE_UPDATE_COMPONENT_ON_SAME_FAMILY_NOT_ALLOWED|A manifest has multiple updates for the same component family.
0x800F0902 CBS_E_BUSY|The servicing stack is busy with another operation.
0x800F0903 CBS_E_INVALID_RECALL|An invalid recall was requested.
0x800F0904 CBS_E_MORE_THAN_ONE_ACTIVE_EDITION|More than one active edition was found.
0x800F0905 CBS_E_NO_ACTIVE_EDITION|No active edition was found.
0x800F0906 CBS_E_DOWNLOAD_FAILURE|The source files could not be downloaded (Feature on Demand or corruption repair).
0x800F0907 CBS_E_GROUPPOLICY_DISALLOWED|Group Policy prevents downloading the content.
0x800F0908 CBS_E_METERED_NETWORK|The download was blocked because the network is metered.
0x800F0909 CBS_E_PUBLIC_OBJECT_LEAK|A servicing object leaked.
0x800F090B CBS_E_REPAIR_PACKAGE_CORRUPT|The repair package is corrupt.
0x800F090C CBS_E_COMPONENT_NOT_INSTALLED_BY_CBS|The component was not installed by servicing.
0x800F090D CBS_E_MISSING_PACKAGE_MAPPING_INDEX|The package mapping index is missing.
0x800F090E CBS_E_EMPTY_PACKAGE_MAPPING_INDEX|The package mapping index is empty.
0x800F090F CBS_E_WINDOWS_UPDATE_SEARCH_FAILURE|Servicing could not search Windows Update.
0x800F0910 CBS_E_WINDOWS_AUTOMATIC_UPDATE_SETTING_DISALLOWED|Automatic update settings do not allow the operation.
0x800F0920 CBS_E_HANG_DETECTED|Servicing detected a hang.
0x800F0921 CBS_E_PRIMITIVES_FAILED|Processing primitive operations failed.
0x800F0922 CBS_E_INSTALLERS_FAILED|Processing advanced installers and generic commands failed.
0x800F0923 CBS_E_SAFEMODE_ENTERED|Servicing operations are not allowed in safe mode.
0x800F0924 CBS_E_SESSIONS_LEAKED|Servicing sessions were leaked.
0x800F0925 CBS_E_INVALID_EXECUTESTATE|The servicing execute state is invalid.
0x800F0940 CBS_E_WUSUS_MAPPING_UNAVAILABLE|The WSUS mapping for the package is unavailable.
0x800F0941 CBS_E_WU_MAPPING_UNAVAILABLE|The Windows Update mapping for the package is unavailable.
0x800F0942 CBS_E_WUSUS_BYPASS_MAPPING_UNAVAILABLE|The WSUS bypass mapping is unavailable.
0x800F0943 CBS_E_WUSUS_MISSING_PACKAGE_MAPPING_INDEX|The WSUS package mapping index is missing.
0x800F0944 CBS_E_WU_MISSING_PACKAGE_MAPPING_INDEX|The Windows Update package mapping index is missing.
0x800F0945 CBS_E_WUSUS_BYPASS_MISSING_PACKAGE_MAPPING_INDEX|The WSUS bypass package mapping index is missing.
0x800F0946 CBS_E_SOURCE_MISSING_FROM_WUSUS_CAB|The source is missing from the WSUS cab.
0x800F0947 CBS_E_SOURCE_MISSING_FROM_WUSUS_EXPRESS|The source is missing from the WSUS express package.
0x800F0948 CBS_E_SOURCE_MISSING_FROM_WU_CAB|The source is missing from the Windows Update cab.
0x800F0949 CBS_E_SOURCE_MISSING_FROM_WU_EXPRESS|The source is missing from the Windows Update express package.
0x800F094A CBS_E_SOURCE_MISSING_FROM_WUSUS_BYPASS_CAB|The source is missing from the WSUS bypass cab.
0x800F094B CBS_E_SOURCE_MISSING_FROM_WUSUS_BYPASS_EXPRESS|The source is missing from the WSUS bypass express package.
0x800F094C CBS_E_3RD_PARTY_MAPPING_UNAVAILABLE|The third-party mapping is unavailable.
0x800F094D CBS_E_3RD_PARTY_MISSING_PACKAGE_MAPPING_INDEX|The third-party package mapping index is missing.
0x800F094E CBS_E_SOURCE_MISSING_FROM_3RD_PARTY_CAB|The source is missing from the third-party cab.
0x800F094F CBS_E_SOURCE_MISSING_FROM_3RD_PARTY_EXPRESS|The source is missing from the third-party express package.
0x800F0950 CBS_E_INVALID_WINDOWS_UPDATE_COUNT|An invalid Windows Update count (often seen when .NET 3.5 or a FoD cannot get its source).
0x800F0951 CBS_E_INVALID_NO_PRODUCT_REGISTERED|No product is registered.
0x800F0952 CBS_E_INVALID_ACTION_LIST_PACKAGE_COUNT|Invalid package count in the action list.
0x800F0953 CBS_E_INVALID_ACTION_LIST_INSTALL_REASON|Invalid install reason in the action list.
0x800F0954 CBS_E_INVALID_WINDOWS_UPDATE_COUNT_WSUS|Invalid Windows Update count when using WSUS (FoD or repair content blocked).
0x800F0955 CBS_E_INVALID_PACKAGE_REQUEST_ON_MULTILINGUAL_FOD|An invalid package request on a multilingual Feature on Demand.
0x800F0980 PSFX_E_DELTA_NOT_SUPPORTED_FOR_COMPONENT|Delta updates are not supported for this component.
0x800F0981 PSFX_E_REVERSE_DELTA_MISSING|The reverse delta needed to roll back a component is missing.
0x800F0982 PSFX_E_MATCHING_COMPONENT_NOT_FOUND|The matching component for hydration could not be identified.
0x800F0983 PSFX_E_MATCHING_COMPONENT_DIRECTORY_MISSING|The matching component directory is missing from the component store.
0x800F0984 PSFX_E_MATCHING_BINARY_MISSING|The matching component directory exists but the binary is missing.
0x800F0985 PSFX_E_APPLY_REVERSE_DELTA_FAILED|Applying a reverse delta failed.
0x800F0986 PSFX_E_APPLY_FORWARD_DELTA_FAILED|Applying a forward delta failed.
0x800F0987 PSFX_E_NULL_DELTA_HYDRATION_FAILED|Hydrating a null delta failed.
0x800F0988 PSFX_E_INVALID_DELTA_COMBINATION|An invalid delta combination was found.
0x800736B0 ERROR_SXS_SECTION_NOT_FOUND|The requested section was not present in the activation context.
0x800736B1 ERROR_SXS_CANT_GEN_ACTCTX|The application failed to start because its side-by-side configuration is incorrect.
0x800736B3 ERROR_SXS_ASSEMBLY_NOT_FOUND|The referenced assembly is not installed.
0x800736B4 ERROR_SXS_MANIFEST_FORMAT_ERROR|The manifest file does not begin with the required tag and format information.
0x800736B5 ERROR_SXS_MANIFEST_PARSE_ERROR|The manifest file contains one or more syntax errors.
0x800736CC ERROR_SXS_FILE_HASH_MISMATCH|A component's file does not match the verification information in its manifest.
0x80073701 ERROR_SXS_ASSEMBLY_MISSING|The referenced assembly could not be found.
0x8007370A ERROR_SXS_INVALID_IDENTITY_ATTRIBUTE_VALUE|The value of an identity attribute is out of range.
0x8007370B ERROR_SXS_INVALID_IDENTITY_ATTRIBUTE_NAME|The name of an identity attribute is out of range.
0x8007370D ERROR_SXS_IDENTITY_PARSE_ERROR|An identity string is malformed (often a corrupt manifest).
0x80073712 ERROR_SXS_COMPONENT_STORE_CORRUPT|The component store is in an inconsistent state.
0x80073713 ERROR_ADVANCED_INSTALLER_FAILED|An advanced installer failed during setup or servicing.
0x80073714 ERROR_XML_ENCODING_MISMATCH|The character encoding in the XML declaration did not match the encoding used in the document.
0x80073715 ERROR_SXS_MANIFEST_IDENTITY_SAME_BUT_CONTENTS_DIFFERENT|The identities of the manifests are identical but their contents are different.
0x80073716 ERROR_SXS_IDENTITIES_DIFFERENT|The component identities are different.
0x80073717 ERROR_SXS_ASSEMBLY_IS_NOT_A_DEPLOYMENT|The assembly is not a deployment.
0x80073718 ERROR_SXS_FILE_NOT_PART_OF_ASSEMBLY|The file is not a part of the assembly.
0x80073719 ERROR_SXS_MANIFEST_TOO_BIG|The size of the manifest exceeds the maximum allowed.
0x8007371A ERROR_SXS_SETTING_NOT_REGISTERED|The setting is not registered.
0x8007371B ERROR_SXS_TRANSACTION_CLOSURE_INCOMPLETE|One or more required members of the transaction are not present.
0x8007371C ERROR_SMI_PRIMITIVE_INSTALLER_FAILED|The SMI primitive installer failed during setup or servicing.
0x8007371D ERROR_GENERIC_COMMAND_FAILED|A generic command executable returned a result that indicates failure.
0x8007371E ERROR_SXS_FILE_HASH_MISSING|A component is missing file verification information in its manifest.
0x800705B9 ERROR_XML_PARSE_ERROR|Unable to read from or write to the XML data (a corrupt manifest or metadata file).
0x80070246 ERROR_ILLEGAL_CHARACTER|An invalid character was found in text content (corrupt metadata).
0x800B0100 TRUST_E_NOSIGNATURE|No signature was present in the subject.
0x80092003 CRYPT_E_FILE_ERROR|An error occurred while reading or writing to a file.
0x80072F05 ERROR_INTERNET_SEC_CERT_DATE_INVALID|The server certificate date is invalid (check the clock).
0x80072F06 ERROR_INTERNET_SEC_CERT_CN_INVALID|The server certificate name does not match (TLS interception).
0x80072F0D ERROR_INTERNET_INVALID_CA|The certificate authority is unknown (root certificates or TLS interception).
0x80072F19 ERROR_INTERNET_SEC_CERT_REV_FAILED|Certificate revocation could not be checked (CRL or OCSP blocked).
0x80072F76 ERROR_HTTP_HEADER_NOT_FOUND|The requested header was not found.
0x80072F78 ERROR_HTTP_INVALID_SERVER_RESPONSE|The server returned an invalid or unrecognized response (often a proxy).
0x80072EE6 ERROR_INTERNET_UNRECOGNIZED_SCHEME|The URL uses an unrecognized scheme.
0x80072EFF ERROR_INTERNET_CONNECTION_RESET|The connection with the server was reset.
0x80072F7D ERROR_INTERNET_SECURITY_CHANNEL_ERROR|A security channel error occurred (TLS settings).
0x80D02002 DO_E_DOWNLOAD_NO_PROGRESS|Delivery Optimization made no download progress within the time limit.
0x80D05001 DO_E_HTTP_BLOCKSIZE_MISMATCH|Delivery Optimization got an unexpected block size from the server (often a proxy).
'@

$script:UFErrorNames = @{}
foreach ($line in ($script:UFErrorNameText -split "`r?`n")) {
    if ($line -match '^(0x[0-9A-F]{8})\s+(\S+)\|(.+)$') { $script:UFErrorNames[$Matches[1]] = @{ Name = $Matches[2]; Meaning = $Matches[3].Trim() } }
}

# Range rules: first match wins. Each gives a category, a likely cause and first repairs for any code in the range.
$script:UFErrorRanges = @(
    @{ Prefix = '0x8024C'; Category = 'Driver';        Cause = 'A driver update offered by Windows Update failed. Repairs do not fix driver offers.'; Repairs = @('HideUpdate') }
    @{ Prefix = '0x80248'; Category = 'Cache';         Cause = 'The Windows Update datastore (DataStore.edb) is damaged or locked.'; Repairs = @('ResetComponents') }
    @{ Prefix = '0x80246'; Category = 'Network';       Cause = 'The download manager (BITS or Delivery Optimization) failed.'; Repairs = @('BitsQueue', 'ResetComponents') }
    @{ Prefix = '0x80244'; Category = 'Network';       Cause = 'Talking to the update server failed: network, proxy, TLS or the WSUS server.'; Repairs = @('WinHttpProxy', 'Tls', 'TimeSync') }
    @{ Prefix = '0x80245'; Category = 'Network';       Cause = 'The update service redirector could not be refreshed.'; Repairs = @('ResetComponents') }
    @{ Prefix = '0x80242'; Category = 'Installer';     Cause = 'The update handler could not install the package; usually servicing (component store) trouble.'; Repairs = @('ManifestRepair', 'ResetComponents') }
    @{ Prefix = '0x80241'; Category = 'Installer';     Cause = 'Windows Installer (MSI) is not working correctly.'; Repairs = @('Services', 'ResetComponents') }
    @{ Prefix = '0x8024A'; Category = 'Services';      Cause = 'Automatic Updates (Windows Update service) is not responding.'; Repairs = @('Services', 'ResetComponents') }
    @{ Prefix = '0x8024D'; Category = 'Agent';         Cause = 'The Windows Update Agent could not update itself.'; Repairs = @('ResetComponents', 'ManifestRepair') }
    @{ Prefix = '0x8024'; Category = 'Agent';          Cause = 'A Windows Update Agent error. Resetting the update components is the usual first fix.'; Repairs = @('ResetComponents') }
    @{ Prefix = '0x800F09'; Category = 'ComponentStore'; Cause = 'A servicing (CBS/PSFX) failure, usually component store damage or a missing repair source.'; Repairs = @('ManifestRepair', 'Sfc') }
    @{ Prefix = '0x800F08'; Category = 'ComponentStore'; Cause = 'A servicing (CBS) failure, usually component store damage.'; Repairs = @('ManifestRepair', 'Sfc') }
    @{ Prefix = '0x800736'; Category = 'ComponentStore'; Cause = 'A side-by-side (SxS) manifest or assembly problem.'; Repairs = @('ManifestRepair', 'Sfc') }
    @{ Prefix = '0x800737'; Category = 'ComponentStore'; Cause = 'A side-by-side (SxS) component store problem.'; Repairs = @('ManifestRepair', 'Sfc') }
    @{ Prefix = '0x80072'; Category = 'Network';       Cause = 'A WinINet/WinHTTP network error reaching the update service.'; Repairs = @('WinHttpProxy', 'Tls', 'RootCerts') }
    @{ Prefix = '0x8019';  Category = 'Network';       Cause = 'BITS got an HTTP error from the server or proxy.'; Repairs = @('BitsQueue', 'WinHttpProxy') }
    @{ Prefix = '0x8020';  Category = 'Network';       Cause = 'A BITS transfer error.'; Repairs = @('BitsQueue', 'ResetComponents') }
    @{ Prefix = '0x80D0';  Category = 'Network';       Cause = 'A Delivery Optimization download error.'; Repairs = @('ResetComponents', 'WinHttpProxy') }
    @{ Prefix = '0x800B';  Category = 'Crypto';        Cause = 'A certificate trust error: clock, root certificates or TLS interception.'; Repairs = @('TimeSync', 'RootCerts') }
    @{ Prefix = '0x8009';  Category = 'Crypto';        Cause = 'A cryptography or catalog error.'; Repairs = @('ResetComponents', 'RootCerts') }
    @{ Prefix = '0xC19';   Category = 'Setup';         Cause = 'A Windows Setup (feature update) failure.'; Repairs = @('SetupDiag') }
    @{ Prefix = '0x8007';  Category = 'Win32';         Cause = 'A Windows system error during update processing.'; Repairs = @('ResetComponents') }
)

function Get-UFErrorRange {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Code)
    foreach ($r in $script:UFErrorRanges) { if ($Code.StartsWith($r.Prefix, [StringComparison]::OrdinalIgnoreCase)) { return $r } }
    $null
}

function Get-UFSystemMessage {
    <#
    .SYNOPSIS
    The Windows message text for a Win32-facility HRESULT, when running on Windows.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [uint32] $HResult)
    if (-not (Test-UFIsWindows)) { return $null }
    if ((($HResult -shr 16) -band 0x1FFF) -ne 7) { return $null }
    try {
        $m = (New-Object System.ComponentModel.Win32Exception ([int] ($HResult -band 0xFFFF))).Message
        if ($m -and $m -notmatch '^Unknown error') { return $m }
    } catch { Write-Verbose "$_" }
    $null
}
