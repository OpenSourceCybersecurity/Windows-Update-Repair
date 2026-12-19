# OS Windows Update Repair

**Free, open source diagnosis and repair for broken Windows Update.** For sysadmins and help desks who are tired of running the same ten commands from a forum post and hoping.

It finds out *why* updates are failing on a machine, picks only the repairs that fix that cause, runs them in a safe order, checks the result, and can put back what it changed. One PowerShell script, no install, no telemetry. The only outside service it talks to is Microsoft's own (Windows Update and the Microsoft Update Catalog), and only when a repair needs files.

**Supported: Windows 11 and Windows Server 2022 or later.** Older Windows is refused.

Project home: [opensourcecybersecurity.com](https://opensourcecybersecurity.com)

## Quick start

From an elevated PowerShell on the broken machine:

```powershell
# Which updates are missing, why is each one failing, fix that, install them, and show what is left.
.\WindowsUpdateRepair.ps1 -Check

# Same check without changing anything: the missing updates, why, and the plan.
.\WindowsUpdateRepair.ps1 -Check -DryRun

# Diagnose only (read-only). Prints findings, a verdict and the repair plan, and saves an HTML report.
.\WindowsUpdateRepair.ps1

# See every step the repair would take, without changing anything.
.\WindowsUpdateRepair.ps1 -Fix -DryRun

# Run the plan (asks once).
.\WindowsUpdateRepair.ps1 -Fix

# Changed your mind? Put back everything the last run changed.
.\WindowsUpdateRepair.ps1 -Undo
```

If script execution is blocked, run it once with `powershell -ExecutionPolicy Bypass -File .\WindowsUpdateRepair.ps1`.

## Check: missing updates and why they fail

`-Check` starts from the updates instead of from the machine:

1. **What is missing.** It asks the Windows Update Agent for every update that is not installed yet (drivers too with `-IncludeDrivers`). If that search itself fails, the search error is the first thing it fixes.
2. **Why each one is not installed.** Each missing update is matched by KB (or title) against the install history. An update that keeps failing gets its last error code, how often it failed and what that code means. An update that never failed gets the reason it is waiting, taken from the diagnosis: a pending restart, paused updates, Automatic Updates turned off, a metered connection, a full disk, a broken service or a blocker. Failures from before the update last installed are ignored.
3. **Repair based on why.** The codes of the failing updates go into the same planner as a normal diagnosis, so a manifest error (`0x800F081F`) leads to `ManifestRepair`, a corrupt store to `ResetComponents`, and so on. It asks once.
4. **Install.** The missing updates are downloaded and installed through the Windows Update Agent, with a result per update.
5. **Confirm.** It searches again and shows each update as installed, installed (restart needed), still failing with the new reason, or still missing, plus next steps for anything left (for example `-Fix -CatalogKB` for a cumulative update that still fails through Windows Update).

```powershell
.\WindowsUpdateRepair.ps1 -Check                  # full check, repair and install
.\WindowsUpdateRepair.ps1 -Check -DryRun          # read-only
.\WindowsUpdateRepair.ps1 -Check -NoInstall       # repair the causes, leave installing to Windows Update
.\WindowsUpdateRepair.ps1 -Check -Level Deep -Yes # allow Deep repairs, no prompt
.\WindowsUpdateRepair.ps1 -Check -BypassWsus      # WSUS client: get the updates from Microsoft instead
```

### WSUS clients

Repairs work on a WSUS client without touching its WSUS settings: `ManifestRepair` and `CatalogInstall` download what they need straight from the Microsoft Update Catalog, and `-Source` takes an ISO. When the WSUS server is down, has not approved an update, or does not host it, `-BypassWsus` (with `-Check` or `-Install`) gets the updates from Microsoft instead:

1. The WSUS settings it changes (`UseWUServer`, and `DoNotConnectToWindowsUpdateInternetLocations` if set) are written to `C:\ProgramData\WindowsUpdateRepair\wsus-bypass.json` first.
2. WSUS is switched off and Windows Update restarted, only for the search and the install.
3. The settings are put back, and Windows Update restarted, as soon as that finishes, even if it failed.
4. If the run is killed, the next run of the tool (any `-Fix`, `-Check`, `-Install` or `-Undo`) switches WSUS back first, and the diagnosis warns about it. Domain Group Policy also puts the settings back at its next refresh.

This installs what Microsoft offers, including updates your WSUS administrator has not approved. With `-DryRun` it only asks Microsoft, without changing any setting (a server that also blocks Windows Update by policy answers `0x8024002E` there).

The HTML and JSON report (in `C:\ProgramData\WindowsUpdateRepair\reports\`) has a table of every missing update with its result and reason. The script exits with 1 if any update is still missing afterwards.

## What it checks

| Area | What it looks at |
|---|---|
| Failure codes | Install history from the Windows Update Agent (exact HRESULT per update) and WindowsUpdateClient and Setup event logs, grouped and counted. Each code is decoded with its likely cause and fix. |
| Services | Windows Update, BITS, Cryptographic Services, Windows Installer, Modules Installer, Update Orchestrator, Delivery Optimization, Medic, RPC and Event Log: missing, disabled or wrong start mode. |
| Component store | `DISM /CheckHealth`, then `CBS.log` read line by line: corrupt or missing manifests, payloads, `.mum` and `.cat` files, `Store corruption, manifest missing for package` (`0x800F0831`), unfixed items from the last scan, and the build each damaged component belongs to. Packages stuck as install pending, uninstall pending or partially installed. |
| Pending restart | CBS, Windows Update, pending file renames and `pending.xml`. |
| Disk and memory | Free space on the system drive, size of the download cache and of `DataStore.edb`, a page file that is turned off or tiny (`0x8007000E`, `0x800705AF`), and memory that is nearly exhausted. |
| Policy and WSUS | WSUS server, blocked Microsoft Update, paused updates, Automatic Updates off, broken WSUS policy, whether DISM can get repair files at all, feature updates pinned to a version (and whether that version is out of support), a Windows 10 product version on Windows 11, and deferral days. |
| Network | DNS and TCP to the update endpoints (or your WSUS server), the machine-wide WinHTTP proxy, update servers blocked in the `hosts` file, and TLS 1.2 or 1.3 switched off for WinHTTP or SCHANNEL. |
| Services, deeper | Broken service registrations (wrong `ImagePath`, `ServiceDll` or account for Windows Update, BITS, Update Orchestrator, Cryptographic Services, Modules Installer) and disabled update scheduled tasks. |
| Feature updates | `setupact.log` and `setuperr.log` from the last upgrade attempt, with the extended code (`0xC1900101 - 0x4000D`) and the phase it failed in. EFI system partition too full to upgrade. |
| Repeat failures | The same update failing again and again. A driver offer gets hidden; a cumulative update gets installed straight from the Microsoft Update Catalog. |
| Update blockers | "Stop Windows Update" leftovers: Image File Execution Options hijacks of update programs, outbound firewall rules that block the update services, update servers that a DNS filter or hosts file answers with 0.0.0.0, and a metered connection. |
| Support status | Whether this Windows version still gets monthly updates (by edition: Home and Pro, Enterprise and Education, LTSC, Server), and feature updates held back by a Microsoft safeguard hold or by missing hardware requirements (TPM, Secure Boot, CPU). |
| Secure Boot | Whether the 2023 Secure Boot certificates and boot manager are applied (Microsoft's 2011 certificates expire in 2026), with the TPM-WMI events that say why not: firmware errors, BitLocker, a vulnerable boot manager, or a pending restart. |
| Defender | Microsoft Defender security intelligence and platform updates (`KB2267602`, `KB4052623`) failing in Windows Update. |
| Clock | Skew against a Microsoft endpoint (TLS and signatures fail when the clock is off). |
| Interference | Third-party security software, WinRE status for `0x80070643`. |

Every finding has a severity, the evidence behind it, and the repairs and manual steps it calls for. Findings are likely causes from local evidence, not certainties.

## Repairs

Repairs come in three levels. `-Level Standard` is the default; Deep repairs only run when you ask for them. "Manual" repairs only run when you name them with `-Only`; `-All` leaves them out.

| Repair | Level | Undo | What it does |
|---|---|---|---|
| `Services` | Safe | yes | Restores default start modes of disabled update services and starts the core ones. |
| `ServiceRegistry` | Deep | yes | Rewrites a broken service registration (`ImagePath`, `ServiceDll`, account) to the Windows default, after a registry export. |
| `UpdateTasks` | Standard | yes | Re-enables the Update Orchestrator and Windows Update scheduled tasks. |
| `TimeSync` | Safe | no | Starts Windows Time and forces a resync. Never changes the time source on a domain member. |
| `RootCerts` | Standard | yes | Refreshes trusted root certificates from Windows Update (`certutil -generateSSTFromWU`). |
| `Tls` | Standard | yes | Turns TLS 1.2 and 1.3 back on for WinHTTP and SCHANNEL clients. |
| `HostsFile` | Standard | yes | Comments out `hosts` entries that block update servers, after a backup. |
| `WinHttpProxy` | Deep | yes | Resets a stale machine-wide WinHTTP proxy. |
| `ServiceSecurity` | Deep | yes | Resets BITS and Windows Update service permissions to the Windows defaults. |
| `BitsQueue` | Safe | yes | Cancels BITS jobs and moves the BITS queue aside. |
| `DefenderUpdate` | Safe | no | Clears Defender's cached dynamic signatures and updates through Defender's own client (`MpCmdRun`), falling back to the Microsoft Malware Protection Center and then Microsoft Update, and waits for an update that is already running. Failures name the HRESULT, not just MpCmdRun's exit code 2. |
| `WsusIdentity` | Standard, manual | yes | Resets `SusClientId` for cloned machines sharing one WSUS identity. |
| `PolicyReset` | Deep, manual | yes | Exports and clears local Windows Update policy. |
| `ResetComponents` | Standard | yes | Stops services, renames `SoftwareDistribution` and `catroot2` (kept as backups), clears BITS, starts services. |
| `FreeSpace` | Standard | no | Empties the update download cache and the Delivery Optimization cache. |
| `PageFile` | Standard | yes | Turns automatic page file management back on (after a restart), so big updates, DISM and SFC do not run out of memory. |
| `TxfReset` | Deep | no | Resets the NTFS transaction log at next boot (`0x80071A91`). |
| `DismRestore` | Standard | no | `DISM /RestoreHealth`, from Windows Update or your `-Source`. |
| `ManifestRepair` | Standard | no | Fixes broken manifests, payloads and package metadata. See below. |
| `Sfc` | Standard | no | `sfc /scannow`, after DISM. |
| `ComponentCleanup` | Standard | no | `DISM /StartComponentCleanup` (never `/ResetBase`, so updates stay uninstallable). |
| `IfeoCleanup` | Standard | yes | Removes Image File Execution Options "Debugger" hijacks of update programs (wuauclt, UsoClient, TiWorker, DISM and others). |
| `FirewallRules` | Standard | yes | Disables local outbound firewall rules that block the update services or programs. Group Policy rules are reported, not changed. |
| `CatalogInstall` | Standard | no | Downloads a cumulative update that keeps failing (or `-CatalogKB`) and its checkpoint update from the Microsoft Update Catalog and installs it with DISM, after the store is repaired. |
| `HideUpdate` | Standard | yes | Hides an update that keeps failing so the rest can install (`-HideKB`, or the repeat failures it finds). |
| `SetupDiag` | Safe | no | Downloads Microsoft SetupDiag (signature checked) and runs it on a failed feature update. |
| `SecureBootCerts` | Deep, manual | no | Asks Windows to apply the 2023 Secure Boot certificates and boot manager now (the documented `AvailableUpdates = 0x5944` trigger and the `Secure-Boot-Update` task). Writes to firmware; back up the BitLocker recovery key first. Refuses when Group Policy or Intune manages it. |
| `InPlaceRepair` | Deep, manual | no | Last resort: in-place repair upgrade from Windows media of the same build and edition. Keeps apps and files. Never restarts by itself. |
| `Rescan` | Safe | no | Always last: runs a real update search to prove the agent works end to end. |

### When the manifest in an update is broken

`ManifestRepair` is what runs for `0x80073712`, `0x800F081F`, `0x800F0831`, `0x800F0922`, `0x80073701`, `0x800736CC` and the rest of the component store codes. It works in passes and stops as soon as the store is healthy:

1. `DISM /ScanHealth`, then reads `CBS.log` to list every damaged manifest, payload, `.mum` or `.cat`, and the Windows build and update (KB) each one came from.
2. `DISM /RestoreHealth` from Windows Update.
3. If files are still missing, it finds the exact cumulative update for each damaged build (from Microsoft's Windows release information pages), downloads it from the Microsoft Update Catalog (Microsoft signature checked), expands it, and repairs from it with `/Source ... /LimitAccess`. Checkpoint updates on 24H2 and Server 2025 are handled.
4. If a package's own manifest is missing (`0x800F0831`), it re-adds that package from the downloaded update.
5. Scans again. If damage is left, it tells you so and points to `InPlaceRepair`.

`-Source` accepts an ISO, `install.wim` or `install.esd` (with `:index`), an `.msu` or `.cab`, or a folder. `-NoDownload` keeps it offline.

`.\WindowsUpdateRepair.ps1 -ListRepairs` prints this list from the code.

## Safety

- **Diagnosis is read-only.** Nothing changes unless you pass `-Fix`.
- **Dry run.** `-DryRun` logs every step it would take and changes nothing.
- **Only what's needed.** The plan comes from the findings. `-Only`, `-Exclude` and `-All` override it.
- **Restart first.** With a restart pending, only Safe repairs run unless you pass `-IgnorePendingReboot`.
- **No collisions.** DISM, SFC, cleanup, catalog installs and repair installs wait (up to 30 minutes) while another DISM, an update install, a feature update or an MSI install is running.
- **Undo.** Every reversible change (renamed folders, moved files, service start modes and permissions, registry exports, proxy) is written to an undo manifest *before* the next step runs, so even an interrupted run can be undone. `-Undo -ListRuns` lists runs.
- **Restore point.** A system restore point is made before Standard or Deep repairs where Windows allows it (`-NoRestorePoint` to skip).
- **Before and after.** After repairs the tool diagnoses again and reports the verdict before and after.
- **Only Microsoft-signed downloads.** Updates from the Microsoft Update Catalog and SetupDiag are used only if their Authenticode signature is valid and from Microsoft. `-NoDownload` turns downloading off. A download is refused if the drive lacks room to unpack it (a December 2026 Server 2025 update was 2.4 GB and unpacked to 6.8 GB), and the files are deleted when the repair ends.
- **No surprises.** It never restarts the computer, never runs `/ResetBase`, never deletes your backups, and never sends anything about your machine anywhere.

Each run lives in `C:\ProgramData\WindowsUpdateRepair\runs\<run id>\` with the log, undo manifest, backups and an HTML and JSON report.

## More examples

```powershell
# What does this code mean, and what fixes it?
.\WindowsUpdateRepair.ps1 -Explain 0x800f0922

# Broken manifests or payloads: repair the component store (downloads the matching update if needed).
.\WindowsUpdateRepair.ps1 -Fix -Only ManifestRepair

# Same, offline, from an ISO of the same Windows version.
.\WindowsUpdateRepair.ps1 -Fix -Only ManifestRepair -Source D:\Win11_24H2_English_x64.iso -NoDownload

# Run specific repairs only, no prompt.
.\WindowsUpdateRepair.ps1 -Fix -Only ResetComponents,ManifestRepair,Sfc -Yes

# A cumulative update keeps failing through Windows Update: install it straight from the Microsoft Update Catalog.
.\WindowsUpdateRepair.ps1 -Fix -CatalogKB KB5048667

# A driver update keeps failing: hide it.
.\WindowsUpdateRepair.ps1 -Fix -HideKB KB5040000

# Secure Boot certificate update stuck at "not started": apply it now (firmware change, needs restarts).
.\WindowsUpdateRepair.ps1 -Fix -Only SecureBootCerts

# Nothing else worked: in-place repair upgrade from matching media (keeps apps and files).
.\WindowsUpdateRepair.ps1 -Fix -Only InPlaceRepair -Source D:\Win11_24H2_English_x64.iso

# Everything recommended, including Deep repairs, then install pending updates.
.\WindowsUpdateRepair.ps1 -Fix -Level Deep -InstallUpdates

# Install one update through the Windows Update Agent with per-update results.
.\WindowsUpdateRepair.ps1 -Install -KB KB5048685

# Same on a WSUS client, from Microsoft instead of WSUS (WSUS is switched back afterwards).
.\WindowsUpdateRepair.ps1 -Install -KB KB5048685 -BypassWsus

# Diagnose a fleet over PowerShell remoting: one summary row per machine, plus CSV and per-machine JSON.
.\WindowsUpdateRepair.ps1 -ComputerName (Get-Content .\servers.txt)

# Safe repairs across the fleet.
.\WindowsUpdateRepair.ps1 -ComputerName PC1,PC2 -FleetRepair -Level Safe -Yes
```

Zip every log support will ask for (CBS, DISM, Windows Update, setup, event logs, configuration and a diagnosis):

```powershell
.\WindowsUpdateRepair.ps1 -CollectLogs
```

Fleet mode sends the module code with each call, so nothing needs installing on the targets; they need WinRM enabled. Installing updates over remoting is blocked by Windows itself, so `-Install` runs locally.

### As a module

```powershell
Import-Module .\src\WindowsUpdateRepair\WindowsUpdateRepair.psd1
Test-WindowsUpdateHealth | Select-Object Verdict -ExpandProperty Findings
Repair-WindowsUpdate -DryRun
Invoke-WindowsUpdateCheck -DryRun | Select-Object -ExpandProperty Updates
Undo-WindowsUpdateRepair -List
Get-WindowsUpdateErrorInfo 0x80073712
```

| Command | Purpose |
|---|---|
| `Test-WindowsUpdateHealth` | Read-only diagnosis; returns findings, verdict and raw facts. |
| `Repair-WindowsUpdate` | Diagnose, plan, repair, verify, report. Supports `-WhatIf`/`-DryRun` and `-Confirm`. |
| `Invoke-WindowsUpdateCheck` | List missing updates, find why each fails, repair that, install, and confirm what is left. |
| `Undo-WindowsUpdateRepair` | Reverse a run's recorded changes. |
| `Get-WindowsUpdateErrorInfo` | Decode any error code. |
| `Get-WindowsUpdateRepairCatalog` | List repairs. |
| `Install-PendingWindowsUpdate` | Search, download and install with per-update results. |
| `Invoke-WindowsUpdateFleet` | Diagnose or repair many machines over remoting. |
| `Export-WindowsUpdateLogBundle` | Zip logs, event logs, configuration and a diagnosis for escalation. Nothing is uploaded. |

## Supported platforms

Windows 11 (build 22000 and later) and Windows Server 2022 (build 20348) and later, including Server 2025, on x64 and Arm64. Windows 10 and Server 2019 or older are refused, because the repairs assume the modern servicing stack (combined SSU and LCU, checkpoint cumulative updates, Update Orchestrator, Delivery Optimization).

Windows PowerShell 5.1 or PowerShell 7+. Administrator rights for repairs; diagnosis runs without them but sees less.

Works in any Windows display language: the tool reads registry values, CBS.log and English DISM output rather than translated command output, and asks the Microsoft Update Catalog for English results (with a fallback when the catalog answers in another language).

## Error codes

`-Explain` decodes any code in three layers. About 110 codes that people hit and report online have a field-tested cause and fix. Every code in the Windows Update Agent, servicing (CBS/PSFX), side-by-side, WinINet, BITS and Delivery Optimization ranges (about 480 in all) is named and explained. Anything else is matched by range to a likely cause and first repair, with the Windows system message. See [docs/ERROR-CODES.md](docs/ERROR-CODES.md).

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5.0
Install-Module PSScriptAnalyzer
Invoke-Pester ./tests
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
./tools/Build-ErrorCodeDoc.ps1   # after editing ErrorCodes.ps1 or ErrorNames.ps1
```

The analyzers, planner, error catalog and parsers are pure functions with unit tests that run on any OS. CI also runs the real tool on disposable Windows Server 2025, Windows Server 2022 and Windows 11 Arm64 machines, on both PowerShell editions: a full diagnosis, a missing-update check (read-only and with repairs), a dry run of every repair (opt-in ones included), a real component reset followed by undo, a real Defender update repair, a page file repair and undo, planted update blockers (a hijack and a firewall rule) repaired and undone, a log bundle, and a live download and unpack of the machine's own cumulative update from the Microsoft Update Catalog. A separate end-to-end job breaks a component manifest in WinSxS on purpose, blocks Windows Update as a repair source, and checks that `ManifestRepair` finds it in CBS.log and repairs it, that DISM can repair from the catalog download alone, and that `CatalogInstall` handles a real package.

## License

Apache License 2.0. See [LICENSE](LICENSE).
