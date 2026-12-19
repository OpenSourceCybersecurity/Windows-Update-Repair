# OS Windows Update Repair

**Free, open source diagnosis and repair for broken Windows Update.** For sysadmins and help desks who are tired of running the same ten commands from a forum post and hoping.

It finds out *why* updates are failing on a machine, picks only the repairs that fix that cause, runs them in a safe order, checks the result, and can put back what it changed. One PowerShell script, no install, no telemetry, no outside service.

Project home: [opensourcecybersecurity.com](https://opensourcecybersecurity.com)

## Quick start

From an elevated PowerShell on the broken machine:

```powershell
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

## What it checks

| Area | What it looks at |
|---|---|
| Failure codes | Install history from the Windows Update Agent (exact HRESULT per update) and WindowsUpdateClient and Setup event logs, grouped and counted. Each code is decoded with its likely cause and fix. |
| Services | Windows Update, BITS, Cryptographic Services, Windows Installer, Modules Installer, Update Orchestrator, Delivery Optimization, Medic, RPC and Event Log: missing, disabled or wrong start mode. |
| Component store | `DISM /CheckHealth` plus corruption markers in `CBS.log`. |
| Pending restart | CBS, Windows Update, pending file renames and `pending.xml`. |
| Disk | Free space on the system drive, size of the download cache and of `DataStore.edb`. |
| Policy and WSUS | WSUS server, blocked Microsoft Update, paused updates, Automatic Updates off, broken WSUS policy, and whether DISM can get repair files at all. |
| Network | DNS and TCP to the update endpoints (or your WSUS server), and the machine-wide WinHTTP proxy. |
| Clock | Skew against a Microsoft endpoint (TLS and signatures fail when the clock is off). |
| Interference | Third-party security software, WinRE status for `0x80070643`. |

Every finding has a severity, the evidence behind it, and the repairs and manual steps it calls for. Findings are likely causes from local evidence, not certainties.

## Repairs

Repairs come in three levels. `-Level Standard` is the default; Deep repairs only run when you ask for them.

| Repair | Level | Undo | What it does |
|---|---|---|---|
| `Services` | Safe | yes | Restores default start modes of disabled update services and starts the core ones. |
| `TimeSync` | Safe | no | Starts Windows Time and forces a resync. Never changes the time source on a domain member. |
| `BitsQueue` | Safe | yes | Cancels BITS jobs and moves the BITS queue aside. |
| `ResetComponents` | Standard | yes | Stops services, renames `SoftwareDistribution` and `catroot2` (kept as backups), clears BITS, starts services. |
| `FreeSpace` | Standard | no | Empties the update download cache and the Delivery Optimization cache. |
| `DismRestore` | Standard | no | `DISM /RestoreHealth`, from Windows Update or your `-Source` media. |
| `Sfc` | Standard | no | `sfc /scannow`, after DISM. |
| `ComponentCleanup` | Standard | no | `DISM /StartComponentCleanup` (never `/ResetBase`, so updates stay uninstallable). |
| `WsusIdentity` | Standard, on request | yes | Resets `SusClientId` for cloned machines sharing one WSUS identity. |
| `ServiceSecurity` | Deep | yes | Resets BITS and Windows Update service permissions to the Windows defaults. |
| `WinHttpProxy` | Deep | yes | Resets a stale machine-wide WinHTTP proxy. |
| `TxfReset` | Deep | no | Resets the NTFS transaction log at next boot (`0x80071A91`). |
| `PolicyReset` | Deep, on request | yes | Exports and clears local Windows Update policy. |
| `Rescan` | Safe | no | Always last: runs a real update search to prove the agent works end to end. |

`.\WindowsUpdateRepair.ps1 -ListRepairs` prints this list from the code.

## Safety

- **Diagnosis is read-only.** Nothing changes unless you pass `-Fix`.
- **Dry run.** `-DryRun` logs every step it would take and changes nothing.
- **Only what's needed.** The plan comes from the findings. `-Only`, `-Exclude` and `-All` override it.
- **Restart first.** With a restart pending, only Safe repairs run unless you pass `-IgnorePendingReboot`.
- **Undo.** Every reversible change (renamed folders, moved files, service start modes and permissions, registry exports, proxy) is written to an undo manifest *before* the next step runs, so even an interrupted run can be undone. `-Undo -ListRuns` lists runs.
- **Restore point.** A system restore point is made before Standard or Deep repairs where Windows allows it (`-NoRestorePoint` to skip).
- **Before and after.** After repairs the tool diagnoses again and reports the verdict before and after.
- **No surprises.** It never restarts the computer, never runs `/ResetBase`, never deletes your backups, and never sends anything anywhere.

Each run lives in `C:\ProgramData\WindowsUpdateRepair\runs\<run id>\` with the log, undo manifest, backups and an HTML and JSON report.

## More examples

```powershell
# What does this code mean, and what fixes it?
.\WindowsUpdateRepair.ps1 -Explain 0x800f0922

# Component store can't be repaired from WSUS: repair from mounted media instead.
.\WindowsUpdateRepair.ps1 -Fix -Source D:\sources\install.wim:6

# Run specific repairs only, no prompt.
.\WindowsUpdateRepair.ps1 -Fix -Only ResetComponents,DismRestore,Sfc -Yes

# Everything recommended, including Deep repairs, then install pending updates.
.\WindowsUpdateRepair.ps1 -Fix -Level Deep -InstallUpdates

# Install one update through the Windows Update Agent with per-update results.
.\WindowsUpdateRepair.ps1 -Install -KB KB5048685

# Diagnose a fleet over PowerShell remoting: one summary row per machine, plus CSV and per-machine JSON.
.\WindowsUpdateRepair.ps1 -ComputerName (Get-Content .\servers.txt)

# Safe repairs across the fleet.
.\WindowsUpdateRepair.ps1 -ComputerName PC1,PC2 -FleetRepair -Level Safe -Yes
```

Fleet mode sends the module code with each call, so nothing needs installing on the targets; they need WinRM enabled. Installing updates over remoting is blocked by Windows itself, so `-Install` runs locally.

### As a module

```powershell
Import-Module .\src\WindowsUpdateRepair\WindowsUpdateRepair.psd1
Test-WindowsUpdateHealth | Select-Object Verdict -ExpandProperty Findings
Repair-WindowsUpdate -DryRun
Undo-WindowsUpdateRepair -List
Get-WindowsUpdateErrorInfo 0x80073712
```

| Command | Purpose |
|---|---|
| `Test-WindowsUpdateHealth` | Read-only diagnosis; returns findings, verdict and raw facts. |
| `Repair-WindowsUpdate` | Diagnose, plan, repair, verify, report. Supports `-WhatIf`/`-DryRun` and `-Confirm`. |
| `Undo-WindowsUpdateRepair` | Reverse a run's recorded changes. |
| `Get-WindowsUpdateErrorInfo` | Decode any error code. |
| `Get-WindowsUpdateRepairCatalog` | List repairs. |
| `Install-PendingWindowsUpdate` | Search, download and install with per-update results. |
| `Invoke-WindowsUpdateFleet` | Diagnose or repair many machines over remoting. |

## Supported platforms

Windows 10, Windows 11, Windows Server 2016, 2019, 2022 and 2025. Windows PowerShell 5.1 or PowerShell 7+. Administrator rights for repairs; diagnosis runs without them but sees less.

## Error codes

The catalog covers the codes that cause most real-world failures across Windows Update Agent, CBS/DISM, BITS, WinHTTP, crypto and feature-update setup. See [docs/ERROR-CODES.md](docs/ERROR-CODES.md). Codes outside the catalog are still decoded by facility with a sensible first repair.

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5.0
Install-Module PSScriptAnalyzer
Invoke-Pester ./tests
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
./tools/Build-ErrorCodeDoc.ps1   # after editing the error catalog
```

The analyzers, planner, error catalog and parsers are pure functions with unit tests that run on any OS. CI also runs the real tool on a disposable Windows runner on both PowerShell editions: a full diagnosis, a dry run of every repair, and a real component reset followed by undo.

## License

Apache License 2.0. See [LICENSE](LICENSE).
