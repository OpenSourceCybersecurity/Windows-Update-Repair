# OS Windows Update Repair - diagnose and repair Windows Update.
# Copyright 2026 OpenSourceCybersecurity and contributors. Licensed under the Apache License, Version 2.0.

$script:UFVersion = '0.1.0'
$script:UFSourceFiles = @(
    'Private/Core.ps1'
    'Private/Platform.ps1'
    'Private/ErrorCodes.ps1'
    'Private/ErrorNames.ps1'
    'Private/Probes.ps1'
    'Private/Cbs.ps1'
    'Private/Source.ps1'
    'Private/Analyzers.ps1'
    'Private/Repairs.ps1'
    'Private/AdvancedRepairs.ps1'
    'Private/Blockers.ps1'
    'Private/Lifecycle.ps1'
    'Private/SecureBoot.ps1'
    'Private/Defender.ps1'
    'Private/Resources.ps1'
    'Private/Check.ps1'
    'Private/Wsus.ps1'
    'Private/LogBundle.ps1'
    'Private/Undo.ps1'
    'Private/Report.ps1'
    'Public/Public.ps1'
) | ForEach-Object { Join-Path $PSScriptRoot $_ }

foreach ($file in $script:UFSourceFiles) { . $file }

Export-ModuleMember -Function @(
    'Test-WindowsUpdateHealth'
    'Repair-WindowsUpdate'
    'Undo-WindowsUpdateRepair'
    'Get-WindowsUpdateErrorInfo'
    'Get-WindowsUpdateRepairCatalog'
    'Install-PendingWindowsUpdate'
    'Invoke-WindowsUpdateFleet'
    'Export-WindowsUpdateLogBundle'
    'Invoke-WindowsUpdateCheck'
)
