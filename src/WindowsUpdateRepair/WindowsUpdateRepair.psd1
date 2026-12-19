@{
    RootModule           = 'WindowsUpdateRepair.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '6f3c2a8e-4b1d-4e7a-9c55-2d8f0e7b1a93'
    Author               = 'OpenSourceCybersecurity contributors'
    CompanyName          = 'OpenSourceCybersecurity'
    Copyright            = '(c) 2026 OpenSourceCybersecurity and contributors. Apache-2.0.'
    Description          = 'Diagnoses and repairs Windows Update: services, caches, component store, policy, WSUS, network and error codes, with dry-run, undo and fleet mode.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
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
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('WindowsUpdate', 'Repair', 'DISM', 'SFC', 'WSUS', 'Troubleshooting', 'SysAdmin', 'Windows')
            LicenseUri = 'https://github.com/OpenSourceCybersecurity/Windows-Update-Repair/blob/main/LICENSE'
            ProjectUri = 'https://github.com/OpenSourceCybersecurity/Windows-Update-Repair'
        }
    }
}
