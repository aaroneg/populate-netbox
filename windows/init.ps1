#! /usr/bin/pwsh
if(!(Get-Module Microsoft.PowerShell.SecretManagement -ListAvailable)) {
    Install-Module Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore -Force -Scope CurrentUser
    Register-SecretVault -Name SecretStore -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault -AllowClobber
}
if(!(Get-Module netbox-rest-module -ListAvailable)) {
    Install-Module netbox-rest-module -Scope CurrentUser
}
Import-Module Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore, netbox-rest-module
# Read or create a proxmox config object

# Read or create a netbox config object
try {
    Read-NBConfig
}
catch {
    Write-NBConfig $PSScriptRoot
    Read-NBConfig
}
# Get or create the API credential
try {
    New-NBConnectionFromSecretVault
}
catch {
    Set-NBCredential -NBHostname $NBConfig.serverAddress -RemovePasswordProtectionOnSecretStore
    New-NBConnectionFromSecretVault
}

Write-Output "Connection initiated:"
Remove-Variable -Name Secret -ErrorAction SilentlyContinue | Out-Null
$Connection|select SkipCertificateCheck,address,apibaseURL,ApiKeyID|fl
