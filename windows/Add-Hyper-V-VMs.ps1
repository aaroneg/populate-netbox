[CmdletBinding()]
PARAM(
    [Parameter()][string]$ComputerName=$env:COMPUTERNAME
)

## Validate that hyper-v tools are available
try{
    Get-Module -ListAvailable Hyper-V|Out-Null
}
catch {
    throw 'This script only supports machines with the Hyper-V Powershell tools already installed.'
}

## Pull in functions
. $PSScriptRoot\init.ps1 | Out-Null
. $PSScriptRoot\functions.ps1

## Start work
$AllVMs=Get-VM -ComputerName $ComputerName
$AllNetworkAdapters=Get-VM -ComputerName $ComputerName|Select-Object -ExpandProperty NetworkAdapters


foreach ($VM in $AllVMs) {
    _AddHVVMToNetbox($VM,$ComputerName)

}
