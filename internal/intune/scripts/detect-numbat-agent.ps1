<#
Tells Intune whether this version of the Numbat agent is installed and enrolled.
#>
# The same folder, whether Intune runs this in 32-bit or in 64-bit PowerShell.
$Binary = Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'Numbat\numbat-agent.exe'
$State  = Join-Path $env:ProgramData 'Numbat\agent-state.json'
$Wanted = {{ps .AgentVersion}}

if (-not (Test-Path $Binary) -or -not (Test-Path $State)) { exit 1 }

$Installed = & $Binary --version 2>$null
if ($Installed -like "numbat-agent $Wanted (*") {
    Write-Output "Numbat agent $Wanted is installed."
    exit 0
}
exit 1
