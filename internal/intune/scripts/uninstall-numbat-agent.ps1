#Requires -RunAsAdministrator
<#
Removes the Numbat agent, its credential and its local log. Remove the endpoint in Numbat as well.
#>
$ErrorActionPreference = 'Stop'

$TaskName = 'NumbatEndpointAgent'
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
$Running = Get-Process -Name 'numbat-agent' -ErrorAction SilentlyContinue
if ($Running) {
    $Running | Stop-Process -Force
    $Running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
}
function Test-Trusted($Path) {
    $Owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    $IsLink = (Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint
    -not $IsLink -and 'S-1-5-18', 'S-1-5-32-544' -contains $Owner
}
# In 32-bit PowerShell, which is what Intune uses, ProgramFiles is not where the agent is.
foreach ($Parent in $env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData) {
    $Folder = if ($Parent) { Join-Path $Parent 'Numbat' }
    if (-not $Folder -or -not (Test-Path -LiteralPath $Folder)) { continue }
    if (Test-Trusted $Folder) { Remove-Item -LiteralPath $Folder -Recurse -Force }
    else { Write-Warning "The installer did not make $Folder, so it is still there." }
}
Write-Output 'The Numbat agent is removed.'
