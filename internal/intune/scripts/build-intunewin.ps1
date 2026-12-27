<#
Makes the .intunewin file to upload to Intune, using Microsoft's Win32 Content Prep Tool.
Get IntuneWinAppUtil.exe from https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool
#>
param(
    [string]$IntuneWinAppUtilPath = (Join-Path $PSScriptRoot 'IntuneWinAppUtil.exe'),
    [string]$OutputDir = (Join-Path $PSScriptRoot 'out')
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $IntuneWinAppUtilPath)) {
    throw 'Put IntuneWinAppUtil.exe next to this script, or say where it is with -IntuneWinAppUtilPath.'
}

# Only what endpoints need goes in the package.
$Source = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory -Path $Source, $OutputDir -Force | Out-Null
try {
    foreach ($File in 'install-numbat-agent.ps1', 'uninstall-numbat-agent.ps1', 'numbat-agent.exe') {
        Copy-Item -Path (Join-Path $PSScriptRoot $File) -Destination $Source
    }
    & $IntuneWinAppUtilPath -c $Source -s 'install-numbat-agent.ps1' -o $OutputDir -q
    if ($LASTEXITCODE -ne 0) { throw "IntuneWinAppUtil.exe failed (exit code $LASTEXITCODE)." }
} finally {
    Remove-Item -Path $Source -Recurse -Force
}
Write-Output "Created $(Join-Path $OutputDir 'install-numbat-agent.intunewin')"
