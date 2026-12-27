#Requires -RunAsAdministrator
<#
Installs the Numbat agent, enrols this endpoint, and runs the agent every 15 minutes.
Run it again to upgrade. An endpoint that is already enrolled keeps its place in Numbat.
Auto-Heal: {{if .AllowAutoHeal}}allowed. The agent runs fixes that this Numbat server has signed{{else}}off. The agent only reports{{end}}.
#>
$ErrorActionPreference = 'Stop'

$ServerUrl    = {{ps .ServerURL}}
$EnrolToken   = {{ps .EnrolmentToken}}
$Ring         = {{ps .Ring}}
$ExpectedHash = {{ps (sha "numbat-agent-windows-amd64.exe")}}

if ($ExpectedHash -notmatch '^[0-9a-f]{64}$') {
    throw 'This Numbat server does not host the agent for Windows, so there is no checksum to verify it with. Nothing was installed.'
}

# Intune starts this in 32-bit PowerShell, where ProgramFiles is the folder for 32-bit programs. ProgramW6432 never is.
$InstallDir = Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'Numbat'
$StateDir   = Join-Path $env:ProgramData 'Numbat'
$Binary     = Join-Path $InstallDir 'numbat-agent.exe'
$StateFile  = Join-Path $StateDir 'agent-state.json'
$AuditLog   = Join-Path $StateDir 'agent-audit.jsonl'
$TaskName   = 'NumbatEndpointAgent'

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

# The state folder holds this endpoint's credential. Every user can read what is in ProgramData, and can make folders there
# before we do. Whoever makes a folder can do what they like in it, so one that SYSTEM (S-1-5-18) or Administrators
# (S-1-5-32-544) did not make is moved out of the way and not used.
function Test-Trusted($Path) {
    $Owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    $IsLink = (Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint
    -not $IsLink -and 'S-1-5-18', 'S-1-5-32-544' -contains $Owner
}
function Move-Aside {
    $Name = 'Numbat-not-used-' + [guid]::NewGuid().ToString('N')
    Rename-Item -LiteralPath $StateDir -NewName $Name
    Write-Warning "A folder that somebody else made was in the way. It is now called $Name."
}
if ((Test-Path -LiteralPath $StateDir) -and -not (Test-Trusted $StateDir)) { Move-Aside }
$IsNew = -not (Test-Path -LiteralPath $StateDir)
if ($IsNew) { New-Item -ItemType Directory -Path $StateDir | Out-Null } # stops if somebody else was just ahead of us
foreach ($Change in @('/setowner', '*S-1-5-32-544'), @('/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')) {
    & icacls.exe $StateDir @Change /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to $StateDir (icacls exit code $LASTEXITCODE)." }
}
if ($IsNew -and @(Get-ChildItem -LiteralPath $StateDir -Force).Count -gt 0) {
    Move-Aside
    throw "Somebody put files in $StateDir while it was being made, so nothing was installed. Run this again."
}

# When something goes wrong, the agent that was here before goes on reporting. Running this again finishes the job.
function Resume-OldAgent {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Enable-ScheduledTask -TaskName $TaskName | Out-Null
    }
}

# Verify the agent in a folder that only administrators can write to, so that nobody can swap it afterwards.
$Candidate = Join-Path $InstallDir 'numbat-agent.download'
$Bundled   = Join-Path $PSScriptRoot 'numbat-agent.exe'
try {
    if (Test-Path $Bundled) {
        Copy-Item -Path $Bundled -Destination $Candidate -Force
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri "$ServerUrl/downloads/numbat-agent-windows-amd64.exe" -OutFile $Candidate -UseBasicParsing
    }
    $ActualHash = (Get-FileHash -Path $Candidate -Algorithm SHA256).Hash
    if ($ActualHash -ne $ExpectedHash) {
        throw "The agent does not match its checksum, so it was not installed. Expected $ExpectedHash, got $ActualHash."
    }

    # A running agent locks its own file. Let it finish what it is doing first.
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Disable-ScheduledTask -TaskName $TaskName | Out-Null
    }
    $Running = Get-Process -Name 'numbat-agent' -ErrorAction SilentlyContinue
    if ($Running) {
        $Running | Wait-Process -Timeout 300 -ErrorAction SilentlyContinue
        $Running | Where-Object { -not $_.HasExited } | Stop-Process -Force
    }
    Copy-Item -Path $Candidate -Destination $Binary -Force
} catch {
    Resume-OldAgent
    throw
} finally {
    Remove-Item -Path $Candidate -Force -ErrorAction SilentlyContinue
}

# The token goes in the environment because command lines are recorded in the Windows event log.
$env:NUMBAT_ENROL_TOKEN = $EnrolToken
try {
    & $Binary --server $ServerUrl --ring $Ring --state-file $StateFile --local-audit-log $AuditLog --once{{if .AllowAutoHeal}} --allow-auto-heal{{end}}
    if ($LASTEXITCODE -ne 0) { throw "The agent could not enrol with $ServerUrl (exit code $LASTEXITCODE)." }
} catch {
    Resume-OldAgent
    throw
} finally {
    Remove-Item -Path Env:NUMBAT_ENROL_TOKEN
}

$Arguments = "--state-file ""$StateFile"" --local-audit-log ""$AuditLog"" --once{{if .AllowAutoHeal}} --allow-auto-heal{{end}}"
$Action    = New-ScheduledTaskAction -Execute $Binary -Argument $Arguments
$Trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$Principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 4)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null

# Earlier versions of this script put the agent there.
$Misplaced = if (${env:ProgramFiles(x86)}) { Join-Path ${env:ProgramFiles(x86)} 'Numbat' }
if ($Misplaced -and (Test-Path $Misplaced)) { Remove-Item -Path $Misplaced -Recurse -Force -ErrorAction SilentlyContinue }

Write-Output 'The Numbat agent is installed and enrolled.'
