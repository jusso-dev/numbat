# Numbat endpoint inventory. Read-only: nothing here changes the device.
# Each section fails on its own. A section that fails is named in "failed", so the server keeps what it
# already knew instead of treating missing data as good news.
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$failed = New-Object System.Collections.ArrayList
$r = [ordered]@{}
function Section($name, [scriptblock]$body) {
  try { & $body } catch { [void]$failed.Add($name) }
}
function RegValue($path, $name) {
  $item = Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
  if ($item) { $item.$name }
}

# A security update for these does not change the version that Windows lists, so it comes from what the update does change.
# Nothing is better than the listed one, which would make an endpoint with every update look like one without any.
function RealVersion($name, $listed) {
  try {
    if ($name -match '^Microsoft Exchange Server (20\d\d|Subscription Edition)') {
      $at = RegValue 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' 'MsiInstallPath'
      return [string](Get-Item "$at\Bin\ExSetup.exe" -ErrorAction Stop).VersionInfo.FileVersion
    }
    if ($name -match '^Microsoft SharePoint Server (20\d\d|Subscription Edition)') {
      # Every update replaces some of the libraries, so the newest one has the version of the last update.
      $found = Get-Item "$env:CommonProgramFiles\microsoft shared\Web Server Extensions\16\ISAPI\Microsoft.*.dll" -ErrorAction Stop |
        ForEach-Object { $_.VersionInfo.FileVersion -as [version] } | Where-Object { $_.Major -eq 16 } | Sort-Object
      return [string]@($found)[-1]
    }
    if ($name -match '^Microsoft SQL Server (2016|2017|2019|2022|2025)( \(64-bit\))?$') {
      # Each instance is updated by itself, so the one that is furthest behind counts.
      $root, $major = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server', @{ 2016 = 13; 2017 = 14; 2019 = 15; 2022 = 16; 2025 = 17 }[[int]$Matches[1]]
      $instances = Get-Item "$root\Instance Names\SQL" -ErrorAction Stop
      $found = foreach ($i in $instances.Property) { (RegValue "$root\$($instances.GetValue($i))\Setup" 'PatchLevel') -as [version] }
      return [string]@($found | Where-Object { $_.Major -eq $major } | Sort-Object)[0]
    }
  } catch { return '' }
  $listed
}
# Windows LAPS can be set up and still fail, for example because the tenant does not allow it. It tries every hour, and logs
# how that ended: 10004 is a success and 10005 a failure. If it has logged nothing for a week, nobody knows whether it works.
function LapsWorks($directory) {
  $week = (Get-Date).AddDays(-7)
  function Last($ids) { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; Id = $ids } -MaxEvents 1 -ErrorAction SilentlyContinue }
  $last = Last 10004, 10005
  if (-not $last -or $last.TimeCreated -lt $week) { throw 'it has logged nothing for a week' }
  if ($last.Id -eq 10004) { return $true }
  if ($directory -eq 1) { return $false }
  # With Active Directory it also fails away from the office, which is normal.
  $good = Last 10004
  if ($good -and $good.TimeCreated -lt $week) { throw 'it has been away for a week' }
  [bool]$good
}
# Whether macros from the internet can run in an app. What Cloud Policy says comes before Group Policy and Intune.
function MacrosOpen($sid, $app) {
  $at = "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft"
  $blocked, $level = foreach ($name in 'blockcontentexecutionfrominternet', 'vbawarnings') {
    $value = RegValue "$at\Cloud\Office\16.0\$app\security" $name
    if ($null -eq $value) { $value = RegValue "$at\office\16.0\$app\security" $name }
    [int]$value
  }
  $blocked -ne 1 -and $level -ne 4
}

Section 'os' {
  $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
  $r.os_name = $os.Caption
  $r.os_version = $os.Version
  $r.os_build = '{0}.{1}' -f $cv.CurrentBuildNumber, $cv.UBR
  $r.os_release = [string]$cv.DisplayVersion
}

Section 'hardware' {
  $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
  $r.manufacturer = $cs.Manufacturer
  $r.model = $cs.Model
  $r.ram_gb = [int][math]::Round($cs.TotalPhysicalMemory / 1GB)
  $r.serial = (Get-CimInstance Win32_BIOS -ErrorAction Stop).SerialNumber
  $r.cpu = [string](@(Get-CimInstance Win32_Processor)[0].Name)
  $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
  if ($disk) { $r.disk_total_gb = [int][math]::Round($disk.Size / 1GB) }
  $tpm = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue
  $r.tpm_version = $(if ($tpm -and $tpm.SpecVersion) { ($tpm.SpecVersion -split ',')[0].Trim() } else { 'None' })
  $r.secure_boot = $(try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $false })
}

Section 'antivirus' {
  $def = Get-MpComputerStatus -ErrorAction SilentlyContinue
  # In passive mode Defender only looks, and another product is meant to protect the device.
  $mode = [string]$def.AMRunningMode
  $passive = $mode -like '*Passive*' -or ($mode -like 'EDR*' -and
    (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection' 'ForceDefenderPassiveMode') -ne 0)
  $defends = $def -and $def.AntivirusEnabled -and -not $passive
  if ($defends) {
    $r.av_product = 'Microsoft Defender Antivirus'
    $r.av_enabled = $true
    $r.av_realtime = [bool]$def.RealTimeProtectionEnabled
    $r.av_current = ([int]$def.AntivirusSignatureAge -le 7)
    $r.av_sig_ver = [string]$def.AntivirusSignatureVersion
  } else {
    # Another product may be protecting the device. Only client editions of Windows report it here.
    $other = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
      Where-Object { ($_.productState -band 0x1000) -ne 0 -and $_.displayName -notmatch '^(Windows|Microsoft) Defender' })
    # Windows Server does not say what else protects it. Defender is meant to be off there if something does.
    $server = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).ProductType -ne 1
    if ($other.Count -eq 0 -and ($passive -or $server)) { throw 'Defender is not in charge, and Windows does not say whether something else is' }
    $r.av_enabled = ($other.Count -gt 0)
    $r.av_realtime = ($other.Count -gt 0)
    $r.av_current = ($other.Count -gt 0 -and ($other[0].productState -band 0x10) -eq 0)
    $r.av_product = $(if ($other.Count -gt 0) { [string]$other[0].displayName } else { 'None' })
  }
  # These only work while Defender is in charge.
  $mp = $(if ($defends) { Get-MpPreference -ErrorAction SilentlyContinue })
  $rules = @()
  if ($mp -and $mp.AttackSurfaceReductionRules_Ids) {
    $ids = @($mp.AttackSurfaceReductionRules_Ids); $modes = @($mp.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) { if ($modes[$i] -eq 1) { $rules += ([string]$ids[$i]).ToLowerInvariant() } }
  }
  $r.asr_block_rules = @($rules)
  $r.controlled_folder_access = [bool]($mp -and $mp.EnableControlledFolderAccess -eq 1)
}

Section 'encryption' {
  $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
  $r.bitlocker_on = ([string]$vol.ProtectionStatus -eq 'On')
}

Section 'firewall' {
  # The active store is what applies, after Group Policy. Without it, Windows shows what was set on the device itself.
  $r.fw_enabled_count = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'True' }).Count
}

Section 'hardening' {
  $r.smbv1_disabled = -not [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
  $lsa = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
  $r.lsa_protection = ($lsa -eq 1 -or $lsa -eq 2)
  $r.net35_installed = ((RegValue 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' 'Install') -eq 1)
  $r.powershell2_installed = [bool](RegValue 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion')

  $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
  $running = @(if ($dg) { $dg.SecurityServicesRunning })
  $r.credential_guard = ($running -contains 1)
  $r.memory_integrity = ($running -contains 2)
  # 2 means enforced and 1 means audit only.
  $r.app_control = $(
    if ($dg -and $dg.UsermodeCodeIntegrityPolicyEnforcementStatus -eq 2) { 'enforced' }
    elseif ($dg -and $dg.UsermodeCodeIntegrityPolicyEnforcementStatus -eq 1) { 'audit' }
    else {
      $xml = $null
      if ((Get-Service AppIDSvc -ErrorAction SilentlyContinue).Status -eq 'Running') { $xml = [xml](Get-AppLockerPolicy -Effective -Xml) }
      $exe = @(if ($xml) { $xml.AppLockerPolicy.RuleCollection | Where-Object { $_.Type -eq 'Exe' -and $_.HasChildNodes } })
      if ($exe.Count -gt 0 -and $exe[0].EnforcementMode -eq 'Enabled') { 'enforced' } elseif ($exe.Count -gt 0) { 'audit' } else { 'off' }
    })
}

Section 'laps' {
  # Windows uses the first of these places that has any setting in it, and none from the others.
  $laps = $null
  foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') {
    if ((Get-Item $root -ErrorAction SilentlyContinue).ValueCount -gt 0) { $laps = RegValue $root 'BackupDirectory'; break }
  }
  $r.windows_laps = ($laps -eq 1 -or $laps -eq 2) -and (LapsWorks $laps)
}

Section 'office' {
  # Office reads macro policy from each user's hive, so every signed-in user is checked.
  $r.office_installed = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Office\16.0\Word\InstallRoot') -or (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Word\InstallRoot')
  $sids = @(Get-ChildItem Registry::HKEY_USERS -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' })
  $open = 0
  foreach ($sid in $sids) {
    foreach ($app in 'word', 'excel', 'powerpoint') {
      if (MacrosOpen $sid.PSChildName $app) { $open++ }
    }
  }
  $r.office_users_checked = $sids.Count
  $r.office_macros_restricted = ($sids.Count -gt 0 -and $open -eq 0)
}

Section 'admins' {
  # The group is found by SID because its name depends on the display language.
  $group = [ADSI]("WinNT://./{0},group" -f (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1])
  $r.local_admins = @($group.psbase.Invoke('Members') | ForEach-Object {
    $path = $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', ''
    ($path -split '/')[-2..-1] -join '\'
  })
}

Section 'updates' {
  $au = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate
  if ($au) { $r.last_patched_at = ([datetime]$au).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
  $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $searcher.Online = $false  # use what Windows already knows, so this makes no network request
  $pending = @($searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates)
  $r.patches_pending = $pending.Count
  $r.critical_pending = @($pending | Where-Object { $_.MsrcSeverity -eq 'Critical' -or $_.MsrcSeverity -eq 'Important' }).Count
}

Section 'ports' {
  $names = @{}
  Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
  $r.listening_ports = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object LocalPort -Unique | Select-Object -First 100 | ForEach-Object {
    [ordered]@{ port = [int]$_.LocalPort; protocol = 'tcp'; bind_address = [string]$_.LocalAddress; process_name = [string]$names[[int]$_.OwningProcess] }
  })
}

Section 'identity' {
  $join = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -ErrorAction SilentlyContinue)
  if ($join.Count -gt 0) {
    $cert = Get-ChildItem "Cert:\LocalMachine\My\$($join[0].PSChildName)" -ErrorAction SilentlyContinue
    if ($cert) { $r.entra_device_id = $cert.Subject -replace '^CN=', '' }
  }
  foreach ($e in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue)) {
    $id = RegValue "$($e.PSPath)\DMClient\MS DM Server" 'EntDMID'
    if ($id) { $r.intune_device_id = $id }
  }
}

Section 'software' {
  $apps = New-Object System.Collections.ArrayList
  $roots = @(
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'registry'),
    @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'registry'))
  # Chrome, Teams, Zoom and VS Code are often installed for one user only.
  Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object {
    $roots += , @("Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", 'registry_user')
  }
  foreach ($root in $roots) {
    Get-ItemProperty $root[0] -ErrorAction SilentlyContinue |
      Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
      ForEach-Object { [void]$apps.Add([ordered]@{ name = [string]$_.DisplayName; version = [string](RealVersion $_.DisplayName $_.DisplayVersion); publisher = [string]$_.Publisher; install_source = $root[1] }) }
  }
  Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage -and [string]$_.SignatureKind -ne 'System' } |
    ForEach-Object { [void]$apps.Add([ordered]@{ name = [string]$_.Name; version = [string]$_.Version; publisher = [string]$_.PublisherId; install_source = 'msix' }) }
  if ($apps.Count -eq 0) { throw 'no applications found' }
  $r.apps = $apps.ToArray()
}

$r.failed = $failed.ToArray()
'<<<NUMBAT' + (ConvertTo-Json -InputObject $r -Depth 5 -Compress) + 'NUMBAT>>>'
