<#
DeviceOps device-agent Windows bootstrap installer.

Entry point for operators is install-device-agent.cmd, not this file. The cmd
wrapper self-elevates through UAC and runs this script with ExecutionPolicy
Bypass. The script is intentionally dependency-light for Win7 compatibility.

Exit codes:
  0 success
  2 not administrator
  3 missing required parameters
  4 package download or source not found
  5 package checksum mismatch
  6 package extraction failed
  7 service install/start failed
  8 prerequisite install failed
  1 other error
#>
[CmdletBinding()]
param(
  [string]$AnswerFile,
  [string]$ServerHost,
  [int]$ServerPort = 0,
  [string]$UseTls,
  [string]$DeviceId,
  [string]$Token,
  [string]$InstallerKeyId,
  [string]$InstallerKey,
  [string]$EnrollmentTokenFile,
  [string]$EnrollmentStatusFile,
  [string]$AgentUrl,
  [string]$AgentSha256,
  [string]$PackagePath,
  [string]$InstallDir,
  [string]$ServiceName,
  [string]$LogDir,
  [string]$VcRedistUrl,
  [string]$VcRedistSha256,
  [string]$UcrtUrl,
  [string]$UcrtSha256,
  [string]$BootstrapReportUrl,
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DefaultInstallDir = Join-Path $env:ProgramFiles 'DeviceOps\device-agent'
$BootstrapRoot = Join-Path $env:ProgramData 'DeviceOps\bootstrap'
if (-not (Test-Path $BootstrapRoot)) {
  New-Item -ItemType Directory -Force -Path $BootstrapRoot | Out-Null
}
$BootstrapLog = Join-Path $BootstrapRoot 'install-device-agent.log'

function Write-Log([string]$Message) {
  $line = ('{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message)
  Write-Host $line
  Add-Content -LiteralPath $BootstrapLog -Value $line -Encoding UTF8
}

function Fail([int]$Code, [string]$Message) {
  Write-Log ('ERROR: ' + $Message)
  exit $Code
}

function Test-IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-AnswerFile([string]$Path) {
  $out = @{}
  foreach ($line in Get-Content -LiteralPath $Path) {
    $trimmed = $line.Trim()
    if ($trimmed -eq '' -or $trimmed.StartsWith('#')) { continue }
    $parts = $trimmed.Split('=', 2)
    if ($parts.Count -eq 2) {
      $key = $parts[0].Trim().ToLowerInvariant()
      if ($key -eq 'tls') { $key = 'use_tls' }
      if (@('use_tls', 'ca_file', 'tls_server_name') -contains $key -and $out.ContainsKey($key)) {
        Fail 3 ('duplicate AnswerFile setting: ' + $key)
      }
      $out[$key] = $parts[1].Trim()
    }
  }
  return $out
}

function Pick-Value([hashtable]$Answer, [string[]]$Keys, [string]$Current, [string]$DefaultValue) {
  if ($Current) { return $Current }
  foreach ($key in $Keys) {
    if ($Answer.ContainsKey($key) -and $Answer[$key]) { return $Answer[$key] }
  }
  return $DefaultValue
}

function Pick-Int([hashtable]$Answer, [string[]]$Keys, [int]$Current, [int]$DefaultValue) {
  if ($Current -gt 0) { return $Current }
  foreach ($key in $Keys) {
    if ($Answer.ContainsKey($key) -and $Answer[$key]) {
      $parsed = 0
      if ([int]::TryParse($Answer[$key], [ref]$parsed) -and $parsed -gt 0) {
        return $parsed
      }
    }
  }
  return $DefaultValue
}

function To-BoolString([string]$Value) {
  $v = $Value.Trim().ToLowerInvariant()
  if ($v -eq '1' -or $v -eq 'true' -or $v -eq 'yes') { return 'true' }
  if ($v -eq '0' -or $v -eq 'false' -or $v -eq 'no') { return 'false' }
  Fail 3 'invalid use_tls setting'
}

function ConvertTo-JsonString([string]$Value) {
  if ($null -eq $Value) { $Value = '' }
  $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
  return [regex]::Replace($escaped, '[\x00-\x1f]', {
    param($match)
    return '\u' + ([int][char]$match.Value[0]).ToString('x4')
  })
}

function Read-SetupCaFile([string]$Path, [string]$AnswerPath) {
  try {
    if (-not [IO.Path]::IsPathRooted($Path)) {
      $answerDir = [IO.Path]::GetDirectoryName((Get-Item -LiteralPath $AnswerPath).FullName)
      $source = [IO.Path]::GetFullPath((Join-Path $answerDir $Path))
      $prefix = $answerDir.TrimEnd('\') + '\'
      if (-not $source.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'relative CA path is outside the AnswerFile directory'
      }
    } else {
      if ($Path -notmatch '^[A-Za-z]:[\\/]') { throw 'CA path is not a local absolute path' }
      $source = [IO.Path]::GetFullPath($Path)
    }
    if ($source.Substring(2).Contains(':') -or
        (New-Object IO.DriveInfo([IO.Path]::GetPathRoot($source))).DriveType -eq 'Network') {
      throw 'CA path is not on a local filesystem'
    }
    $file = Get-Item -LiteralPath $source
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'invalid CA file'
    }
    foreach ($dir in Get-LocalDirectoryChain $file.Directory) {
      if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'invalid CA directory' }
    }
    $inputFile = [IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    try {
      if ($inputFile.Length -eq 0 -or $inputFile.Length -gt 1MB) { throw 'invalid CA file size' }
      $reader = New-Object IO.BinaryReader($inputFile)
      $bytes = $reader.ReadBytes([int]$inputFile.Length)
    } finally {
      $inputFile.Dispose()
    }
    $pem = [Text.Encoding]::ASCII.GetString($bytes)
    if ($pem -cnotmatch '\A\s*(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+\z') {
      throw 'invalid CA PEM'
    }
    return ,$bytes
  } catch {
    Fail 3 'ca_file must be a local certificate-only PEM file of at most 1 MiB'
  }
}

function Get-LocalDirectoryChain([IO.DirectoryInfo]$Directory) {
  for ($dir = $Directory; $dir; $dir = $dir.Parent) { $dir }
}

function Write-ProtectedBootstrapFile([string]$Path, [byte[]]$Bytes) {
  $dir = Get-Item -LiteralPath (Split-Path -Parent $Path)
  foreach ($parent in Get-LocalDirectoryChain $dir) {
    if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {
      throw 'TLS install directory must not contain reparse points'
    }
  }
  $tmp = Join-Path $dir.FullName ([Guid]::NewGuid().ToString('N') + '.tmp')
  try {
    $placeholder = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew)
    $placeholder.Dispose()
    $acl = Get-Acl -LiteralPath $tmp
    # New-Service runs as LocalSystem. Grant access only to SYSTEM and Administrators.
    $acl.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)', 'Access')
    Set-Acl -LiteralPath $tmp -AclObject $acl
    [IO.File]::WriteAllBytes($tmp, $Bytes)
    $previous = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($previous) {
      if ($previous.PSIsContainer -or ($previous.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'TLS configuration destination is not a regular file'
      }
      Remove-Item -LiteralPath $Path -Force
    }
    [IO.File]::Move($tmp, $Path)
  } finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
  }
}

function Get-OSInfo {
  $os = Get-WmiObject -Class Win32_OperatingSystem
  $cpu = Get-WmiObject -Class Win32_Processor | Select-Object -First 1
  return @{
    Caption = [string]$os.Caption
    Version = [version]$os.Version
    OSArchitecture = [string]$os.OSArchitecture
    AddressWidth = [int]$cpu.AddressWidth
    IsWin7 = ([version]$os.Version).Major -eq 6 -and ([version]$os.Version).Minor -eq 1
  }
}

function Enable-Tls12Client {
  Write-Log 'Ensuring TLS 1.2 client settings for WinHTTP, Schannel, and .NET'
  $paths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'
  )
  foreach ($path in $paths) {
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -Path $path -Name DefaultSecureProtocols -Value 0x800 -PropertyType DWord -Force | Out-Null
  }

  $schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client'
  if (-not (Test-Path $schannel)) { New-Item -Path $schannel -Force | Out-Null }
  New-ItemProperty -Path $schannel -Name DisabledByDefault -Value 0 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $schannel -Name Enabled -Value 1 -PropertyType DWord -Force | Out-Null

  foreach ($path in @(
      'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319',
      'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319')) {
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -Path $path -Name SchUseStrongCrypto -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $path -Name SystemDefaultTlsVersions -Value 1 -PropertyType DWord -Force | Out-Null
  }
}

function Enable-ProcessTls12 {
  try {
    [Net.ServicePointManager]::SecurityProtocol =
      [Net.ServicePointManager]::SecurityProtocol -bor 3072
  } catch {
    Write-Log ('WARN: unable to enable process TLS1.2: ' + $_.Exception.Message)
  }
}

function Get-FileSha256([string]$Path) {
  $sha = New-Object System.Security.Cryptography.SHA256Managed
  $stream = [System.IO.File]::OpenRead($Path)
  try {
    $bytes = $sha.ComputeHash($stream)
    return ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
  } finally {
    $stream.Close()
    $sha.Dispose()
  }
}

function Assert-Sha256([string]$Path, [string]$Expected, [int]$ExitCode) {
  if (-not $Expected) { return }
  $actual = Get-FileSha256 $Path
  if ($actual -ne $Expected.ToLowerInvariant()) {
    Fail $ExitCode ('sha256 mismatch for {0}: expected={1} actual={2}' -f $Path, $Expected, $actual)
  }
  Write-Log ('sha256 verified: ' + $Path)
}

function Download-File([string]$Url, [string]$Path) {
  Write-Log ('Downloading ' + $Url)
  $wc = New-Object System.Net.WebClient
  try {
    $wc.Headers.Add('User-Agent', 'DeviceOps-device-agent-bootstrap/1.0')
    $wc.DownloadFile($Url, $Path)
  } finally {
    $wc.Dispose()
  }
}

function Invoke-CheckedProcess([string]$FilePath, [string[]]$Arguments, [int]$ExitCode, [string]$Label) {
  Write-Log ('Running ' + $Label)
  $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
  if ($p.ExitCode -ne 0) {
    Fail $ExitCode ('{0} failed with exit code {1}' -f $Label, $p.ExitCode)
  }
}

function Get-ManifestSha256([string]$ManifestPath, [string]$RelativePath) {
  if (-not (Test-Path -LiteralPath $ManifestPath)) { return '' }
  $wanted = $RelativePath.Replace('\', '/').TrimStart('./').ToLowerInvariant()
  foreach ($line in Get-Content -LiteralPath $ManifestPath) {
    if ($line -match '^([0-9a-fA-F]{64})[\t ]+\*?(.+)$') {
      $listed = $Matches[2].Trim().Replace('\', '/').TrimStart('./').ToLowerInvariant()
      if ($listed -eq $wanted) {
        return $Matches[1].ToLowerInvariant()
      }
    }
  }
  return ''
}

function Install-VcRedist([string]$Path, [string]$ExpectedSha256, [string]$SourceLabel) {
  if (-not $ExpectedSha256) {
    Fail 8 ('VC++ redistributable sha256 is required for ' + $SourceLabel)
  }
  Assert-Sha256 $Path $ExpectedSha256 8
  Write-Log ('Running VC++ redistributable (' + $SourceLabel + ')')
  try {
    $p = Start-Process -FilePath $Path -ArgumentList @('/install', '/quiet', '/norestart') -Wait -PassThru -WindowStyle Hidden
  } catch {
    Fail 8 ('VC++ redistributable failed to start (' + $SourceLabel + '): ' + $_.Exception.Message)
  }
  if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 1638 -or $p.ExitCode -eq 3010) {
    if ($p.ExitCode -eq 3010) {
      Write-Log 'WARN: VC++ redistributable requested a reboot; continuing with service installation'
    } elseif ($p.ExitCode -eq 1638) {
      Write-Log 'VC++ redistributable reports another/newer version is already installed'
    }
    return
  }
  Fail 8 ('VC++ redistributable failed with exit code ' + $p.ExitCode)
}

# The bootstrap also runs standalone, so inspect the PE without importing bundle code.
function Get-PeArchitecture {
    param([Parameter(Mandatory = $true)][string]$Path)
    $file = [System.IO.File]::OpenRead($Path)
    try {
        $reader = [System.IO.BinaryReader]::new($file)
        if ($file.Length -lt 70 -or $reader.ReadUInt16() -ne 0x5a4d) { throw "Invalid PE: $Path" }
        $file.Position = 0x3c
        $header = $reader.ReadUInt32()
        if ($header -lt 64 -or $header -gt ($file.Length - 6)) { throw "Invalid PE header: $Path" }
        $file.Position = $header
        if ($reader.ReadUInt32() -ne 0x4550) { throw "Invalid PE signature: $Path" }
        switch ($reader.ReadUInt16()) {
            0x8664 { return 'x64' }
            0xaa64 { return 'arm64' }
            default { throw "Unsupported PE machine: $Path" }
        }
    } finally {
        $file.Dispose()
    }
}

function Install-Prerequisites([hashtable]$OSInfo, [string]$Architecture, [string]$KitRoot) {
  $redistName = "vc_redist.$Architecture.exe"
  if ($VcRedistUrl) {
    $vcPath = Join-Path $BootstrapRoot $redistName
    Download-File $VcRedistUrl $vcPath
    Install-VcRedist $vcPath $VcRedistSha256 'download'
  } else {
    $bundledRelative = "prerequisites/$redistName"
    $bundledPath = Join-Path $KitRoot $bundledRelative
    if (-not (Test-Path -LiteralPath $bundledPath) -and $Architecture -eq 'x64') {
      $KitRoot = $ScriptDir
      $bundledPath = Join-Path $KitRoot $bundledRelative
    }
    if (Test-Path -LiteralPath $bundledPath) {
      $bundledSha = $VcRedistSha256
      if (-not $bundledSha) {
        $bundledSha = Get-ManifestSha256 (Join-Path $KitRoot 'SHA256SUMS.txt') $bundledRelative
      }
      Install-VcRedist $bundledPath $bundledSha "bundled $bundledRelative"
    } else {
      Write-Log 'WARN: VC++ redistributable not configured or bundled; assuming the runtime is already installed'
    }
  }

  if ($OSInfo.IsWin7) {
    if ($UcrtUrl) {
      $ucrtPath = Join-Path $BootstrapRoot (Split-Path -Leaf $UcrtUrl)
      if (-not $ucrtPath -or $ucrtPath.EndsWith('\')) {
        $ucrtPath = Join-Path $BootstrapRoot 'ucrt.msu'
      }
      Download-File $UcrtUrl $ucrtPath
      Assert-Sha256 $ucrtPath $UcrtSha256 8
      Invoke-CheckedProcess 'wusa.exe' @("`"$ucrtPath`"", '/quiet', '/norestart') 8 'UCRT update'
    } else {
      Write-Log 'WARN: Win7 detected but ucrt_url not provided; assuming UCRT is already installed'
    }
  }
}

function Extract-Package([string]$PackagePath, [string]$StageDir) {
  if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
  New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
  $ext = [System.IO.Path]::GetExtension($PackagePath).ToLowerInvariant()
  if ($ext -eq '.zip') {
    Write-Log ('Extracting zip package ' + $PackagePath)
    try {
      Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
      [System.IO.Compression.ZipFile]::ExtractToDirectory($PackagePath, $StageDir)
    } catch {
      Write-Log ('ZipFile unavailable, falling back to Shell.Application: ' + $_.Exception.Message)
      $shell = New-Object -ComObject Shell.Application
      $zip = $shell.NameSpace($PackagePath)
      $dest = $shell.NameSpace($StageDir)
      if ($zip -eq $null -or $dest -eq $null) {
        Fail 6 'Shell.Application could not open zip package'
      }
      $dest.CopyHere($zip.Items(), 0x14)
      Start-Sleep -Seconds 3
    }
  } elseif ($ext -eq '.exe') {
    # 裸 exe 包:device-agent.exe 依赖同目录的 DLL(libprotobuf/libssl/libcrypto/abseil/...),
    # 必须把同目录所有 *.dll 一并带上,否则进程/服务启动即「找不到 libprotobuf.dll」(服务表现为 1053)。
    # 离线本地包与 turnkey 解压出的 kit 目录都走这条裸 exe 分支,故 DLL 同带是装机成功的前提。
    Copy-Item -LiteralPath $PackagePath -Destination (Join-Path $StageDir 'device-agent.exe') -Force
    $exeDir = Split-Path -Parent $PackagePath
    Get-ChildItem -LiteralPath $exeDir -Filter '*.dll' -ErrorAction SilentlyContinue | ForEach-Object {
      Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $StageDir $_.Name) -Force
    }
  } else {
    Fail 6 ('unsupported package type: ' + $ext)
  }
}

function Find-AgentExe([string]$StageDir) {
  $hit = Get-ChildItem -LiteralPath $StageDir -Recurse -Filter 'device-agent.exe' | Select-Object -First 1
  if ($hit -eq $null) {
    Fail 6 'package does not contain device-agent.exe'
  }
  return $hit.FullName
}

function Resolve-LocalPackage([string]$ExplicitPath, [string]$AnswerPath) {
  # 包来源优先级:① -PackagePath ② answer local_package ③ 与脚本同目录的 exe/zip。
  # 命中返回绝对路径;全未命中返回 '' (调用方回退 agent_url 下载)。
  $candidates = @()
  if ($ExplicitPath) { $candidates += $ExplicitPath }
  if ($AnswerPath) {
    if ([System.IO.Path]::IsPathRooted($AnswerPath)) {
      $candidates += $AnswerPath
    } else {
      $candidates += (Join-Path $ScriptDir $AnswerPath)
    }
  }
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath $c) {
      Write-Log ('Using local package: ' + $c)
      return (Resolve-Path -LiteralPath $c).Path
    }
    Write-Log ('WARN: configured local package not found, skipping: ' + $c)
  }
  # 同目录自动探测:优先裸 exe,其次单个 zip。
  $sideExe = Join-Path $ScriptDir 'device-agent.exe'
  if (Test-Path -LiteralPath $sideExe) {
    Write-Log ('Using side-by-side package: ' + $sideExe)
    return $sideExe
  }
  $sideZip = Get-ChildItem -LiteralPath $ScriptDir -Filter '*.zip' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($sideZip -ne $null) {
    Write-Log ('Using side-by-side package: ' + $sideZip.FullName)
    return $sideZip.FullName
  }
  return ''
}

function Install-AgentFiles([string]$AgentExe, [string]$TargetDir) {
  $sourceDir = Split-Path -Parent $AgentExe
  if (-not (Test-Path $TargetDir)) {
    New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
  }
  Write-Log ('Copying agent files from ' + $sourceDir + ' to ' + $TargetDir)
  Copy-Item -Path (Join-Path $sourceDir '*') -Destination $TargetDir -Recurse -Force
}

function Remove-ServiceIfExists([string]$Name) {
  $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if ($svc) {
    Write-Log ('Removing existing service ' + $Name)
    if ($svc.Status -ne 'Stopped') {
      try { Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue } catch {}
    }
    & sc.exe delete $Name | Out-Null
    for ($i = 0; $i -lt 30; $i++) {
      if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { return }
      Start-Sleep -Milliseconds 500
    }
    Fail 7 ('service did not disappear after delete: ' + $Name)
  }
}

function Write-AgentConfig([string]$Path, [string]$ServiceCaFile, [string]$TlsServerName) {
  $json = @"
{
  "device_id": "$(ConvertTo-JsonString $DeviceId)",
  "token": "$(ConvertTo-JsonString $Token)",
  "installer_key_id": "$(ConvertTo-JsonString $InstallerKeyId)",
  "installer_key": "$(ConvertTo-JsonString $InstallerKey)",
  "enrollment_token_file": "$(ConvertTo-JsonString $EnrollmentTokenFile)",
  "enrollment_status_file": "$(ConvertTo-JsonString $EnrollmentStatusFile)",
  "server_host": "$(ConvertTo-JsonString $ServerHost)",
  "server_port": $ServerPort,
  "use_tls": $UseTls,
  "ca_file": "$(ConvertTo-JsonString $ServiceCaFile)",
  "tls_server_name": "$(ConvertTo-JsonString $TlsServerName)",
  "heartbeat_interval": 30,
  "heartbeat_timeout": 5,
  "status_interval": 300,
  "reconnect_base": 1,
  "reconnect_max": 60,
  "log_level": "info",
  "log_file": "$(ConvertTo-JsonString (Join-Path $LogDir 'device-agent.log'))",
  "business_bridge_type": "null"
}
"@
  if ($UseTls -eq 'true') {
    Write-ProtectedBootstrapFile $Path ([Text.Encoding]::UTF8.GetBytes($json))
  } else {
    Set-Content -LiteralPath $Path -Value $json -Encoding UTF8
  }
}

function Install-Service([string]$Name, [string]$ExePath, [string]$ConfigPath) {
  Remove-ServiceIfExists $Name
  $binPath = ('"{0}" --service --service-name "{1}" -c "{2}"' -f $ExePath, $Name, $ConfigPath)
  Write-Log ('Creating service ' + $Name)
  # 用 New-Service（直达 CreateService API）建服务:PowerShell 把含内嵌引号的 binPath
  # 透传给 sc.exe 时会拆坏引号,装到默认含空格的 "Program Files" 路径下 sc create 必 1639
  # (ERROR_INVALID_COMMAND_LINE)。New-Service 不经 sc.exe 命令行,引号原样进 API。
  try {
    New-Service -Name $Name -BinaryPathName $binPath -StartupType Automatic `
      -DisplayName 'DeviceOps device-agent' -Description 'DeviceOps device-agent service' | Out-Null
  } catch {
    Fail 7 ('New-Service failed for ' + $Name + ': ' + $_.Exception.Message)
  }
  & sc.exe failure $Name reset= 60 actions= restart/5000/restart/30000/restart/60000 | Out-Null
  Start-Service -Name $Name
  Start-Sleep -Seconds 2
  $svc = Get-Service -Name $Name -ErrorAction Stop
  if ($svc.Status -ne 'Running') {
    Fail 7 ('service not running after start: ' + $svc.Status)
  }
  Write-Log ('Service running: ' + $Name)
}

function Send-BootstrapReport([string]$Status, [string]$Message) {
  if (-not $BootstrapReportUrl) { return }
  try {
    $body = ('{{"device_id":"{0}","status":"{1}","message":"{2}","service_name":"{3}"}}' -f
      (ConvertTo-JsonString $DeviceId),
      (ConvertTo-JsonString $Status),
      (ConvertTo-JsonString $Message),
      (ConvertTo-JsonString $ServiceName))
    $wc = New-Object System.Net.WebClient
    try {
      $wc.Headers.Add('Content-Type', 'application/json')
      $wc.UploadString($BootstrapReportUrl, 'POST', $body) | Out-Null
      Write-Log ('Bootstrap report sent: ' + $Status)
    } finally {
      $wc.Dispose()
    }
  } catch {
    Write-Log ('WARN: bootstrap report failed: ' + $_.Exception.Message)
  }
}

try {
  Write-Log '=== DeviceOps device-agent bootstrap starting ==='
  if (-not (Test-IsAdmin)) {
    Fail 2 'administrator privilege is required'
  }

  if (-not $AnswerFile) {
    $candidate = Join-Path $ScriptDir 'device-agent.answer'
    if (Test-Path $candidate) { $AnswerFile = $candidate }
  }
  $answer = @{}
  if ($AnswerFile) {
    if (-not (Test-Path $AnswerFile)) { Fail 3 ('answer file not found: ' + $AnswerFile) }
    Write-Log ('Loading answer file ' + $AnswerFile)
    $answer = Read-AnswerFile $AnswerFile
  }

  $ServerHost = Pick-Value $answer @('server_host', 'host') $ServerHost ''
  $ServerPort = Pick-Int $answer @('server_port', 'port') $ServerPort 9090
  $DeviceId = Pick-Value $answer @('device_id', 'device') $DeviceId ''
  $Token = Pick-Value $answer @('token', 'device_token') $Token ''
  $InstallerKeyId = Pick-Value $answer @('installer_key_id') $InstallerKeyId ''
  $InstallerKey = Pick-Value $answer @('installer_key') $InstallerKey ''
  $AgentUrl = Pick-Value $answer @('agent_url', 'package_url', 'download_url') $AgentUrl ''
  $AgentSha256 = Pick-Value $answer @('agent_sha256', 'package_sha256', 'sha256') $AgentSha256 ''
  $LocalPackage = Pick-Value $answer @('local_package', 'package_path') '' ''
  $InstallDir = Pick-Value $answer @('install_dir') $InstallDir $DefaultInstallDir
  $ServiceName = Pick-Value $answer @('service_name') $ServiceName 'DeviceAgent'
  $LogDir = Pick-Value $answer @('log_dir') $LogDir (Join-Path $env:ProgramData 'DeviceOps\device-agent\logs')
  # 服务工作目录是 System32,enrollment 凭据/状态文件必须落绝对路径;
  # 缺省对齐 device-agent default_token_file 的 %PROGRAMDATA%\DeviceOps 位置。
  $EnrollmentDefaultDir = Join-Path $env:ProgramData 'DeviceOps'
  $EnrollmentTokenFile = Pick-Value $answer @('enrollment_token_file') $EnrollmentTokenFile (Join-Path $EnrollmentDefaultDir 'device-agent-enrollment.json')
  $EnrollmentStatusFile = Pick-Value $answer @('enrollment_status_file') $EnrollmentStatusFile ($EnrollmentTokenFile + '.status')
  $VcRedistUrl = Pick-Value $answer @('vc_redist_url') $VcRedistUrl ''
  $VcRedistSha256 = Pick-Value $answer @('vc_redist_sha256') $VcRedistSha256 ''
  $UcrtUrl = Pick-Value $answer @('ucrt_url') $UcrtUrl ''
  $UcrtSha256 = Pick-Value $answer @('ucrt_sha256') $UcrtSha256 ''
  $BootstrapReportUrl = Pick-Value $answer @('bootstrap_report_url', 'report_url') $BootstrapReportUrl ''

  if (-not $ServiceName) { $ServiceName = 'DeviceAgent' }
  if (-not $InstallDir) { $InstallDir = $DefaultInstallDir }
  if (-not $LogDir) { $LogDir = Join-Path $env:ProgramData 'DeviceOps\device-agent\logs' }

  if ($Uninstall) {
    Remove-ServiceIfExists $ServiceName
    if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
    Write-Log ('Uninstalled ' + $ServiceName)
    exit 0
  }

  $answerTls = 'false'
  if ($answer.ContainsKey('use_tls')) { $answerTls = To-BoolString $answer['use_tls'] }
  if ($PSBoundParameters.ContainsKey('UseTls')) {
    $UseTls = To-BoolString $UseTls
    if ($answerTls -eq 'true' -and $UseTls -ne 'true') {
      Fail 3 'UseTls cannot disable TLS required by the AnswerFile'
    }
  } else {
    $UseTls = $answerTls
  }
  $caFile = $answer['ca_file']
  $tlsServerName = $answer['tls_server_name']
  $caBytes = $null
  if ($UseTls -eq 'true') {
    $InstallDir = [IO.Path]::GetFullPath($InstallDir)
    if ($InstallDir -notmatch '^[A-Za-z]:[\\/]' -or
        (New-Object IO.DriveInfo([IO.Path]::GetPathRoot($InstallDir))).DriveType -eq 'Network') {
      Fail 3 'TLS installation requires a local service install directory'
    }
    if ($caFile) { $caBytes = Read-SetupCaFile $caFile $AnswerFile }
  } elseif ($caFile -or $tlsServerName) {
    Fail 3 'ca_file and tls_server_name require use_tls=true'
  }

  # 身份校验放宽:server_host 必填;身份二选一 ——
  #   自助注册(installer_key_id + installer_key,device_id/token 留空设备首启自动派生)
  #   或 静态凭据(device_id + token,兼容旧路径)。
  if (-not $ServerHost) {
    Fail 3 'missing required server_host'
  }
  $hasInstallerKey = ($InstallerKeyId -and $InstallerKey)
  $hasStaticCred = ($DeviceId -and $Token)
  if (-not $hasInstallerKey -and -not $hasStaticCred) {
    Fail 3 'missing identity: provide installer_key_id+installer_key (self-enroll) or device_id+token (static)'
  }
  if ($hasInstallerKey) {
    Write-Log 'Identity mode: self-enroll (installer_key)'
  } else {
    Write-Log 'Identity mode: static device_id/token'
  }

  # 包来源:本地包优先,否则回退 agent_url 在线下载。
  $resolvedPackage = Resolve-LocalPackage $PackagePath $LocalPackage
  if (-not $resolvedPackage -and (-not $AgentUrl -or -not $AgentSha256)) {
    Fail 3 'no package source: provide a local package (-PackagePath / local_package / side-by-side device-agent.exe or *.zip) or agent_url + agent_sha256'
  }

  $os = Get-OSInfo
  Write-Log ('OS=' + $os.Caption + ' version=' + $os.Version + ' arch=' + $os.OSArchitecture + ' cpu=' + $os.AddressWidth)
  if ($os.AddressWidth -ne 64) {
    Fail 3 'only 64-bit Windows is supported by this bootstrap package'
  }

  Enable-Tls12Client
  Enable-ProcessTls12

  if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  }

  if ($resolvedPackage) {
    # 本地/离线包:不下载;若 answer 提供 sha256 则照样校验。
    $packagePath = $resolvedPackage
    Write-Log ('Local package selected (offline mode): ' + $packagePath)
    Assert-Sha256 $packagePath $AgentSha256 5
  } else {
    # 在线模式:下载 agent_url,sha256 必校。
    $packageLeaf = Split-Path -Leaf ([Uri]$AgentUrl).AbsolutePath
    if (-not $packageLeaf) { $packageLeaf = 'device-agent-package.zip' }
    $packagePath = Join-Path $BootstrapRoot $packageLeaf
    Download-File $AgentUrl $packagePath
    Assert-Sha256 $packagePath $AgentSha256 5
  }

  $stageDir = Join-Path $BootstrapRoot 'stage'
  Extract-Package $packagePath $stageDir
  $agentExe = Find-AgentExe $stageDir
  $kitRoot = Split-Path -Parent $agentExe
  $architecture = Get-PeArchitecture -Path $agentExe
  $nativeArchitecture = $env:PROCESSOR_ARCHITECTURE
  if ($env:PROCESSOR_ARCHITEW6432) { $nativeArchitecture = $env:PROCESSOR_ARCHITEW6432 }
  if ($architecture -eq 'arm64' -and $nativeArchitecture -ne 'ARM64') {
    Fail 5 'ARM64 package requires an ARM64 Windows host'
  }
  Install-Prerequisites $os $architecture $kitRoot
  Remove-ServiceIfExists $ServiceName
  Install-AgentFiles $agentExe $InstallDir

  $configPath = Join-Path $InstallDir 'config.json'
  $serviceCaFile = ''
  if ($caBytes) {
    $serviceCaFile = Join-Path $InstallDir 'device-agent-ca.pem'
    Write-ProtectedBootstrapFile $serviceCaFile $caBytes
  }
  Write-AgentConfig $configPath $serviceCaFile $tlsServerName

  $installedExe = Join-Path $InstallDir 'device-agent.exe'
  if (-not (Test-Path $installedExe)) {
    Fail 4 ('installed exe not found: ' + $installedExe)
  }
  Install-Service $ServiceName $installedExe $configPath
  Send-BootstrapReport 'installed' 'service started'
  Write-Log '=== DeviceOps device-agent bootstrap success ==='
  exit 0
} catch {
  Send-BootstrapReport 'failed' $_.Exception.Message
  Fail 1 $_.Exception.Message
}
