<#
.SYNOPSIS
  Build and package the alcedo DeviceOps Windows x64 device-agent P2P release kit.
.DESCRIPTION
  Builds device-agent.exe with DEVICE_AGENT_BUILD_WINDOWS_AGENT=ON,
  DEVICE_AGENT_ENABLE_WINDOWS_P2P=ON, and DEVICE_AGENT_TERMINAL_FILE_DESKTOP_HTTPS=ON
  using vcpkg x64-windows dependencies (libcurl with OpenSSL backend, gRPC, Protobuf,
  OpenSSL, libtorrent, nlohmann-json), runs native unit tests + make-kit-lib.Tests.ps1,
  collects full third-party license notices for all installed vcpkg ports, and produces
  deviceops-agent-windows-x64-p2p-<version>.zip + .sha256 without bundling vc_redist.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$VcpkgRoot = $env:VCPKG_INSTALLATION_ROOT,
  [string]$Triplet = 'x64-windows-rel',
  [string]$OverlayTripletsDir = (Join-Path $PSScriptRoot 'vcpkg-triplets'),
  [string]$BuildDir = (Join-Path $PSScriptRoot '..\..\build-win-release'),
  [string]$OutDir = (Join-Path $PSScriptRoot '..\..\dist\windows'),
  [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$') {
  throw "Version must be SemVer without a leading v; got '$Version'"
}
if (-not $VcpkgRoot -or -not (Test-Path -LiteralPath $VcpkgRoot -PathType Container)) {
  throw "VcpkgRoot not found: '$VcpkgRoot'"
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$AgentRoot = Join-Path $RepoRoot 'device-agent'
$ToolchainFile = Join-Path $VcpkgRoot 'scripts\buildsystems\vcpkg.cmake'
$InstalledDir = Join-Path $VcpkgRoot "installed\$Triplet"
$BinDir = Join-Path $InstalledDir 'bin'
if ($OverlayTripletsDir) {
  $OverlayTripletsDir = [System.IO.Path]::GetFullPath($OverlayTripletsDir)
}

if (-not (Test-Path -LiteralPath $ToolchainFile -PathType Leaf)) {
  throw "vcpkg toolchain file missing: $ToolchainFile"
}
if (-not (Test-Path -LiteralPath $BinDir -PathType Container)) {
  throw "vcpkg $Triplet installed bin directory missing: $BinDir"
}

$env:PATH = "$BinDir;$env:PATH"

$BuildDir = [System.IO.Path]::GetFullPath($BuildDir)
$OutDir = [System.IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force -Path $BuildDir, $OutDir | Out-Null

Write-Host "==> Configuring Windows x64 P2P release build (version=$Version, triplet=$Triplet)"
$CmakeArgs = @(
  '-S', $AgentRoot,
  '-B', $BuildDir,
  '-G', 'Ninja',
  '-DCMAKE_BUILD_TYPE=Release',
  '-DCMAKE_TRY_COMPILE_CONFIGURATION=Release',
  '-DCMAKE_CXX_COMPILER=cl.exe',
  '-DDEVICE_AGENT_RELEASE_BUILD=ON',
  "-DDEVICE_AGENT_VERSION=$Version",
  '-DDEVICE_AGENT_BUILD_WINDOWS_AGENT=ON',
  '-DDEVICE_AGENT_ENABLE_WINDOWS_P2P=ON',
  '-DDEVICE_AGENT_BUILD_WINDOWS_P2P=ON',
  '-DDEVICE_AGENT_TERMINAL_FILE_DESKTOP_HTTPS=ON',
  '-DBUILD_EXAMPLES=OFF',
  '-DBUILD_TESTING=ON',
  '-DVCPKG_MANIFEST_INSTALL=OFF',
  "-DVCPKG_TARGET_TRIPLET=$Triplet",
  "-DVCPKG_HOST_TRIPLET=$Triplet",
  "-DCMAKE_TOOLCHAIN_FILE=$ToolchainFile"
)
if ($OverlayTripletsDir -and (Test-Path -LiteralPath $OverlayTripletsDir -PathType Container)) {
  $CmakeArgs += "-DVCPKG_OVERLAY_TRIPLETS=$OverlayTripletsDir"
}
& cmake @CmakeArgs
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed ($LASTEXITCODE)" }

$Targets = @(
  'device-agent',
  'terminal_file_policy_test',
  'terminal_file_archive_test',
  'terminal_file_upload_test',
  'terminal_file_root_test',
  'runtime_parameters_test',
  'terminal_config_executor_test',
  'terminal_config_root_test',
  'windows_download_manager_test',
  'windows_observability_test',
  'windows_reboot_executor_test',
  'capability_manifest_test',
  'command_handler_download_test',
  'p2p_download_manager_test',
  'windows_p2p_download_manager_test',
  'p2p_seeding_owner_test',
  'network_policy_test',
  'p2p_config_store_test',
  'rfb_protocol_test'
)

Write-Host "==> Building Windows targets"
& cmake --build $BuildDir --target @Targets --parallel
if ($LASTEXITCODE -ne 0) { throw "cmake build failed ($LASTEXITCODE)" }

$ExePath = Join-Path $BuildDir 'bin\device-agent.exe'
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
  throw "Expected binary missing: $ExePath"
}

$VerOut = (& $ExePath --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $VerOut -ne "device-agent $Version") {
  throw "Version verification failed: exit=$LASTEXITCODE out='$VerOut'"
}
Write-Host "==> Version check OK: $VerOut"

# Mechanical Gate 0 check: inspect Ninja compiler dependency graph for aux_/route.h
$DepsOut = & ninja -C $BuildDir -t deps
if ($LASTEXITCODE -ne 0 -or -not ($DepsOut -match 'libtorrent')) {
  throw "Failed to inspect Ninja compiler deps (or libtorrent headers missing from deps)"
}
if ($DepsOut -match 'aux_[/\\]route\.h') {
  throw "Unexpected aux_/route.h reference found in Windows build compiler deps"
}
Write-Host "==> Gate 0 include check OK: zero references to aux_/route.h in compiler deps"

if (-not $SkipTests) {
  Write-Host "==> Running Windows CTest + packaging unit tests"
  & ctest --test-dir $BuildDir `
    -R '^(terminal_file_|runtime_parameters_test$|terminal_config_(executor|root)_test$|windows_download_manager_test$|windows_observability_test$|windows_reboot_executor_test$|capability_manifest_test$|command_handler_download_test$)' `
    --output-on-failure
  if ($LASTEXITCODE -ne 0) { throw "ctest failed ($LASTEXITCODE)" }

  foreach ($directTest in @('windows_observability_test.exe', 'capability_manifest_test.exe', 'p2p_download_manager_test.exe', 'windows_p2p_download_manager_test.exe', 'p2p_seeding_owner_test.exe', 'network_policy_test.exe', 'p2p_config_store_test.exe', 'rfb_protocol_test.exe')) {
    $testExe = Join-Path $BuildDir "bin\$directTest"
    Write-Host "  Running $directTest"
    & $testExe
    if ($LASTEXITCODE -ne 0) { throw "$directTest failed ($LASTEXITCODE)" }
  }

  $KitLibTest = Join-Path $AgentRoot 'tests\windows-bootstrap\make-kit-lib.Tests.ps1'
  $PsExe = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell.exe' }
  & $PsExe -NoProfile -ExecutionPolicy Bypass -File $KitLibTest
  if ($LASTEXITCODE -ne 0) { throw "make-kit-lib.Tests.ps1 failed ($LASTEXITCODE)" }
}

# Stage payload binary + runtime DLLs (excluding Debug CRT DLLs)
$BundleDir = Join-Path $BuildDir 'kit-agent-bundle'
$LicensesDir = Join-Path $BuildDir 'kit-licenses'
Remove-Item -LiteralPath $BundleDir, $LicensesDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $BundleDir, $LicensesDir | Out-Null

Copy-Item -LiteralPath $ExePath -Destination $BundleDir -Force
foreach ($dllSourceDir in @((Join-Path $BuildDir 'bin'), $BinDir)) {
  Get-ChildItem -LiteralPath $dllSourceDir -Filter '*.dll' -File -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.Name -notmatch '^(msvcp140d|vcruntime140d|vcruntime140_1d|ucrtbased)\.dll$') {
      Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $BundleDir $_.Name) -Force
    }
  }
}

# Collect complete project + vcpkg third-party license notices
Copy-Item -LiteralPath (Join-Path $RepoRoot 'LICENSE') -Destination $LicensesDir -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot 'NOTICE') -Destination $LicensesDir -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot 'THIRD_PARTY_NOTICES.md') -Destination $LicensesDir -Force

$VcpkgLicensesDst = Join-Path $LicensesDir 'vcpkg'
New-Item -ItemType Directory -Force -Path $VcpkgLicensesDst | Out-Null
$ShareDir = Join-Path $InstalledDir 'share'
$PortCount = 0
Get-ChildItem -LiteralPath $ShareDir -Directory | Sort-Object Name | ForEach-Object {
  $copyrightFile = Join-Path $_.FullName 'copyright'
  if (Test-Path -LiteralPath $copyrightFile -PathType Leaf) {
    $dstPortDir = Join-Path $VcpkgLicensesDst $_.Name
    New-Item -ItemType Directory -Force -Path $dstPortDir | Out-Null
    Copy-Item -LiteralPath $copyrightFile -Destination (Join-Path $dstPortDir 'copyright') -Force
    $PortCount++
  }
}
if ($PortCount -eq 0) {
  throw "No vcpkg copyright files found under $ShareDir"
}

$VcpkgExe = Join-Path $VcpkgRoot 'vcpkg.exe'
if (Test-Path -LiteralPath $VcpkgExe -PathType Leaf) {
  (& $VcpkgExe list) | Where-Object { $_ -like "*:$Triplet*" } | Out-File -FilePath (Join-Path $LicensesDir 'vcpkg-packages.txt') -Encoding utf8
}
Write-Host "==> Collected $PortCount vcpkg port copyright files"

$OutZip = Join-Path $OutDir "deviceops-agent-windows-x64-p2p-$Version.zip"
$MakeKit = Join-Path $AgentRoot 'scripts\windows-bootstrap\make-kit.ps1'
& $MakeKit `
  -AgentDir $BundleDir `
  -AgentVersion $Version `
  -P2P `
  -LicensesDir $LicensesDir `
  -OutZip $OutZip
if ($LASTEXITCODE -ne 0) { throw "make-kit.ps1 failed ($LASTEXITCODE)" }

$ZipHash = (Get-FileHash -LiteralPath $OutZip -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipName = Split-Path -Leaf $OutZip
Set-Content -LiteralPath "$OutZip.sha256" -Value "$ZipHash  $ZipName" -Encoding ASCII
Write-Host "==> Windows P2P release kit ready: $OutZip ($ZipHash)"
