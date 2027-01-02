<#
.SYNOPSIS
  make-kit.ps1 的纯校验/清单构造函数库（无副作用，可被离线测试 dot-source）。
.DESCRIPTION
  ADR-20260831-01 B3 packaging：P2P-enabled kit 的显式闭包与 CRT 约束、
  版本格式门、DEVICE_AGENT_MANIFEST.txt 内容。全部为纯函数，便于
  tests/windows-bootstrap/make-kit-lib.Tests.ps1 离线确定性验证。
#>

# AgentVersion 必须是不带 v 前缀的 SemVer（与 CMake -DDEVICE_AGENT_VERSION 同规）。
function Test-AgentVersionFormat {
    param([string]$Version)
    if ([string]::IsNullOrEmpty($Version)) { return $false }
    if ($Version.StartsWith('v')) { return $false }
    return $Version -match '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
}

# P2P-enabled kit 的显式闭包要求（ADR-20260831-01 D7）：
# torrent-rasterbar.dll（libtorrent）+ libcrypto-3-x64.dll（OpenSSL，传递依赖）。
# 返回缺失文件名数组；空数组 = closure 满足。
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

function Get-P2PClosureMissing {
    param([string]$AgentDir, [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64')
    $missing = @()
    $names = @('torrent-rasterbar.dll', "libcrypto-3-$Architecture.dll")
    if ($Architecture -eq 'arm64') { $names += 'libssl-3-arm64.dll' }
    foreach ($name in $names) {
        if (-not (Test-Path -LiteralPath (Join-Path $AgentDir $name) -PathType Leaf)) {
            $missing += $name
        }
    }
    # 前置逗号防止单元素数组被管线展开成标量（调用方 $x[0] 会取到首字符）。
    return ,$missing
}

function Assert-Arm64Closure {
    param([string]$AgentDir, [string]$VcRedistPath)
    foreach ($dll in @(Get-ChildItem -LiteralPath $AgentDir -Filter '*.dll' -File)) {
        if ((Get-PeArchitecture -Path $dll.FullName) -ne 'arm64') { throw "Non-ARM64 DLL: $($dll.Name)" }
    }
    if ($VcRedistPath) {
        if ((Split-Path -Leaf $VcRedistPath) -ne 'vc_redist.arm64.exe' -or
            -not (Test-Path -LiteralPath $VcRedistPath -PathType Leaf)) {
            throw 'ARM64 kit requires a supplied vc_redist.arm64.exe'
        }
        $signature = Get-AuthenticodeSignature -FilePath $VcRedistPath
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation(,|$)') {
            throw 'ARM64 VC++ redistributable signature verification failed'
        }
    } else {
        foreach ($name in @('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')) {
            if (-not (Test-Path -LiteralPath (Join-Path $AgentDir $name) -PathType Leaf)) { throw "Missing ARM64 CRT: $name" }
        }
    }
}

# Release CRT 约束：kit 不得混入 Debug CRT（*d.dll）——装到设备会因
# Debug Runtime 缺失而 1053。返回发现的 Debug CRT 文件名数组；空 = 干净。
function Get-DebugCrtPresent {
    param([string]$AgentDir)
    $found = @()
    foreach ($name in @('msvcp140d.dll', 'vcruntime140d.dll', 'vcruntime140_1d.dll', 'ucrtbased.dll')) {
        if (Test-Path -LiteralPath (Join-Path $AgentDir $name) -PathType Leaf) {
            $found += $name
        }
    }
    return ,$found
}

# DEVICE_AGENT_MANIFEST.txt 内容（ADR-20260831-01 D7 / task §3.5）：
# format=1、agent_version（与 --version 逐字一致）、windows_p2p=enabled|disabled。
function New-KitManifestLines {
    param(
        [string]$Version,
        [bool]$P2P,
        [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64'
    )
    $p2pValue = 'disabled'
    if ($P2P) { $p2pValue = 'enabled' }
    $lines = @('format=1', ('agent_version=' + $Version), ('windows_p2p=' + $p2pValue))
    if ($Architecture -eq 'arm64') { $lines += 'architecture=arm64' }
    return $lines
}

function New-KitChecksumLines {
    param([string]$Stage)
    # -Name is relative to the enumerated directory even when TEMP uses an
    # 8.3 alias or contains dot segments. Do not slice an absolute FullName.
    Get-ChildItem -LiteralPath $Stage -File -Recurse -Name | Sort-Object | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath (Join-Path $Stage $_) -Algorithm SHA256).Hash.ToLowerInvariant()
        $hash + '  ' + $_.Replace('\', '/')
    }
}

# Verify the finished archive, including paths, before publishing its sidecar.
function Assert-KitArchiveChecksums {
    param([string]$Path)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $files = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        $manifest = $null
        foreach ($entry in $zip.Entries) {
            if (!$entry.Name) { continue }
            if ($entry.FullName -ceq 'SHA256SUMS.txt') {
                if ($null -ne $manifest) { throw 'Duplicate kit checksum manifest' }
                $manifest = $entry
                continue
            }
            $stream = $entry.Open()
            try {
                $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()
                $files.Add($entry.FullName, $hash)
            } finally { $stream.Dispose() }
        }
        if (!$manifest -or !$files.Count) { throw 'Missing kit checksum manifest or payload' }
        $reader = [IO.StreamReader]::new($manifest.Open())
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line -cnotmatch '^([0-9a-f]{64})  (.+)$' -or
                    $files[$Matches[2]] -cne $Matches[1]) {
                    throw "Invalid kit checksum or path: $line"
                }
                [void]$files.Remove($Matches[2])
            }
        } finally { $reader.Dispose() }
        if ($files.Count) { throw 'Unlisted file in kit archive' }
    } finally { $zip.Dispose() }
}

Export-ModuleMember -Function Test-AgentVersionFormat, Get-PeArchitecture, Get-P2PClosureMissing, Assert-Arm64Closure, Get-DebugCrtPresent, New-KitManifestLines, New-KitChecksumLines, Assert-KitArchiveChecksums
