<#
.SYNOPSIS
    Tamper-proof GPLv3-only compliance, PE import, capability parity & CCS verifier for Vortex `ffmpeg-min`.
.DESCRIPTION
    Enforces ADR-013, ADR-020, and R3-T04 (`C5-025`, `C5-026`, `INV-FF01`..`INV-FF04`):
    1. Audits the ENTIRE `build-ffmpeg-min.sh` (comment-stripped, quote-normalized, zero marker-window
       bypass) and `versions.env` for GPLv3-only flags, zero `--disable-gpl`/`--disable-version3`
       overrides, zero nonfree/GPL-incompatible tokens, bit-for-bit reproducibility controls, and
       1:1 `FfmpegMuxer` capability parity (zero `hls`/`dash`/`crypto` attack surface).
    2. When `-FfmpegPath` is provided (mandatory when `-RequireBinary` is set), verifies:
       - Strict `< 15 MiB` (`15,728,640` bytes) binary ceiling;
       - Pure-PowerShell PE32/PE32+ Import Table audit permitting ONLY stock Windows OS system DLLs;
       - Live `ffmpeg.exe -hide_banner -buildconf`, `-L` (`GPL version 3 or later`), and `-version`;
       - Complete `dist/` legal & CCS bundle (`COPYING.GPLv3`, `COPYING.LAME-LGPLv2.1`,
         `COPYING.OPUS-BSD3`, `BUILD-PROVENANCE.txt`, `ccs/*`, and verified `SHA256SUMS`).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$FfmpegPath = "",

    [Parameter(Mandatory = $false)]
    [string]$BuildScriptPath = "",

    [Parameter(Mandatory = $false)]
    [string]$VersionsEnvPath = "",

    [Parameter(Mandatory = $false)]
    [string]$DistDir = "",

    [Parameter(Mandatory = $false)]
    [switch]$RequireBinary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$MaxBinaryBytes = 15728640

$ForbiddenLicenseTokens = @(
    "--enable-nonfree",
    "libfdk_aac",
    "fdk-aac",
    "libfdk-aac",
    "openssl",
    "libnpp",
    "cuda-nvcc",
    "decklink",
    "libndi_newtek",
    "nonfree and unredistributable"
)

$ForbiddenOverrideTokens = @(
    "--disable-gpl",
    "--disable-version3"
)

$AllowedSystemDlls = @(
    "kernel32.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "advapi32.dll",
    "bcrypt.dll",
    "ws2_32.dll",
    "shell32.dll",
    "user32.dll",
    "ole32.dll",
    "shlwapi.dll",
    "iphlpapi.dll"
)

$RequiredComponents = @{
    "demuxer"  = @("mov", "matroska", "mpegts", "mp3", "ogg", "flac", "aac", "ac3", "eac3", "wav", "concat", "ffmetadata", "srt", "webvtt", "ass", "ttml")
    "muxer"    = @("mp4", "mov", "ipod", "matroska", "webm", "mpegts", "mp3", "ogg", "opus", "flac", "adts", "wav", "ffmetadata", "srt", "webvtt", "ass")
    "parser"   = @("aac", "aac_latm", "flac", "h264", "hevc", "mpegaudio", "opus", "vorbis", "vp8", "vp9", "av1")
    "bsf"      = @("aac_adtstoasc", "h264_mp4toannexb", "hevc_mp4toannexb", "vp9_superframe", "av1_metadata")
    "protocol" = @("file", "pipe")
    "decoder"  = @("aac", "mp3", "mp3float", "opus", "libopus", "flac", "vorbis", "pcm_s16le", "pcm_f32le", "srt", "subrip", "webvtt", "ass", "ssa", "mov_text", "ttml")
    "encoder"  = @("aac", "libmp3lame", "libopus", "flac", "pcm_s16le", "mov_text", "srt", "subrip", "webvtt", "ass", "ssa")
    "filter"   = @("aresample", "anull", "aformat", "volume")
}

$ForbiddenComponents = @{
    "demuxer"  = @("hls", "dash")
    "protocol" = @("crypto", "http", "https", "tcp", "tls", "udp", "rtmp", "rtsp", "ftp")
}

function Strip-ShellComment {
    param([string]$Line)
    $sb = New-Object System.Text.StringBuilder
    $inSingle = $false
    $inDouble = $false
    $escaped = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($escaped) {
            [void]$sb.Append($ch)
            $escaped = $false
            continue
        }
        if ($ch -eq '\' -and -not $inSingle) {
            [void]$sb.Append($ch)
            $escaped = $true
            continue
        }
        if ($ch -eq "'" -and -not $inDouble) {
            $inSingle = -not $inSingle
            [void]$sb.Append($ch)
            continue
        }
        if ($ch -eq '"' -and -not $inSingle) {
            $inDouble = -not $inDouble
            [void]$sb.Append($ch)
            continue
        }
        if ($ch -eq '#' -and -not $inSingle -and -not $inDouble) {
            break
        }
        [void]$sb.Append($ch)
    }
    return $sb.ToString()
}

function Normalize-ShellQuotes {
    param([string]$Text)
    # Strip shell quote delimiters so obfuscations like --enable-"nonfree" or --enable-'nonfree'
    # normalize directly to --enable-nonfree for scanning.
    return ($Text -replace '["'']', '')
}

function Assert-NoForbiddenTokens {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$ContextLabel
    )
    $lowered = $Text.ToLowerInvariant()
    foreach ($override in $ForbiddenOverrideTokens) {
        if ($lowered.Contains($override)) {
            throw "FATAL [ADR-013/ADR-020]: Forbidden license override '$override' found in $ContextLabel"
        }
    }
    foreach ($token in $ForbiddenLicenseTokens) {
        if ($lowered.Contains($token)) {
            throw "FATAL [ADR-013/ADR-020]: Forbidden nonfree/incompatible token '$token' found in $ContextLabel"
        }
    }
}

function Assert-GplV3BuildConf {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$ContextLabel
    )
    $lowered = $Text.ToLowerInvariant()
    if (-not ($lowered.Contains("--enable-gpl") -and $lowered.Contains("--enable-version3"))) {
        throw "FATAL [ADR-013/ADR-020]: Missing mandatory --enable-gpl and --enable-version3 in $ContextLabel"
    }
    Assert-NoForbiddenTokens -Text $Text -ContextLabel $ContextLabel
}

function Parse-VersionsEnv {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "FATAL: versions.env not found at $Path"
    }
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $vars = @{}
    foreach ($rawLine in ($raw -split "`n")) {
        $line = (Strip-ShellComment -Line ($rawLine.TrimEnd("`r"))).Trim()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^([A-Z0-9_]+)="([^"]*)"$') {
            $name = $Matches[1]
            $val = $Matches[2]
            $val = [regex]::Replace($val, '\$\{([A-Z0-9_]+)\}', {
                param($m)
                $key = $m.Groups[1].Value
                if ($vars.ContainsKey($key)) { return $vars[$key] }
                return $m.Value
            })
            $vars[$name] = $val
        }
    }
    if ($vars["LICENSE_SPDX"] -ne "GPL-3.0-or-later") {
        throw "FATAL [C5-025]: versions.env LICENSE_SPDX must be 'GPL-3.0-or-later'"
    }
    if ($vars["MINGW_TARGET_TRIPLE"] -ne "x86_64-pc-windows-gnu") {
        throw "FATAL [C5-025/C5-026]: versions.env MINGW_TARGET_TRIPLE must be 'x86_64-pc-windows-gnu'"
    }
    if ($raw -match 'x86_64-pc-windows-msvc') {
        throw "FATAL [C5-025/C5-026]: versions.env must not hardcode x86_64-pc-windows-msvc"
    }
    foreach ($hashKey in @("FFMPEG_TARBALL_SHA256", "LAME_TARBALL_SHA256", "OPUS_TARBALL_SHA256")) {
        if (-not $vars.ContainsKey($hashKey) -or $vars[$hashKey] -notmatch '^[0-9a-f]{64}$') {
            throw "FATAL [C5-026]: versions.env missing valid 64-hex SHA-256 for $hashKey"
        }
    }
    return $vars
}

function Audit-BuildScript {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "FATAL: Build script not found at $Path"
    }
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $lines = $raw -split "`n"

    $activeLines = New-Object System.Collections.Generic.List[string]
    $configureActiveLines = New-Object System.Collections.Generic.List[string]
    $guardActiveLines = New-Object System.Collections.Generic.List[string]
    $inForbiddenFunc = $false
    $inForbiddenArray = $false
    $inConfigureArray = $false
    $enabledInConfigure = @{}
    $enabledAnywhere = @{}
    $lineNo = 0

    foreach ($rawLine in $lines) {
        $lineNo++
        $code = (Strip-ShellComment -Line ($rawLine.TrimEnd("`r"))).Trim()
        if ([string]::IsNullOrWhiteSpace($code)) { continue }

        if ($code -match '^assert_gplv3_only_flags\s*\(\)\s*\{') {
            $inForbiddenFunc = $true
        }

        if ($inForbiddenFunc) {
            [void]$guardActiveLines.Add($code)
        }

        if ($inForbiddenFunc -and $code -eq '}') {
            $inForbiddenFunc = $false
            $inForbiddenArray = $false
            [void]$activeLines.Add($code)
            continue
        }

        if ($inForbiddenFunc -and $code -match '^local\s+forbidden_patterns=\(\s*$') {
            $inForbiddenArray = $true
            [void]$activeLines.Add($code)
            continue
        }
        if ($inForbiddenArray -and $code -eq ')') {
            $inForbiddenArray = $false
            [void]$activeLines.Add($code)
            continue
        }

        # Track real CONFIGURE_FLAGS=(...) / CONFIGURE_FLAGS+=(...) / ./configure lines
        # strictly OUTSIDE guard functions so guard string checks can never mask a
        # commented-out or removed flag in CONFIGURE_FLAGS.
        $isConfigureLine = $false
        if (-not $inForbiddenFunc) {
            if ($code -match '^CONFIGURE_FLAGS\+?=\(') {
                $isConfigureLine = $true
                if ($code -notmatch '\)\s*$') {
                    $inConfigureArray = $true
                }
            } elseif ($inConfigureArray) {
                $isConfigureLine = $true
                if ($code -eq ')') {
                    $inConfigureArray = $false
                }
            } elseif ($code -match '^\./configure\b') {
                $isConfigureLine = $true
            }
        }
        if ($isConfigureLine) {
            [void]$configureActiveLines.Add($code)
        }

        # Strictly exempt ONLY pure quoted string literals inside `forbidden_patterns=(...)`
        # (zero command substitutions, assignments, parens, or shell operators) and explicit
        # `if grep -Eqi '...' ffbuild/config.mak; then` / `assert_gplv3_license_text` denylist checks.
        $isPureDenylistLiteral = $inForbiddenArray -and ($code -match '^(?:"[^"`$;|&()]*"|''[^'']*'')+$')
        $isConfigMakGuard = $code -match '^if\s+grep\s+-Eqi\s+''[^'']*''\s+ffbuild/config\.mak;\s*then$'
        $isLicenseDenylistCheck = $code -match '^if\s+\[\[\s+"\$\{lowered\}"\s+==\s+\*"nonfree and unredistributable"\*\s+\]\];\s*then$'
        $isOverrideGuardCheck = $inForbiddenFunc -and ($code -match '^if\s+\[\[\s+"\$\{lowered\}"\s+==\s+\*"--disable-gpl"\*\s+\|\|\s+"\$\{lowered\}"\s+==\s+\*"--disable-version3"\*\s+\]\];\s*then$')

        if (-not ($isPureDenylistLiteral -or $isConfigMakGuard -or $isLicenseDenylistCheck -or $isOverrideGuardCheck)) {
            $normalized = Normalize-ShellQuotes -Text $code
            Assert-NoForbiddenTokens -Text $code -ContextLabel "${Path}:${lineNo}"
            Assert-NoForbiddenTokens -Text $normalized -ContextLabel "${Path}:${lineNo} (quote-normalized)"
        }

        # Reject any non-allowlisted --prefix= (only relative "../prefix" for FFmpeg and virtual "/prefix"
        # with DESTDIR for Autotools deps are allowed), host-path extra flags, msvc mode,
        # host PKG_CONFIG_PATH exports, and masked `wine ... || true`.
        if ($code -match '--prefix=([^\s\\]+)') {
            $prefixVal = $Matches[1]
            if ($prefixVal -notin @('"../prefix"', '../prefix', '"/prefix"', '/prefix')) {
                throw "FATAL [INV-FF03/C5-026]: Non-reproducible host --prefix=$prefixVal found at ${Path}:${lineNo}: $code"
            }
        }
        if ($code -match '--extra-(c|ld)flags=.*\$\{?(BUILD_ROOT|PREFIX_DIR)\}?') {
            throw "FATAL [INV-FF03/C5-026]: Absolute host path baked into extra compiler/linker flag at ${Path}:${lineNo}: $code"
        }
        if ($code -match '(^|\s)msvc\)|--toolchain=msvc') {
            throw "FATAL [C5-026]: Unsupported legacy msvc toolchain construct found at ${Path}:${lineNo}: $code"
        }
        if ($code -match '^export\s+PKG_CONFIG_PATH=') {
            throw "FATAL [INV-FF03/C5-026]: Host-bleeding PKG_CONFIG_PATH export found at ${Path}:${lineNo}"
        }
        if ($code -match '\bwine\b.*\|\|\s*true') {
            throw "FATAL [INV-FF01/C5-025]: Masked wine verification (`|| true`) found at ${Path}:${lineNo}"
        }

        # Parse all active --enable-<kind>=a,b,c component flags across the entire script
        # (including inline appends like CONFIGURE_FLAGS+=(--enable-demuxer="hls")).
        $normalizedForFlags = Normalize-ShellQuotes -Text $code
        foreach ($m in [regex]::Matches($normalizedForFlags, '(?:^|[\s(+])--enable-([a-z]+)=([A-Za-z0-9_,]+)')) {
            $kind = $m.Groups[1].Value.ToLowerInvariant()
            if (-not $enabledAnywhere.ContainsKey($kind)) {
                $enabledAnywhere[$kind] = New-Object 'System.Collections.Generic.HashSet[string]'
            }
            if ($isConfigureLine -and -not $enabledInConfigure.ContainsKey($kind)) {
                $enabledInConfigure[$kind] = New-Object 'System.Collections.Generic.HashSet[string]'
            }
            foreach ($item in ($m.Groups[2].Value.ToLowerInvariant() -split ',')) {
                if (-not [string]::IsNullOrWhiteSpace($item)) {
                    [void]$enabledAnywhere[$kind].Add($item)
                    if ($isConfigureLine) {
                        [void]$enabledInConfigure[$kind].Add($item)
                    }
                }
            }
        }

        [void]$activeLines.Add($code)
    }

    $activeJoined = ($activeLines.ToArray() -join "`n")
    $configureJoined = ($configureActiveLines.ToArray() -join "`n")
    $guardJoined = ($guardActiveLines.ToArray() -join "`n")

    # Mandatory active configure flags MUST appear inside real CONFIGURE_FLAGS / ./configure code.
    $requiredConfigureFlags = @(
        '--prefix="../prefix"',
        '--enable-gpl',
        '--enable-version3',
        '--disable-everything',
        '--disable-debug',
        '--disable-doc',
        '--disable-autodetect',
        '--disable-network',
        '--disable-ffplay',
        '--disable-ffprobe',
        '--disable-shared',
        '--enable-static',
        '--enable-small',
        '--disable-pthreads',
        '--enable-w32threads',
        '--enable-libmp3lame',
        '--enable-libopus',
        '-specs=../repro.specs',
        '-Wl,--no-insert-timestamp'
    )
    foreach ($req in $requiredConfigureFlags) {
        if (-not $configureJoined.Contains($req)) {
            throw "FATAL [C5-025/C5-026]: Required active configure flag '$req' missing from CONFIGURE_FLAGS in $Path"
        }
    }

    # Mandatory build-script guard & reproducibility directives across the script.
    $requiredScriptDirectives = @(
        'unset PKG_CONFIG_PATH',
        'PKG_CONFIG_LIBDIR=',
        'SOURCE_DATE_EPOCH',
        'ZERO_AR_DATE=1',
        'COPYING.GPLv3',
        'COPYING.LAME-LGPLv2.1',
        'COPYING.OPUS-BSD3',
        'assert_gplv3_only_flags',
        'assert_pe_dll_imports_clean',
        '-hide_banner -L'
    )
    foreach ($req in $requiredScriptDirectives) {
        if (-not $activeJoined.Contains($req)) {
            throw "FATAL [C5-025/C5-026]: Required active directive '$req' missing from $Path"
        }
    }

    # Verify assert_gplv3_only_flags guard conditions themselves remain active (not commented out).
    $requiredGuardChecks = @(
        'if [[ "${lowered}" != *"--enable-gpl"* || "${lowered}" != *"--enable-version3"* ]]; then',
        'if [[ "${lowered}" == *"--disable-gpl"* || "${lowered}" == *"--disable-version3"* ]]; then'
    )
    foreach ($guardReq in $requiredGuardChecks) {
        if (-not $guardJoined.Contains($guardReq)) {
            throw "FATAL [C5-025]: assert_gplv3_only_flags guard missing active check: $guardReq in $Path"
        }
    }

    # Verify 1:1 FfmpegMuxer capability parity strictly inside real CONFIGURE_FLAGS (INV-FF04).
    foreach ($kind in $RequiredComponents.Keys) {
        if (-not $enabledInConfigure.ContainsKey($kind)) {
            throw "FATAL [INV-FF04]: Missing active --enable-$kind=... in CONFIGURE_FLAGS of $Path"
        }
        $set = $enabledInConfigure[$kind]
        foreach ($item in $RequiredComponents[$kind]) {
            if (-not $set.Contains($item)) {
                throw "FATAL [INV-FF04]: Missing required --enable-$kind component '$item' in CONFIGURE_FLAGS of $Path"
            }
        }
    }

    # Verify zero forbidden network/local-exfiltration capabilities ANYWHERE in the script (INV-FF04).
    foreach ($kind in $ForbiddenComponents.Keys) {
        if ($enabledAnywhere.ContainsKey($kind)) {
            $set = $enabledAnywhere[$kind]
            foreach ($badItem in $ForbiddenComponents[$kind]) {
                if ($set.Contains($badItem)) {
                    throw "FATAL [INV-FF04]: Forbidden --enable-$kind component '$badItem' enabled in $Path"
                }
            }
        }
    }
}

function Read-UInt16LE {
    param([byte[]]$Bytes, [uint64]$Offset)
    if ($Bytes.Length -lt 2 -or $Offset -gt ([uint64]$Bytes.Length - 2)) {
        throw "FATAL [INV-FF02]: Truncated PE binary while reading UInt16 at offset $Offset"
    }
    return [BitConverter]::ToUInt16($Bytes, [int]$Offset)
}

function Read-UInt32LE {
    param([byte[]]$Bytes, [uint64]$Offset)
    if ($Bytes.Length -lt 4 -or $Offset -gt ([uint64]$Bytes.Length - 4)) {
        throw "FATAL [INV-FF02]: Truncated PE binary while reading UInt32 at offset $Offset"
    }
    return [BitConverter]::ToUInt32($Bytes, [int]$Offset)
}

function Convert-RvaToFileOffset {
    param([uint64]$Rva, [object[]]$Sections, [uint64]$FileLength)
    foreach ($sec in $Sections) {
        $span = [Math]::Max([uint64]$sec.VirtualSize, [uint64]$sec.RawSize)
        if ($Rva -ge [uint64]$sec.VirtualAddress -and $Rva -lt ([uint64]$sec.VirtualAddress + $span)) {
            $off = [uint64]$sec.RawPointer + ($Rva - [uint64]$sec.VirtualAddress)
            if ($off -ge $FileLength) {
                throw "FATAL [INV-FF02]: PE RVA 0x$($Rva.ToString('X')) maps beyond file length"
            }
            return $off
        }
    }
    throw "FATAL [INV-FF02]: PE RVA 0x$($Rva.ToString('X')) does not map to any section"
}

function Get-PeImportedDlls {
    param([Parameter(Mandatory = $true)][string]$BinaryPath)
    $bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    $len = [uint64]$bytes.Length
    if ($len -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "FATAL [INV-FF02]: '$BinaryPath' is not a valid Windows PE executable (missing MZ header)"
    }

    $eLfanew = [uint64](Read-UInt32LE -Bytes $bytes -Offset 0x3C)
    if (($eLfanew + 24) -gt $len -or
        $bytes[$eLfanew] -ne 0x50 -or $bytes[$eLfanew + 1] -ne 0x45 -or
        $bytes[$eLfanew + 2] -ne 0x00 -or $bytes[$eLfanew + 3] -ne 0x00) {
        throw "FATAL [INV-FF02]: '$BinaryPath' has invalid PE signature at offset $eLfanew"
    }

    $coffOffset = $eLfanew + 4
    $numSections = [int](Read-UInt16LE -Bytes $bytes -Offset ($coffOffset + 2))
    $optSize = [uint64](Read-UInt16LE -Bytes $bytes -Offset ($coffOffset + 16))
    $optOffset = $coffOffset + 20
    if ($numSections -le 0 -or $numSections -gt 96 -or ($optOffset + $optSize) -gt $len) {
        throw "FATAL [INV-FF02]: '$BinaryPath' has invalid COFF section/optional header bounds"
    }

    $magic = Read-UInt16LE -Bytes $bytes -Offset $optOffset
    if ($magic -eq 0x020B) {
        $numRvaOffset = $optOffset + 108
        $ddOffset = $optOffset + 112
    } elseif ($magic -eq 0x010B) {
        $numRvaOffset = $optOffset + 92
        $ddOffset = $optOffset + 96
    } else {
        throw "FATAL [INV-FF02]: '$BinaryPath' has unsupported PE Optional Header magic 0x$($magic.ToString('X4'))"
    }

    $numRva = Read-UInt32LE -Bytes $bytes -Offset $numRvaOffset
    if ($numRva -lt 2) {
        throw "FATAL [INV-FF02]: '$BinaryPath' omits PE Import DataDirectory"
    }

    $importRva = [uint64](Read-UInt32LE -Bytes $bytes -Offset ($ddOffset + 8))
    $importSize = [uint64](Read-UInt32LE -Bytes $bytes -Offset ($ddOffset + 12))
    if ($importRva -eq 0 -or $importSize -eq 0) {
        throw "FATAL [INV-FF02]: '$BinaryPath' has an empty PE Import Table"
    }

    if ($numRva -gt 13) {
        $delayRva = [uint64](Read-UInt32LE -Bytes $bytes -Offset ($ddOffset + 104))
        $delaySize = [uint64](Read-UInt32LE -Bytes $bytes -Offset ($ddOffset + 108))
        if ($delayRva -ne 0 -or $delaySize -ne 0) {
            throw "FATAL [INV-FF02]: Static ffmpeg.exe must not contain a PE Delay-Load Import Table"
        }
    }

    $secTableOffset = $optOffset + $optSize
    $sections = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $secTableOffset + ([uint64]$i * 40)
        [void]$sections.Add([pscustomobject]@{
            VirtualSize    = Read-UInt32LE -Bytes $bytes -Offset ($s + 8)
            VirtualAddress = Read-UInt32LE -Bytes $bytes -Offset ($s + 12)
            RawSize        = Read-UInt32LE -Bytes $bytes -Offset ($s + 16)
            RawPointer     = Read-UInt32LE -Bytes $bytes -Offset ($s + 20)
        })
    }

    $secArray = $sections.ToArray()
    $descOffset = Convert-RvaToFileOffset -Rva $importRva -Sections $secArray -FileLength $len
    $dlls = New-Object System.Collections.Generic.List[string]

    for ($idx = 0; $idx -lt 4096; $idx++) {
        $cur = $descOffset + ([uint64]$idx * 20)
        $oft = Read-UInt32LE -Bytes $bytes -Offset $cur
        $ts = Read-UInt32LE -Bytes $bytes -Offset ($cur + 4)
        $fc = Read-UInt32LE -Bytes $bytes -Offset ($cur + 8)
        $nameRva = [uint64](Read-UInt32LE -Bytes $bytes -Offset ($cur + 12))
        $ft = Read-UInt32LE -Bytes $bytes -Offset ($cur + 16)
        if ($oft -eq 0 -and $ts -eq 0 -and $fc -eq 0 -and $nameRva -eq 0 -and $ft -eq 0) {
            break
        }
        if ($nameRva -eq 0) {
            throw "FATAL [INV-FF02]: Malformed PE import descriptor with zero Name RVA"
        }
        $nameOff = Convert-RvaToFileOffset -Rva $nameRva -Sections $secArray -FileLength $len
        $nameBytes = New-Object System.Collections.Generic.List[byte]
        for ($j = 0; $j -lt 260; $j++) {
            $pos = $nameOff + [uint64]$j
            if ($pos -ge $len) {
                throw "FATAL [INV-FF02]: Unterminated DLL name string in PE Import Table"
            }
            $b = $bytes[$pos]
            if ($b -eq 0) { break }
            if ($b -lt 0x20 -or $b -gt 0x7E) {
                throw "FATAL [INV-FF02]: Non-ASCII byte 0x$($b.ToString('X2')) in PE Import Table DLL name"
            }
            [void]$nameBytes.Add($b)
        }
        $dllName = [System.Text.Encoding]::ASCII.GetString($nameBytes.ToArray())
        if ([string]::IsNullOrWhiteSpace($dllName)) {
            throw "FATAL [INV-FF02]: Empty DLL name in PE Import Table"
        }
        [void]$dlls.Add($dllName)
    }

    return @($dlls.ToArray())
}

function Audit-DistLegalBundle {
    param(
        [Parameter(Mandatory = $true)][string]$EffectiveDistDir,
        [Parameter(Mandatory = $true)][hashtable]$Versions
    )
    if (-not (Test-Path -LiteralPath $EffectiveDistDir -PathType Container)) {
        throw "FATAL [INV-FF02]: Distribution directory not found: $EffectiveDistDir"
    }

    $requiredRelPaths = @(
        "ffmpeg.exe",
        "COPYING.GPLv3",
        "COPYING.LAME-LGPLv2.1",
        "COPYING.OPUS-BSD3",
        "BUILD-PROVENANCE.txt",
        ("ccs/" + $Versions["FFMPEG_TARBALL"]),
        ("ccs/" + $Versions["LAME_TARBALL"]),
        ("ccs/" + $Versions["OPUS_TARBALL"])
    )

    foreach ($rel in $requiredRelPaths) {
        $full = Join-Path $EffectiveDistDir ($rel -replace '/', [IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "FATAL [INV-FF02]: Required legal/CCS artifact missing from dist/: $rel"
        }
        $info = Get-Item -LiteralPath $full
        if ($info.Length -le 0) {
            throw "FATAL [INV-FF02]: Required legal/CCS artifact is empty: $rel"
        }
    }

    $provPath = Join-Path $EffectiveDistDir "BUILD-PROVENANCE.txt"
    $provText = [System.IO.File]::ReadAllText($provPath, [System.Text.Encoding]::UTF8)
    if ($provText -notmatch '(?m)^license=GPL-3\.0-or-later\r?$') {
        throw "FATAL [INV-FF02]: BUILD-PROVENANCE.txt missing license=GPL-3.0-or-later"
    }
    if ($provText -notmatch '(?m)^target_triple=x86_64-pc-windows-gnu\r?$') {
        throw "FATAL [INV-FF02/C5-025]: BUILD-PROVENANCE.txt must declare target_triple=x86_64-pc-windows-gnu"
    }
    if ($provText -match 'x86_64-pc-windows-msvc') {
        throw "FATAL [C5-025]: BUILD-PROVENANCE.txt contains falsified x86_64-pc-windows-msvc target_triple"
    }
    if ($provText -notmatch '(?m)^toolchain_mode=mingw\r?$') {
        throw "FATAL [C5-026]: BUILD-PROVENANCE.txt must declare toolchain_mode=mingw"
    }

    $sumsPath = Join-Path $EffectiveDistDir "SHA256SUMS"
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        throw "FATAL [INV-FF02]: SHA256SUMS manifest missing from $EffectiveDistDir"
    }
    $sumsText = [System.IO.File]::ReadAllText($sumsPath, [System.Text.Encoding]::UTF8)
    $listed = @{}
    foreach ($rawLine in ($sumsText -split "`n")) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            throw "FATAL [INV-FF02]: Malformed line in SHA256SUMS: $line"
        }
        $expectedHash = $Matches[1].ToLowerInvariant()
        $relPath = ($Matches[2].Trim() -replace '\\', '/')
        if ($relPath.StartsWith("/") -or $relPath.Contains("..") -or $relPath.Contains(":")) {
            throw "FATAL [INV-FF02]: Unsafe path traversal or absolute path in SHA256SUMS: $relPath"
        }
        $targetFile = Join-Path $EffectiveDistDir ($relPath -replace '/', [IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $targetFile -PathType Leaf)) {
            throw "FATAL [INV-FF02]: File listed in SHA256SUMS does not exist: $relPath"
        }
        $actualHash = (Get-FileHash -LiteralPath $targetFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "FATAL [INV-FF02]: SHA-256 mismatch for '$relPath' (expected $expectedHash, actual $actualHash)"
        }
        $listed[$relPath] = $expectedHash
    }

    foreach ($req in $requiredRelPaths) {
        if (-not $listed.ContainsKey($req)) {
            throw "FATAL [INV-FF02]: SHA256SUMS is missing mandatory artifact entry '$req'"
        }
    }
}

try {
    if ([string]::IsNullOrWhiteSpace($BuildScriptPath)) {
        $BuildScriptPath = Join-Path $PSScriptRoot "build-ffmpeg-min.sh"
    }
    if ([string]::IsNullOrWhiteSpace($VersionsEnvPath)) {
        $VersionsEnvPath = Join-Path $PSScriptRoot "versions.env"
    }

    $versions = Parse-VersionsEnv -Path $VersionsEnvPath
    Audit-BuildScript -Path $BuildScriptPath
    Write-Output "[OK] Whole-script recipe, reproducibility controls & 1:1 FfmpegMuxer parity verified (GPL-3.0-or-later)."

    if ($RequireBinary -and [string]::IsNullOrWhiteSpace($FfmpegPath)) {
        throw "FATAL [C5-025]: -RequireBinary was specified; -FfmpegPath must point to a built ffmpeg.exe binary."
    }

    if (-not [string]::IsNullOrWhiteSpace($FfmpegPath)) {
        if (-not (Test-Path -LiteralPath $FfmpegPath -PathType Leaf)) {
            throw "FATAL [INV-FF02]: ffmpeg binary not found at $FfmpegPath"
        }

        $item = Get-Item -LiteralPath $FfmpegPath
        if ($item.Length -le 0 -or $item.Length -ge $MaxBinaryBytes) {
            throw "FATAL [INV-FF02]: Binary size $($item.Length) bytes violates strict < $MaxBinaryBytes bytes (15 MiB) ceiling!"
        }

        # Inspect PE32/PE32+ Import Table BEFORE executing the binary.
        $importedDlls = @(Get-PeImportedDlls -BinaryPath $FfmpegPath)
        if ($importedDlls.Count -eq 0) {
            throw "FATAL [INV-FF02]: PE Import Table yielded zero DLLs for $FfmpegPath"
        }
        $unauthorized = @()
        foreach ($dll in $importedDlls) {
            if ($AllowedSystemDlls -notcontains $dll.ToLowerInvariant()) {
                $unauthorized += $dll
            }
        }
        if ($unauthorized.Count -gt 0) {
            throw ("FATAL [INV-FF02]: Unauthorized non-OS PE DLL import(s) detected in {0}: {1}" -f $FfmpegPath, ($unauthorized -join ", "))
        }

        $buildConf = (& $FfmpegPath -hide_banner -buildconf 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "FATAL [INV-FF01]: Failed to execute '$FfmpegPath -hide_banner -buildconf' (exit code $LASTEXITCODE)"
        }
        Assert-GplV3BuildConf -Text $buildConf -ContextLabel "ffmpeg -buildconf"
        foreach ($requiredLive in @("--enable-libmp3lame", "--enable-libopus", "ffmetadata", "mov_text", "ttml", "opus")) {
            if (-not $buildConf.ToLowerInvariant().Contains($requiredLive)) {
                throw "FATAL [INV-FF04]: Live ffmpeg -buildconf missing required capability '$requiredLive'"
            }
        }
        if ($buildConf -match '--enable-demuxer=[^\s]*(hls|dash)' -or $buildConf -match '--enable-protocol=[^\s]*crypto') {
            throw "FATAL [INV-FF04]: Live ffmpeg -buildconf enabled forbidden hls/dash/crypto capability"
        }

        $licenseOut = (& $FfmpegPath -hide_banner -L 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "FATAL [INV-FF01]: Failed to execute '$FfmpegPath -hide_banner -L' (exit code $LASTEXITCODE)"
        }
        if (-not $licenseOut.ToLowerInvariant().Contains("gpl version 3 or later")) {
            throw "FATAL [INV-FF01]: Live 'ffmpeg -L' output does not declare 'GPL version 3 or later'"
        }
        Assert-NoForbiddenTokens -Text $licenseOut -ContextLabel "ffmpeg -L"

        $versionOut = (& $FfmpegPath -hide_banner -version 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "FATAL [INV-FF01]: Failed to execute '$FfmpegPath -hide_banner -version' (exit code $LASTEXITCODE)"
        }
        Assert-NoForbiddenTokens -Text $versionOut -ContextLabel "ffmpeg -version"

        $effectiveDistDir = if (-not [string]::IsNullOrWhiteSpace($DistDir)) {
            $DistDir
        } else {
            Split-Path -Parent $FfmpegPath
        }
        Audit-DistLegalBundle -EffectiveDistDir $effectiveDistDir -Versions $versions

        $sizeMiB = [math]::Round($item.Length / 1MB, 2)
        $hash = (Get-FileHash -LiteralPath $FfmpegPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Output "[OK] Runtime binary, PE DLL imports, < 15 MiB budget & CCS/legal bundle verified."
        Write-Output "     Path:    $FfmpegPath"
        Write-Output "     Size:    $($item.Length) bytes ($sizeMiB MiB < 15 MiB)"
        Write-Output "     Imports: $($importedDlls -join ', ')"
        Write-Output "     SHA256:  $hash"
    }

    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
