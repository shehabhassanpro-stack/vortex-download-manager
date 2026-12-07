<#
.SYNOPSIS
    Verifies strict GPLv3-only license compliance for Vortex `ffmpeg-min` (`ADR-013` / `ADR-020`).
.DESCRIPTION
    1. Audits `tools/ffmpeg-min-build/build-ffmpeg-min.sh` configure flags to confirm `--enable-gpl`
       and `--enable-version3` are enabled and zero nonfree/incompatible tokens appear.
    2. When `-FfmpegPath` is provided, executes `ffmpeg -hide_banner -buildconf` and `-version` and
       fails fast (`exit 1`) if any forbidden component (`--enable-nonfree`, `libfdk_aac`, `fdk-aac`,
       `openssl`) is detected or if GPLv3 flags are missing.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$FfmpegPath = "",

    [Parameter(Mandatory = $false)]
    [string]$BuildScriptPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($BuildScriptPath)) {
    $BuildScriptPath = Join-Path $PSScriptRoot "build-ffmpeg-min.sh"
}

$ForbiddenTokens = @(
    "--enable-nonfree",
    "libfdk_aac",
    "fdk-aac",
    "libfdk-aac",
    "openssl",
    "nonfree and unredistributable"
)

function Assert-GplV3OnlyText {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Text,

        [Parameter(Mandatory = $true)]
        [string]$ContextLabel
    )

    if ($Text -notmatch "--enable-gpl" -or $Text -notmatch "--enable-version3") {
        Write-Error "FATAL [ADR-013/ADR-020]: Missing mandatory --enable-gpl and --enable-version3 in $ContextLabel"
        exit 1
    }

    $lowered = $Text.ToLowerInvariant()
    foreach ($token in $ForbiddenTokens) {
        if ($lowered.Contains($token)) {
            Write-Error "FATAL [ADR-013/ADR-020]: Forbidden nonfree/incompatible token '$token' found in $ContextLabel"
            exit 1
        }
    }
}

if (-not (Test-Path -LiteralPath $BuildScriptPath)) {
    Write-Error "FATAL: Build script not found at $BuildScriptPath"
    exit 1
}

$scriptContent = Get-Content -LiteralPath $BuildScriptPath -Raw
$flagsMatch = [regex]::Match($scriptContent, "(?s)# BEGIN CONFIGURE_FLAGS(.*?)# END CONFIGURE_FLAGS")
if (-not $flagsMatch.Success) {
    Write-Error "FATAL: Could not locate CONFIGURE_FLAGS block in $BuildScriptPath"
    exit 1
}

$configureBlock = $flagsMatch.Groups[1].Value
Assert-GplV3OnlyText -Text $configureBlock -ContextLabel "build-ffmpeg-min.sh CONFIGURE_FLAGS"
Write-Output "[OK] Static build recipe flags verified as GPL-3.0-or-later only."

if (-not [string]::IsNullOrWhiteSpace($FfmpegPath)) {
    if (-not (Test-Path -LiteralPath $FfmpegPath)) {
        Write-Error "FATAL: ffmpeg binary not found at $FfmpegPath"
        exit 1
    }

    $buildConf = (& $FfmpegPath -hide_banner -buildconf 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        Write-Error "FATAL: Failed to execute '$FfmpegPath -buildconf' (exit code $LASTEXITCODE)"
        exit 1
    }
    Assert-GplV3OnlyText -Text $buildConf -ContextLabel "ffmpeg -buildconf"

    $versionOut = (& $FfmpegPath -hide_banner -version 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        Write-Error "FATAL: Failed to execute '$FfmpegPath -version' (exit code $LASTEXITCODE)"
        exit 1
    }
    Assert-GplV3OnlyText -Text $versionOut -ContextLabel "ffmpeg -version"

    $item = Get-Item -LiteralPath $FfmpegPath
    $sizeMb = [math]::Round($item.Length / 1MB, 2)
    $hash = (Get-FileHash -LiteralPath $FfmpegPath -Algorithm SHA256).Hash.ToLowerInvariant()

    Write-Output "[OK] Runtime binary verified as GPL-3.0-or-later only."
    Write-Output "     Path:   $FfmpegPath"
    Write-Output "     Size:   $($item.Length) bytes ($sizeMb MiB)"
    Write-Output "     SHA256: $hash"

    if ($item.Length -gt 67108864) {
        Write-Error "FATAL: Binary exceeds MediaToolchainManager 64 MiB hard ceiling!"
        exit 1
    }
}

exit 0
