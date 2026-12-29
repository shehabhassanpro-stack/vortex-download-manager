# Vortex Download Manager — Target-Aware vortex-bridge.exe Staging Helper (C4-009)
# Resolves $env:CARGO_TARGET_DIR and optional Rust target triple without hardcoded paths in tauri.conf.json.
param(
    [string]$Profile = "release",
    [string]$TargetTriple = "",
    [switch]$NoBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$MaxBridgeBytes = 1000000 # < 1,000,000 B (976.56 KiB / 1.00 MB decimal) strict thin-bridge budget
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$TargetRoot = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    if ([System.IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) {
        $env:CARGO_TARGET_DIR
    } else {
        Join-Path $RepoRoot $env:CARGO_TARGET_DIR
    }
} else {
    Join-Path $RepoRoot "target"
}

$EffectiveTriple = if (-not [string]::IsNullOrWhiteSpace($TargetTriple)) {
    $TargetTriple.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:TAURI_ENV_TARGET_TRIPLE)) {
    $env:TAURI_ENV_TARGET_TRIPLE.Trim()
} else {
    ""
}

$SourceExe = if ([string]::IsNullOrEmpty($EffectiveTriple)) {
    Join-Path (Join-Path $TargetRoot $Profile) "vortex-bridge.exe"
} else {
    Join-Path (Join-Path (Join-Path $TargetRoot $EffectiveTriple) $Profile) "vortex-bridge.exe"
}

if (-not $NoBuild) {
    Push-Location $RepoRoot
    try {
        $cargoArgs = @("build", "-p", "vortex-bridge", "--locked")
        if ($Profile -eq "release") {
            $cargoArgs += "--release"
        } elseif ($Profile -ne "debug") {
            $cargoArgs += @("--profile", $Profile)
        }
        if (-not [string]::IsNullOrEmpty($EffectiveTriple)) {
            $cargoArgs += @("--target", $EffectiveTriple)
        }
        Write-Host ("==> Staging vortex-bridge.exe via: cargo {0}" -f ($cargoArgs -join " "))
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build -p vortex-bridge failed (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $SourceExe -PathType Leaf)) {
    throw "Compiled vortex-bridge.exe not found at $SourceExe"
}

$MinBridgeBytes = 65536   # Reject empty/placeholder binaries in release staging
$BridgeSize = (Get-Item -LiteralPath $SourceExe).Length
Write-Host ("    vortex-bridge.exe size: {0:N0} bytes ({1:N2} KiB / {2:N2} MB decimal)" -f $BridgeSize, ($BridgeSize / 1024.0), ($BridgeSize / 1000000.0))
if ($BridgeSize -lt $MinBridgeBytes) {
    throw "INVALID BRIDGE BINARY: vortex-bridge.exe ($BridgeSize bytes) is smaller than $MinBridgeBytes bytes!"
}
if ($BridgeSize -ge $MaxBridgeBytes) {
    throw "BUDGET VIOLATION: vortex-bridge.exe ($BridgeSize bytes) >= 1,000,000 bytes (976.56 KiB / 1.00 MB decimal)!"
}

$StageDir = Join-Path $RepoRoot "apps\desktop\src-tauri\target-resources"
$null = New-Item -ItemType Directory -Path $StageDir -Force
$DestExe = Join-Path $StageDir "vortex-bridge.exe"
Copy-Item -LiteralPath $SourceExe -Destination $DestExe -Force
Write-Host "    Staged vortex-bridge.exe -> apps/desktop/src-tauri/target-resources/vortex-bridge.exe"
