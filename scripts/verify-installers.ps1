# Vortex Download Manager — Read-Only Per-User Windows Installer & Bundle Gate (P1-T37 / C5-017 / C5-018)
param(
    [switch]$BundleOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$MaxBridgeBytes = 1000000      # < 1,000,000 B (976.56 KiB / 1.00 MB decimal) strict thin-bridge budget
$MaxInstallerBytes = 15728640  # < 15 MiB (15,728,640 B) strict NSIS / MSI installer budget
$MaxUiGzipBytes = 204800       # < 200 KiB (204,800 B) strict gzipped Desktop UI JS+CSS budget
$MaxExtBytes = 204800          # < 200 KiB (204,800 B) strict uncompressed MV3 extension budget
$MaxIcoBytes = 46080           # <= 45 KiB (46,080 B) multi-resolution PNG-compressed icon.ico budget

$OfficialChromiumOrigin = "chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/"
$OfficialFirefoxId = "vortex@vortex-dm.org"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

function Release-ComSafely {
    param([object]$ComObj)
    if ($null -ne $ComObj) {
        try {
            $null = [System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($ComObj)
        } catch {
            # Ignore already-released RCW during unwinding
        }
    }
}

function Get-MsiRows {
    param(
        [object]$Db,
        [string]$Sql,
        [int]$ColumnCount
    )
    $view = $null
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        $view = $Db.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $Db, @($Sql))
        $null = $view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null)
        while ($true) {
            $rec = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
            if ($null -eq $rec) {
                break
            }
            try {
                $cols = New-Object string[] $ColumnCount
                for ($i = 1; $i -le $ColumnCount; $i++) {
                    $cols[$i - 1] = [string]$rec.GetType().InvokeMember("StringData", "GetProperty", $null, $rec, @($i))
                }
                $rows.Add($cols)
            } finally {
                Release-ComSafely $rec
            }
        }
    } finally {
        if ($null -ne $view) {
            try {
                $null = $view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null)
            } catch {
                # Ignore close error on failed view
            }
            Release-ComSafely $view
        }
    }
    return ,$rows
}

function Get-MsiScalar {
    param(
        [object]$Db,
        [string]$Sql
    )
    $rows = Get-MsiRows -Db $Db -Sql $Sql -ColumnCount 1
    if ($rows.Count -eq 0) {
        return $null
    }
    return $rows[0][0]
}

function Get-GzipBytes {
    param([string]$FilePath)
    $raw = [System.IO.File]::ReadAllBytes($FilePath)
    $ms = New-Object System.IO.MemoryStream
    try {
        $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionLevel]::Optimal, $true)
        try {
            $gz.Write($raw, 0, $raw.Length)
        } finally {
            $gz.Dispose()
        }
        return $ms.Length
    } finally {
        $ms.Dispose()
    }
}

try {
    Write-Host "==> [1/6] Building & staging release vortex-bridge.exe (< 976.56 KiB / 1.00 MB decimal)..."
    & (Join-Path $PSScriptRoot "stage-bridge.ps1") -Profile "release"
    if ($LASTEXITCODE -ne 0) {
        throw "scripts/stage-bridge.ps1 failed (exit $LASTEXITCODE)"
    }

    $StagedBridgeExe = Join-Path $RepoRoot "apps\desktop\src-tauri\target-resources\vortex-bridge.exe"
    if (-not (Test-Path -LiteralPath $StagedBridgeExe -PathType Leaf)) {
        throw "Missing staged bridge binary at $StagedBridgeExe"
    }
    $BridgeSize = (Get-Item -LiteralPath $StagedBridgeExe).Length
    if ($BridgeSize -lt 65536 -or $BridgeSize -ge $MaxBridgeBytes) {
        throw "BUDGET VIOLATION: staged vortex-bridge.exe ($BridgeSize bytes) outside [65,536, $MaxBridgeBytes)!"
    }

    Write-Host "==> [2/6] Purging stale bundles & building per-user NSIS (.exe) + compile-time No-UAC WiX (.msi)..."
    $NsisDir = Join-Path $RepoRoot "target\release\bundle\nsis"
    $MsiDir = Join-Path $RepoRoot "target\release\bundle\msi"
    if (Test-Path -LiteralPath $NsisDir) {
        Get-ChildItem -LiteralPath $NsisDir -Filter "*.exe" -File | Remove-Item -Force
    }
    if (Test-Path -LiteralPath $MsiDir) {
        Get-ChildItem -LiteralPath $MsiDir -Filter "*.msi" -File | Remove-Item -Force
    }

    $DesktopExe = Join-Path $RepoRoot "target\release\vortex-desktop.exe"
    if ($BundleOnly -and (Test-Path -LiteralPath $DesktopExe -PathType Leaf)) {
        pnpm --filter @vortex/desktop-ui build
        if ($LASTEXITCODE -ne 0) { throw "Desktop UI build failed" }
        pnpm --dir apps/desktop/src-tauri exec tauri bundle --bundles nsis msi
    } else {
        pnpm --dir apps/desktop/src-tauri exec tauri build --bundles nsis msi
    }
    if ($LASTEXITCODE -ne 0) {
        throw "tauri installer build failed (exit $LASTEXITCODE)"
    }

    $ChromeExtDir = Join-Path $RepoRoot "extension\.output\chrome-mv3"
    $FirefoxExtDir = Join-Path $RepoRoot "extension\.output\firefox-mv3"
    if (-not $BundleOnly -or -not (Test-Path -LiteralPath $ChromeExtDir)) {
        pnpm build:ext
        if ($LASTEXITCODE -ne 0) { throw "pnpm build:ext failed" }
    }
    if (-not $BundleOnly -or -not (Test-Path -LiteralPath $FirefoxExtDir)) {
        pnpm build:ext:firefox
        if ($LASTEXITCODE -ne 0) { throw "pnpm build:ext:firefox failed" }
    }

    Write-Host "==> [3/6] Auditing Tauri config, icon budgets, orphan purge & TH-05 Native Messaging manifests..."
    $OrphanGenerators = @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot "scripts") -Filter "generate-*.mjs" -File -ErrorAction SilentlyContinue)
    if ($OrphanGenerators.Count -gt 0) {
        throw "Orphan icon generator script detected under scripts/: $($OrphanGenerators.Name -join ', ') (C5-011)!"
    }
    $IcoPath = Join-Path $RepoRoot "apps\desktop\src-tauri\icons\icon.ico"
    $IcoBytes = (Get-Item -LiteralPath $IcoPath).Length
    Write-Host ("    icon.ico size: {0:N0} bytes ({1:N2} KiB)" -f $IcoBytes, ($IcoBytes / 1024.0))
    if ($IcoBytes -gt $MaxIcoBytes) {
        throw "BUDGET VIOLATION: icon.ico ($IcoBytes bytes) exceeds 45 KiB ($MaxIcoBytes bytes)!"
    }

    $TauriConf = Get-Content (Join-Path $RepoRoot "apps\desktop\src-tauri\tauri.conf.json") -Raw | ConvertFrom-Json
    if ($TauriConf.bundle.windows.nsis.installMode -ne "currentUser") {
        throw "NSIS installMode MUST be 'currentUser' (zero Admin UAC)!"
    }
    if ($TauriConf.bundle.windows.wix.template -ne "../../../installer/windows/main.wxs") {
        throw "WiX config MUST wire compile-time per-user template ../../../installer/windows/main.wxs!"
    }

    $NativeManifest = Get-Content (Join-Path $RepoRoot "installer\windows\com.vortex.bridge.json") -Raw | ConvertFrom-Json
    $ChromiumOrigins = @($NativeManifest.allowed_origins)
    $ChromiumHasExtProp = $null -ne $NativeManifest.PSObject.Properties["allowed_extensions"]
    if (
        $NativeManifest.name -ne "com.vortex.bridge" -or
        $NativeManifest.type -ne "stdio" -or
        -not ([string]$NativeManifest.path).EndsWith("vortex-bridge.exe") -or
        $ChromiumOrigins.Count -ne 1 -or
        $ChromiumOrigins[0] -ne $OfficialChromiumOrigin -or
        $ChromiumHasExtProp
    ) {
        throw "Invalid com.vortex.bridge.json manifest (TH-05 / C5-018)!"
    }

    $FirefoxManifest = Get-Content (Join-Path $RepoRoot "installer\windows\com.vortex.bridge.firefox.json") -Raw | ConvertFrom-Json
    $FirefoxExts = @($FirefoxManifest.allowed_extensions)
    $FirefoxHasOriginProp = $null -ne $FirefoxManifest.PSObject.Properties["allowed_origins"]
    if (
        $FirefoxManifest.name -ne "com.vortex.bridge" -or
        $FirefoxManifest.type -ne "stdio" -or
        -not ([string]$FirefoxManifest.path).EndsWith("vortex-bridge.exe") -or
        $FirefoxExts.Count -ne 1 -or
        $FirefoxExts[0] -ne $OfficialFirefoxId -or
        $FirefoxHasOriginProp
    ) {
        throw "Invalid com.vortex.bridge.firefox.json manifest (TH-05 / C5-018)!"
    }

    $NsisFiles = @(Get-ChildItem -LiteralPath $NsisDir -Filter "*.exe" -File -ErrorAction SilentlyContinue)
    $MsiFiles = @(Get-ChildItem -LiteralPath $MsiDir -Filter "*.msi" -File -ErrorAction SilentlyContinue)
    if ($NsisFiles.Count -ne 1) {
        throw "Expected exactly 1 freshly built NSIS .exe under target\release\bundle\nsis\, found $($NsisFiles.Count)"
    }
    if ($MsiFiles.Count -ne 1) {
        throw "Expected exactly 1 freshly built WiX .msi under target\release\bundle\msi\, found $($MsiFiles.Count)"
    }

    Write-Host "==> [4/6] Performing strictly READ-ONLY COM MSI audit (zero post-build mutation — sign-safe!)..."
    $MsiPath = $MsiFiles[0].FullName
    $HashBefore = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash

    $Installer = $null
    $DbRo = $null
    $SumRo = $null
    try {
        $Installer = New-Object -ComObject WindowsInstaller.Installer
        # Mode 0 = msiOpenDatabaseModeReadOnly (NEVER mutate the MSI post-build!)
        $DbRo = $Installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $Installer, @($MsiPath, 0))

        $AllUsersRo = Get-MsiScalar -Db $DbRo -Sql 'SELECT `Value` FROM `Property` WHERE `Property` = ''ALLUSERS'''
        $PerUserRo = Get-MsiScalar -Db $DbRo -Sql 'SELECT `Value` FROM `Property` WHERE `Property` = ''MSIINSTALLPERUSER'''
        $InstallDirParent = Get-MsiScalar -Db $DbRo -Sql 'SELECT `Directory_Parent` FROM `Directory` WHERE `Directory` = ''INSTALLDIR'''

        $SumRo = $DbRo.GetType().InvokeMember("SummaryInformation", "GetProperty", $null, $DbRo, @(0))
        $WcRo = [int]$SumRo.GetType().InvokeMember("Property", "GetProperty", $null, $SumRo, @(15))

        if ($AllUsersRo -ne "2" -or $PerUserRo -ne "1" -or (($WcRo -band 8) -eq 0)) {
            throw "Compile-time MSI Per-User No-UAC check failed: ALLUSERS=$AllUsersRo MSIINSTALLPERUSER=$PerUserRo PID_WORDCOUNT=$WcRo"
        }
        if ($InstallDirParent -ne "LocalAppDataFolder") {
            throw "MSI INSTALLDIR must be anchored under LocalAppDataFolder, got '$InstallDirParent'"
        }

        # Verify File table packages non-empty vortex-bridge.exe + both Native Messaging manifests
        $FileRows = Get-MsiRows -Db $DbRo -Sql 'SELECT `FileName`, `FileSize` FROM `File`' -ColumnCount 2
        $PackagedFileSizes = New-Object 'System.Collections.Generic.Dictionary[string,long]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $FileRows) {
            $rawName = $row[0]
            $longName = if ($rawName.Contains("|")) { $rawName.Split("|")[-1] } else { $rawName }
            $PackagedFileSizes[$longName] = [long]$row[1]
        }
        foreach ($requiredFile in @("vortex-bridge.exe", "com.vortex.bridge.json", "com.vortex.bridge.firefox.json")) {
            if (-not $PackagedFileSizes.ContainsKey($requiredFile)) {
                throw "MSI File table missing required packaged resource '$requiredFile' (C5-018)!"
            }
        }
        $MsiBridgeSize = $PackagedFileSizes["vortex-bridge.exe"]
        if ($MsiBridgeSize -lt 65536 -or $MsiBridgeSize -ge $MaxBridgeBytes) {
            throw "MSI packaged vortex-bridge.exe FileSize ($MsiBridgeSize bytes) outside [65,536, $MaxBridgeBytes)!"
        }

        # Verify ALL 4 browser HKCU (Root = 1) Registry rows and exact Value paths
        $ExpectedRegRows = @{
            'Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.vortex.bridge' = '[INSTALLDIR]com.vortex.bridge.json'
            'Software\Google\Chrome\NativeMessagingHosts\com.vortex.bridge'               = '[INSTALLDIR]com.vortex.bridge.json'
            'Software\Microsoft\Edge\NativeMessagingHosts\com.vortex.bridge'              = '[INSTALLDIR]com.vortex.bridge.json'
            'Software\Mozilla\NativeMessagingHosts\com.vortex.bridge'                     = '[INSTALLDIR]com.vortex.bridge.firefox.json'
        }
        $RegRows = Get-MsiRows -Db $DbRo -Sql 'SELECT `Root`, `Key`, `Value` FROM `Registry`' -ColumnCount 3
        foreach ($expectedKey in $ExpectedRegRows.Keys) {
            $expectedValue = $ExpectedRegRows[$expectedKey]
            $matched = $false
            foreach ($r in $RegRows) {
                if ($r[0] -eq "1" -and $r[1] -eq $expectedKey -and $r[2] -eq $expectedValue) {
                    $matched = $true
                    break
                }
            }
            if (-not $matched) {
                throw "MSI Registry table missing HKCU (Root=1) row: Key='$expectedKey' Value='$expectedValue' (C5-018)!"
            }
        }

        Write-Host ("    MSI compile-time audit OK: ALLUSERS=2, MSIINSTALLPERUSER=1, PID_WORDCOUNT={0} (No-UAC), INSTALLDIR_PARENT=LocalAppDataFolder, 3/3 File rows, 4/4 HKCU Registry rows!" -f $WcRo)
    } finally {
        Release-ComSafely $SumRo
        Release-ComSafely $DbRo
        Release-ComSafely $Installer
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }

    $HashAfter = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
    if ($HashBefore -ne $HashAfter) {
        throw "MSI immutability violation: SHA-256 changed during verification ($HashBefore -> $HashAfter)!"
    }
    Write-Host ("    MSI bit-for-bit immutability verified (SHA-256={0})" -f $HashAfter.Substring(0, 16))

    Write-Host "==> [5/6] Enforcing < 15 MiB (15,728,640 bytes) size gate on NSIS & MSI bundles..."
    foreach ($f in ($NsisFiles + $MsiFiles)) {
        $f.Refresh()
        $mib = $f.Length / (1024.0 * 1024.0)
        Write-Host ("    Bundle: {0} -> {1:N0} bytes ({2:N2} MiB)" -f $f.Name, $f.Length, $mib)
        if ($f.Length -ge $MaxInstallerBytes) {
            throw ("BUDGET VIOLATION: Installer {0} ({1:N0} bytes / {2:N2} MiB) exceeded 15 MiB limit!" -f $f.Name, $f.Length, $mib)
        }
    }

    Write-Host "==> [6/6] Enforcing < 200 KiB (204,800 bytes) UI gzip & dual-browser MV3 extension budgets..."
    $UiAssetsDir = Join-Path $RepoRoot "apps\desktop\ui\dist\assets"
    $UiAssetFiles = @(Get-ChildItem -LiteralPath $UiAssetsDir -File | Where-Object { $_.Extension -in @(".js", ".css") })
    if ($UiAssetFiles.Count -eq 0) {
        throw "No Desktop UI JS/CSS assets found under $UiAssetsDir"
    }
    [long]$UiGzipTotal = 0
    foreach ($asset in $UiAssetFiles) {
        $UiGzipTotal += Get-GzipBytes -FilePath $asset.FullName
    }
    Write-Host ("    Desktop UI gzipped JS+CSS: {0:N0} bytes ({1:N2} KiB)" -f $UiGzipTotal, ($UiGzipTotal / 1024.0))
    if ($UiGzipTotal -ge $MaxUiGzipBytes) {
        throw ("BUDGET VIOLATION: Desktop UI gzipped bundle ({0:N0} bytes / {1:N2} KiB) >= 200 KiB!" -f $UiGzipTotal, ($UiGzipTotal / 1024.0))
    }

    foreach ($extSpec in @(
        @{ Name = "Chromium MV3"; Dir = $ChromeExtDir },
        @{ Name = "Firefox MV3"; Dir = $FirefoxExtDir }
    )) {
        $extFiles = @(Get-ChildItem -LiteralPath $extSpec.Dir -Recurse -File)
        if ($extFiles.Count -eq 0) {
            throw "No built extension files found under $($extSpec.Dir)"
        }
        [long]$extTotal = ($extFiles | Measure-Object -Property Length -Sum).Sum
        Write-Host ("    {0} uncompressed bundle: {1:N0} bytes ({2:N2} KiB)" -f $extSpec.Name, $extTotal, ($extTotal / 1024.0))
        if ($extTotal -ge $MaxExtBytes) {
            throw ("BUDGET VIOLATION: {0} bundle ({1:N0} bytes / {2:N2} KiB) >= 200 KiB!" -f $extSpec.Name, $extTotal, ($extTotal / 1024.0))
        }
    }

    Write-Host "installer-gate: OK (compile-time No-UAC MSI + NSIS verified read-only, 4/4 HKCU hosts, all budgets green!)"
} finally {
    Pop-Location
}
