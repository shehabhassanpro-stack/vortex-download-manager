<#
.SYNOPSIS
    Automated Zero-Stale-Docs, ErrorCode Registry, Tasks.md Arithmetic, and ADR Truth CI Gate
    (Wave 5C / R5-T14 / C5-027..C5-048 / BP05 Section 2.6.4).
.DESCRIPTION
    Pure 7-bit ASCII source (explicit UTF-8 I/O) compatible with Windows PowerShell 5.1 and
    PowerShell 7+ (pwsh) across Windows, Linux, and macOS. Exits 0 only when all 6 invariants pass.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $scriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $PSScriptRoot
    } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $RepoRoot = Split-Path -Parent $scriptDir
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Failures = New-Object System.Collections.Generic.List[string]

function Add-Failure {
    param([string]$Check, [string]$Message)
    $Failures.Add("[$Check] $Message")
}

function Join-RepoPath {
    param([string]$RelativePath)
    $parts = $RelativePath -split '[\\/]'
    $cur = $RepoRoot
    foreach ($p in $parts) {
        if (-not [string]::IsNullOrEmpty($p)) {
            $cur = Join-Path $cur $p
        }
    }
    return $cur
}

function Read-RepoUtf8 {
    param([string]$RelativePath)
    $full = Join-RepoPath $RelativePath
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Required file not found: $RelativePath"
    }
    return [System.IO.File]::ReadAllText($full, $Utf8)
}

function Get-ActiveDocPaths {
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($f in @(Get-ChildItem -LiteralPath $RepoRoot -Filter '*.md' -File | Sort-Object Name)) {
        $list.Add($f.Name)
    }
    $docsDir = Join-RepoPath 'docs'
    if (Test-Path -LiteralPath $docsDir -PathType Container) {
        foreach ($f in @(Get-ChildItem -LiteralPath $docsDir -Filter '*.md' -File | Sort-Object Name)) {
            $list.Add("docs/$($f.Name)")
        }
    }
    $adrDir = Join-RepoPath 'docs/adr'
    if (Test-Path -LiteralPath $adrDir -PathType Container) {
        foreach ($f in @(Get-ChildItem -LiteralPath $adrDir -Filter '*.md' -File | Sort-Object Name)) {
            $list.Add("docs/adr/$($f.Name)")
        }
    }
    return $list.ToArray()
}

$ActiveDocs = @(Get-ActiveDocPaths)
if ($ActiveDocs.Count -eq 0) {
    throw "No active Markdown documentation files discovered under $RepoRoot"
}

$DocTexts = @{}
foreach ($doc in $ActiveDocs) {
    $DocTexts[$doc] = Read-RepoUtf8 $doc
}

# ==============================================================================
# CHECK 1: Zero Phantom Symbols, Banned Legacy Paths & Deleted Orphans (INV-DOC01)
# ==============================================================================
$orphanIconScript = Join-RepoPath 'scripts/generate-icons.mjs'
if (Test-Path -LiteralPath $orphanIconScript) {
    Add-Failure 'CHECK1-ORPHAN' 'Deleted orphan script scripts/generate-icons.mjs exists on disk.'
}

$BannedPatterns = @(
    @{ Name = 'VortexConnector'; Pattern = '\bVortexConnector\b' },
    @{ Name = 'BoundedByteStream'; Pattern = '\bBoundedByteStream\b' },
    @{ Name = 'VerifiedIpConnector'; Pattern = '\bVerifiedIpConnector\b' },
    @{ Name = 'RestartFromScratch'; Pattern = '\bRestartFromScratch\b' },
    @{ Name = 'CopyDiag'; Pattern = '\bCopyDiag\b' },
    @{ Name = 'assertTypeSync'; Pattern = '\bassertTypeSync\b' },
    @{ Name = 'log_frontend_event'; Pattern = '\blog_frontend_event\b' },
    @{ Name = 'cmd_confirm_staged_download'; Pattern = '\bcmd_confirm_staged_download\b' },
    @{ Name = 'cmd_block_host_and_discard'; Pattern = '\bcmd_block_host_and_discard\b' },
    @{ Name = 'UnsupportedCapability'; Pattern = '\bUnsupportedCapability\b' },
    @{ Name = 'FileWriterActor'; Pattern = '\bFileWriterActor\b' },
    @{ Name = 'ProgressPanel.tsx'; Pattern = 'ProgressPanel\.tsx' },
    @{ Name = 'AddDownloadPanel.tsx'; Pattern = 'AddDownloadPanel\.tsx' },
    @{ Name = 'scripts/generate-icons.mjs'; Pattern = 'scripts/generate-icons\.mjs' },
    @{ Name = 'Smart-Capture-And-Security-Shields-Spec.md'; Pattern = 'Smart-Capture-And-Security-Shields-Spec\.md' },
    @{ Name = 'Creative-UI-Vision-And-Signature-Identity.md'; Pattern = 'Creative-UI-Vision-And-Signature-Identity\.md' },
    @{ Name = 'SolidJS'; Pattern = '\bSolidJS\b' },
    @{ Name = 'tracing-appender'; Pattern = '\btracing-appender\b' },
    @{ Name = 'windows_os.rs:267-280'; Pattern = 'windows_os\.rs:267-280' }
)

foreach ($doc in $ActiveDocs) {
    $lines = $DocTexts[$doc] -split "`n"
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if ($doc -eq 'docs/Tasks.md') {
            if ($line -match '^\s*-\s+\*\*Verify \(PS 5\.1\):\*\*' -or
                $line -match '^\s*-\s+\*\*Scope:\*\*.*delete `scripts/generate-icons\.mjs`' -or
                $line -match 'disregard any incidental.*SolidJS') {
                continue
            }
        }
        foreach ($bp in $BannedPatterns) {
            if ([regex]::IsMatch($line, $bp.Pattern)) {
                Add-Failure 'CHECK1-PHANTOM' ("{0}:{1} references banned phantom/stale symbol '{2}'" -f $doc, ($i + 1), $bp.Name)
            }
        }
        if ($doc.StartsWith('docs/adr/') -and [regex]::IsMatch($line, 'specta\(type\s*=\s*f64\)')) {
            Add-Failure 'CHECK1-PHANTOM' ("{0}:{1} references superseded 'specta(type = f64)' instead of SafeJsUint" -f $doc, ($i + 1))
        }
    }
}

# ==============================================================================
# CHECK 2: Exact 29/29 ErrorCode & SuggestedAction Registry Parity (INV-DOC02)
# ==============================================================================
$codesRs = Read-RepoUtf8 'crates/vortex-error/src/codes.rs'
$macroMatch = [regex]::Match($codesRs, 'define_error_codes!\s*\{(?<body>[\s\S]*?)\n\}')
if (-not $macroMatch.Success) {
    Add-Failure 'CHECK2-CODES' 'Could not locate define_error_codes! macro in crates/vortex-error/src/codes.rs'
} else {
    $liveCodes = @{}
    $entryRegex = [regex]'(?m)^\s*[A-Za-z0-9_]+\s*=>\s*\(\s*"(VTX-[A-Z]+-\d{3})"\s*,\s*[A-Za-z0-9_]+\s*,\s*([^,]+),\s*&\[([^\]]*)\]'
    foreach ($m in $entryRegex.Matches($macroMatch.Groups['body'].Value)) {
        $wire = $m.Groups[1].Value
        $rawRec = $m.Groups[2].Value.Trim()
        $rec = switch -Regex ($rawRec) {
            'TRANSIENT_DEFAULT|Recoverability::Transient' { 'Transient'; break }
            'Recoverability::UserActionRequired' { 'UserActionRequired'; break }
            'Recoverability::Permanent' { 'Permanent'; break }
            'Recoverability::SelfHealed' { 'SelfHealed'; break }
            'Recoverability::IsolatedBug' { 'IsolatedBug'; break }
            default { "UNKNOWN($rawRec)" }
        }
        $actions = @()
        foreach ($am in [regex]::Matches($m.Groups[3].Value, 'SuggestedAction::([A-Za-z0-9_]+)')) {
            $actions += $am.Groups[1].Value
        }
        $liveCodes[$wire] = @{
            Recoverability = $rec
            Actions = ($actions -join ',')
        }
    }

    if ($liveCodes.Count -ne 29) {
        Add-Failure 'CHECK2-CODES' "Expected 29 ErrorCode definitions in codes.rs, parsed $($liveCodes.Count)."
    }

    $sadd = $DocTexts['docs/Vortex-Architecture-Design.md']
    $sec303 = [regex]::Match($sadd, '(?ms)^### 30\.3 [^\n]*\n(?<body>[\s\S]*?)(?=^### 30\.4 |\z)')
    if (-not $sec303.Success) {
        Add-Failure 'CHECK2-SADD' 'Could not locate section 30.3 ErrorCode table in docs/Vortex-Architecture-Design.md'
    } else {
        $docCodes = @{}
        foreach ($row in ($sec303.Groups['body'].Value -split "`n")) {
            if ($row -match '^\|\s*`(VTX-[A-Z]+-\d{3})`\s*\|\s*`([A-Za-z]+)`\s*\|([^|]*)\|([^|]*)\|') {
                $wire = $Matches[1]
                $rec = $Matches[2]
                $actionsCol = $Matches[4]
                $docActions = @()
                foreach ($am in [regex]::Matches($actionsCol, '`([A-Z][A-Za-z0-9]+)`')) {
                    $docActions += $am.Groups[1].Value
                }
                if ($docCodes.ContainsKey($wire)) {
                    Add-Failure 'CHECK2-SADD' "Duplicate ErrorCode row '$wire' in SADD 30.3"
                }
                $docCodes[$wire] = @{
                    Recoverability = $rec
                    Actions = ($docActions -join ',')
                }
            }
        }

        foreach ($code in ($liveCodes.Keys | Sort-Object)) {
            if (-not $docCodes.ContainsKey($code)) {
                Add-Failure 'CHECK2-SADD' "Missing ErrorCode '$code' from SADD 30.3 table"
                continue
            }
            if ($docCodes[$code].Recoverability -ne $liveCodes[$code].Recoverability) {
                Add-Failure 'CHECK2-SADD' ("ErrorCode '{0}' Recoverability mismatch: SADD='{1}' vs codes.rs='{2}'" -f $code, $docCodes[$code].Recoverability, $liveCodes[$code].Recoverability)
            }
            if ($docCodes[$code].Actions -ne $liveCodes[$code].Actions) {
                Add-Failure 'CHECK2-SADD' ("ErrorCode '{0}' SuggestedAction mismatch: SADD='[{1}]' vs codes.rs='[{2}]'" -f $code, $docCodes[$code].Actions, $liveCodes[$code].Actions)
            }
        }
        foreach ($code in ($docCodes.Keys | Sort-Object)) {
            if (-not $liveCodes.ContainsKey($code)) {
                Add-Failure 'CHECK2-SADD' "Extra/unknown ErrorCode '$code' in SADD 30.3 table (absent from codes.rs)"
            }
        }
    }

    foreach ($specDoc in @('docs/Protocol-Spec.md', 'docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md')) {
        if ($DocTexts.ContainsKey($specDoc)) {
            $seen = @{}
            foreach ($vm in [regex]::Matches($DocTexts[$specDoc], '\b(VTX-[A-Z]+-\d{3})\b')) {
                $v = $vm.Groups[1].Value
                if (-not $seen.ContainsKey($v)) {
                    $seen[$v] = $true
                    if (-not $liveCodes.ContainsKey($v)) {
                        Add-Failure 'CHECK2-SPEC' "Invented/unknown ErrorCode '$v' cited in $specDoc"
                    }
                }
            }
        }
    }
}

# ==============================================================================
# CHECK 3: Relative Markdown Links, LF Line Endings & Orphan Docs (INV-DOC03)
# ==============================================================================
$LinkCheckDocs = New-Object System.Collections.Generic.List[string]
foreach ($d in $ActiveDocs) { $LinkCheckDocs.Add($d) }
if (Test-Path -LiteralPath (Join-RepoPath '.github/PULL_REQUEST_TEMPLATE.md')) {
    $LinkCheckDocs.Add('.github/PULL_REQUEST_TEMPLATE.md')
}

$SectionSign = [char]0x00A7
foreach ($doc in $LinkCheckDocs) {
    $raw = if ($DocTexts.ContainsKey($doc)) { $DocTexts[$doc] } else { Read-RepoUtf8 $doc }
    if ($raw.Contains("`r`n")) {
        Add-Failure 'CHECK3-LF' "CRLF line endings detected in $doc (strict LF required)"
    }
    $protoSecPattern = "Protocol-Spec\.md[^\n]{0,30}(?:$SectionSign|Section\s*)30\.1"
    if ([regex]::IsMatch($raw, $protoSecPattern)) {
        Add-Failure 'CHECK3-ANCHOR' "Broken Protocol-Spec.md 30.1 reference detected in $doc"
    }

    $docDir = Split-Path -Parent (Join-RepoPath $doc)
    $inFence = $false
    $lines = $raw -split "`n"
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*```') {
            $inFence = -not $inFence
            continue
        }
        if ($inFence) { continue }
        foreach ($lm in [regex]::Matches($line, '\[[^\]]+\]\(([^)\s]+)(?:\s+"[^"]*")?\)')) {
            $target = $lm.Groups[1].Value
            if ($target -match '^(https?://|mailto:|#|file://)') { continue }
            $clean = ($target -split '#')[0]
            if ([string]::IsNullOrWhiteSpace($clean)) { continue }
            $resolved = Join-Path $docDir $clean
            if (-not (Test-Path -LiteralPath $resolved)) {
                Add-Failure 'CHECK3-LINK' ("{0}:{1} broken relative link -> '{2}'" -f $doc, ($i + 1), $target)
            }
        }
    }
}

foreach ($inbound in @(
    @{ From = 'README.md'; Target = 'CHANGELOG\.md' },
    @{ From = 'CONTRIBUTING.md'; Target = 'CHANGELOG\.md' },
    @{ From = 'README.md'; Target = 'extension/LICENSE' }
)) {
    if (-not [regex]::IsMatch($DocTexts[$inbound.From], $inbound.Target)) {
        Add-Failure 'CHECK3-ORPHAN' "Required inbound link matching '$($inbound.Target)' missing in $($inbound.From)"
    }
}

# ==============================================================================
# CHECK 4: docs/Tasks.md Exact Per-Phase & Grand-Total Arithmetic (INV-DOC03)
# ==============================================================================
$tasksRaw = $DocTexts['docs/Tasks.md']
$phaseCounts = @{}
$currentPhase = $null
$inSummary = $false
$globalDone = 0
$globalPromoted = 0
$globalRemaining = 0

foreach ($line in ($tasksRaw -split "`n")) {
    if ($line -match '^##\s+.*Reconciled Checkbox Ledger') {
        $inSummary = $true
        continue
    }
    if (-not $inSummary) {
        if ($line -match '^(?:#\s+.*|##\s+)Phase\s+(0|1(?:\.[5-9])?|2|3|4)\b') {
            $currentPhase = $Matches[1]
            if (-not $phaseCounts.ContainsKey($currentPhase)) {
                $phaseCounts[$currentPhase] = @{ Done = 0; Promoted = 0; Remaining = 0 }
            }
            continue
        }
        if ($line -match '^- \[(x|~| )\] ') {
            if ($null -eq $currentPhase) {
                Add-Failure 'CHECK4-TASKS' "Checkbox found outside a recognized Phase section: $line"
                continue
            }
            switch ($Matches[1]) {
                'x' { $phaseCounts[$currentPhase].Done++; $globalDone++ }
                '~' { $phaseCounts[$currentPhase].Promoted++; $globalPromoted++ }
                ' ' { $phaseCounts[$currentPhase].Remaining++; $globalRemaining++ }
            }
        }
    }
}

$summaryRowsChecked = 0
$grandTotalChecked = $false
foreach ($line in ($tasksRaw -split "`n")) {
    if ($line -match '^\|\s*\*\*Phase\s+(0|1(?:\.[5-9])?|2|3|4):[^|]*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|') {
        $phaseId = $Matches[1]
        $tTotal = [int]$Matches[2]
        $tDone = [int]$Matches[3]
        $tProm = [int]$Matches[4]
        $tRem = [int]$Matches[5]
        $summaryRowsChecked++
        if ($tTotal -ne ($tDone + $tProm + $tRem)) {
            Add-Failure 'CHECK4-TASKS' "Summary table row Phase $phaseId internal sum mismatch: $tTotal != $tDone+$tProm+$tRem"
        }
        if (-not $phaseCounts.ContainsKey($phaseId)) {
            Add-Failure 'CHECK4-TASKS' "Summary table lists Phase $phaseId with no matching heading in docs/Tasks.md"
        } else {
            $c = $phaseCounts[$phaseId]
            $cTotal = $c.Done + $c.Promoted + $c.Remaining
            if ($tTotal -ne $cTotal -or $tDone -ne $c.Done -or $tProm -ne $c.Promoted -or $tRem -ne $c.Remaining) {
                Add-Failure 'CHECK4-TASKS' ("Phase {0} checkbox drift: table=({1},{2},{3},{4}) vs actual=({5},{6},{7},{8})" -f $phaseId, $tTotal, $tDone, $tProm, $tRem, $cTotal, $c.Done, $c.Promoted, $c.Remaining)
            }
        }
    } elseif ($line -match '^\|\s*\*\*Grand Total\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|') {
        $grandTotalChecked = $true
        $gTotal = [int]$Matches[1]
        $gDone = [int]$Matches[2]
        $gProm = [int]$Matches[3]
        $gRem = [int]$Matches[4]
        $actualTotal = $globalDone + $globalPromoted + $globalRemaining
        if ($gTotal -ne $actualTotal -or $gDone -ne $globalDone -or $gProm -ne $globalPromoted -or $gRem -ne $globalRemaining) {
            Add-Failure 'CHECK4-TASKS' ("Grand Total checkbox drift: table=({0},{1},{2},{3}) vs actual=({4},{5},{6},{7})" -f $gTotal, $gDone, $gProm, $gRem, $actualTotal, $globalDone, $globalPromoted, $globalRemaining)
        }
    }
}
if ($summaryRowsChecked -ne $phaseCounts.Count -or -not $grandTotalChecked) {
    Add-Failure 'CHECK4-TASKS' "Tasks.md summary table incomplete: checked $summaryRowsChecked/$($phaseCounts.Count) phase rows, grandTotal=$grandTotalChecked"
}

# ==============================================================================
# CHECK 5: ADR Index 1:1 Parity, Workspace/Toolchain Parity & Truth Matrix
# ==============================================================================
$adrReadme = $DocTexts['docs/adr/README.md']
$adrFiles = @(Get-ChildItem -LiteralPath (Join-RepoPath 'docs/adr') -Filter '00*.md' -File | Sort-Object Name)
$readmeRows = @{}
foreach ($line in ($adrReadme -split "`n")) {
    if ($line -match '^\|\s*(ADR-\d{3})\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*\[([^\]]+)\]\(\./([^)]+)\)\s*\|') {
        $readmeRows[$Matches[6]] = @{
            Id = $Matches[1]
            Title = $Matches[2].Trim()
            Status = $Matches[3].Trim()
            Relations = $Matches[4].Trim()
        }
    }
}

if ($readmeRows.Count -ne $adrFiles.Count) {
    Add-Failure 'CHECK5-ADR-INDEX' "docs/adr/README.md row count ($($readmeRows.Count)) != ADR file count ($($adrFiles.Count))"
}

foreach ($f in $adrFiles) {
    $rel = "docs/adr/$($f.Name)"
    $raw = $DocTexts[$rel]
    $h1 = [regex]::Match($raw, '(?m)^#\s+(ADR-\d{3}):\s*(.+)$')
    if (-not $h1.Success) {
        Add-Failure 'CHECK5-ADR' "$rel missing standard '# ADR-XXX: <Title>' H1 heading"
        continue
    }
    $adrId = $h1.Groups[1].Value
    $adrTitle = $h1.Groups[2].Value.Trim()

    if (-not $readmeRows.ContainsKey($f.Name)) {
        Add-Failure 'CHECK5-ADR-INDEX' "$rel is missing from docs/adr/README.md index table"
        continue
    }
    $row = $readmeRows[$f.Name]
    if ($row.Id -ne $adrId) {
        Add-Failure 'CHECK5-ADR-INDEX' "$rel ID mismatch: README='$($row.Id)' vs H1='$adrId'"
    }
    if ($row.Title -ne $adrTitle) {
        Add-Failure 'CHECK5-ADR-INDEX' "$rel title mismatch: README='$($row.Title)' vs H1='$adrTitle'"
    }
}

if (-not [regex]::IsMatch($adrReadme, '(?m)^- \*\*Extends:\*\*')) {
    Add-Failure 'CHECK5-ADR-INDEX' 'docs/adr/README.md template is missing the Extends: header field'
}

# Live Cargo.toml, rust-toolchain.toml, and config.rs truth extraction
$cargoToml = Read-RepoUtf8 'Cargo.toml'
$toolchainToml = Read-RepoUtf8 'rust-toolchain.toml'
$configRs = Read-RepoUtf8 'crates/vortex-application/src/config.rs'

$membersMatch = [regex]::Match($cargoToml, '(?ms)^members\s*=\s*\[(?<body>.*?)\]')
$memberCount = if ($membersMatch.Success) { ([regex]::Matches($membersMatch.Groups['body'].Value, '"[^"]+"')).Count } else { 0 }
$msrvMatch = [regex]::Match($cargoToml, 'rust-version\s*=\s*"([^"]+)"')
$channelMatch = [regex]::Match($toolchainToml, 'channel\s*=\s*"([^"]+)"')
$ckptMatch = [regex]::Match($configRs, 'checkpoint_interval_secs:\s*SafeJsUint::from\((\d+)_u32\)')

if ($memberCount -lt 1 -or -not $msrvMatch.Success -or -not $channelMatch.Success -or -not $ckptMatch.Success) {
    Add-Failure 'CHECK5-LIVE' 'Failed parsing live metadata from Cargo.toml / rust-toolchain.toml / config.rs'
} else {
    $msrv = $msrvMatch.Groups[1].Value
    $channel = $channelMatch.Groups[1].Value
    $ckptDefault = $ckptMatch.Groups[1].Value
    if ($channel -ne $msrv -and -not $channel.StartsWith("$msrv.")) {
        Add-Failure 'CHECK5-LIVE' "MSRV drift: Cargo.toml rust-version='$msrv' vs rust-toolchain.toml channel='$channel'"
    }
    foreach ($pinDoc in @('README.md', 'docs/HANDOFF.md', 'docs/Engineering-Standards.md', 'docs/adr/0001-rust-core-engine.md')) {
        if (-not $DocTexts[$pinDoc].Contains($channel)) {
            Add-Failure 'CHECK5-TRUTH' "$pinDoc does not cite pinned Rust toolchain channel '$channel'"
        }
        if (-not [regex]::IsMatch($DocTexts[$pinDoc], "\b$memberCount\b")) {
            Add-Failure 'CHECK5-TRUTH' "$pinDoc does not cite live Cargo workspace member count ($memberCount)"
        }
    }
    if (-not [regex]::IsMatch($DocTexts['docs/adr/0008-sqlite-wal-crash-safe-checkpoint.md'], "${ckptDefault}s")) {
        Add-Failure 'CHECK5-TRUTH' "ADR-008 does not match live AppConfig::default().checkpoint_interval_secs (${ckptDefault}s)"
    }
    if (-not [regex]::IsMatch($DocTexts['docs/Vortex-Architecture-Design.md'], "checkpoint_interval_secs[^\n]*$ckptDefault")) {
        Add-Failure 'CHECK5-TRUTH' "SADD 30.2 does not match live AppConfig::default().checkpoint_interval_secs ($ckptDefault)"
    }
}

# Key ADR & Spec truth assertions (D5-G06..D5-G18)
$TruthAssertions = @(
    @{ File = 'docs/adr/0001-rust-core-engine.md'; Pattern = 'apps/cli.*Phase 3|Phase 3.*apps/cli'; Desc = 'ADR-001 tags apps/cli as Phase 3' },
    @{ File = 'docs/adr/0001-rust-core-engine.md'; Pattern = 'quinn.*Phase 3|Phase 3.*quinn'; Desc = 'ADR-001 tags quinn as Phase 3' },
    @{ File = 'docs/adr/0002-tauri-react-desktop-ui.md'; Pattern = 'SafeJsUint'; Desc = 'ADR-002 cites SafeJsUint' },
    @{ File = 'docs/adr/0002-tauri-react-desktop-ui.md'; Pattern = 'mvp-budgets'; Desc = 'ADR-002 cites CI mvp-budgets job' },
    @{ File = 'docs/adr/0005-process-isolation-webview-lifecycle.md'; Pattern = 'vortex-desktop\.exe'; Desc = 'ADR-005 cites real binary vortex-desktop.exe' },
    @{ File = 'docs/adr/0006-native-messaging-named-pipes.md'; Pattern = 'allowed_extensions'; Desc = 'ADR-006 cites Firefox allowed_extensions' },
    @{ File = 'docs/adr/0007-positional-writes-no-assembling.md'; Pattern = '(?m)^- \*\*Extended by:\*\*.*ADR-021.*ADR-022'; Desc = 'ADR-007 declares Extended by ADR-021, ADR-022' },
    @{ File = 'docs/adr/0007-positional-writes-no-assembling.md'; Pattern = 'IocpDispatcher'; Desc = 'ADR-007 cites Win32 IocpDispatcher' },
    @{ File = 'docs/adr/0008-sqlite-wal-crash-safe-checkpoint.md'; Pattern = '(?m)^- \*\*Extended by:\*\*.*ADR-022'; Desc = 'ADR-008 declares Extended by ADR-022' },
    @{ File = 'docs/adr/0009-dynamic-segmentation-endgame-aimd.md'; Pattern = '(?m)^- \*\*Extended by:\*\*.*ADR-021.*ADR-022'; Desc = 'ADR-009 declares Extended by ADR-021, ADR-022' },
    @{ File = 'docs/adr/0009-dynamic-segmentation-endgame-aimd.md'; Pattern = '\.adaptive_window\(false\)'; Desc = 'ADR-009 mandates .adaptive_window(false) on H2 16/64 MiB' },
    @{ File = 'docs/adr/0010-protobuf-ipc-contract-first.md'; Pattern = 'vortex-cli.*Phase 3|Phase 3.*vortex-cli'; Desc = 'ADR-010 tags vortex-cli as Phase 3' },
    @{ File = 'docs/adr/0012-wasm-plugin-sandbox.md'; Pattern = '(?m)^- \*\*Status:\*\*.*Proposed.*Phase 3'; Desc = 'ADR-012 status is Proposed (Phase 3)' },
    @{ File = 'docs/adr/README.md'; Pattern = 'ADR-012[^\n]*Proposed \(Phase 3\)'; Desc = 'ADR README marks ADR-012 Proposed (Phase 3)' },
    @{ File = 'docs/adr/0013-gpl3-license.md'; Pattern = 'verify-gpl-compliance\.ps1'; Desc = 'ADR-013 cites verify-gpl-compliance.ps1' },
    @{ File = 'docs/adr/0013-gpl3-license.md'; Pattern = 'deny\.toml'; Desc = 'ADR-013 cites hardened deny.toml' },
    @{ File = 'docs/adr/0014-zero-telemetry-privacy.md'; Pattern = 'Stage PR-4'; Desc = 'ADR-014 tags P2-T21/P2-T22 as Stage PR-4' },
    @{ File = 'docs/adr/0015-error-taxonomy-zero-panic.md'; Pattern = 'SafeJsUint'; Desc = 'ADR-015 cites SafeJsUint' },
    @{ File = 'docs/adr/0015-error-taxonomy-zero-panic.md'; Pattern = 'AssertExact'; Desc = 'ADR-015 cites AssertExact compile gate' },
    @{ File = 'docs/adr/0016-observability-flight-recorder-redaction.md'; Pattern = '\.\./Vortex-Architecture-Design\.md'; Desc = 'ADR-016 links Vortex-Architecture-Design.md' },
    @{ File = 'docs/adr/0016-observability-flight-recorder-redaction.md'; Pattern = 'dump_sanitized_jsonl_async'; Desc = 'ADR-016 cites wired FlightRecorder dump' },
    @{ File = 'docs/adr/0017-lifecycle-graceful-shutdown-self-healing.md'; Pattern = '\.\./Vortex-Architecture-Design\.md'; Desc = 'ADR-017 links Vortex-Architecture-Design.md' },
    @{ File = 'docs/adr/0017-lifecycle-graceful-shutdown-self-healing.md'; Pattern = 'crates/vortex-platform/src/lifecycle\.rs:267-280'; Desc = 'ADR-017 cites canonical lifecycle.rs:267-280' },
    @{ File = 'docs/adr/0017-lifecycle-graceful-shutdown-self-healing.md'; Pattern = 'WS_POPUP'; Desc = 'ADR-017 cites hidden top-level WS_POPUP shutdown window' },
    @{ File = 'docs/adr/0018-deterministic-clock-failpoints.md'; Pattern = '#\[cfg\(feature = "failpoints"\)\]'; Desc = 'ADR-018 cites compile-gated failpoints feature' },
    @{ File = 'docs/adr/0019-ssrf-unc-clipboard-privacy.md'; Pattern = 'TransportPool'; Desc = 'ADR-019 cites real TransportPool' },
    @{ File = 'docs/adr/0019-ssrf-unc-clipboard-privacy.md'; Pattern = 'vortex-proto-ftp'; Desc = 'ADR-019 cites vortex-proto-ftp SSRF defense' },
    @{ File = 'docs/adr/0019-ssrf-unc-clipboard-privacy.md'; Pattern = 'ClipboardViewerIgnore'; Desc = 'ADR-019 cites ClipboardViewerIgnore privacy format' },
    @{ File = 'docs/adr/0020-youtube-hybrid-media-engine.md'; Pattern = 'VORTEX_TOOLCHAIN_ED25519_PUBKEY'; Desc = 'ADR-020 cites real pinned Ed25519 key' },
    @{ File = 'docs/adr/0020-youtube-hybrid-media-engine.md'; Pattern = 'toolchain/\{'; Desc = 'ADR-020 cites decomposed toolchain/ modules' },
    @{ File = 'docs/adr/0020-youtube-hybrid-media-engine.md'; Pattern = 'verify-gpl-compliance\.ps1'; Desc = 'ADR-020 cites verify-gpl-compliance.ps1' },
    @{ File = 'docs/adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md'; Pattern = 'IocpDispatcher'; Desc = 'ADR-021 cites Win32 IocpDispatcher' },
    @{ File = 'docs/adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md'; Pattern = 'AlignedSlabPool'; Desc = 'ADR-021 cites AlignedSlabPool' },
    @{ File = 'docs/adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md'; Pattern = 'EngineWriteBudget'; Desc = 'ADR-021 cites global EngineWriteBudget' },
    @{ File = 'docs/adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md'; Pattern = '\.adaptive_window\(false\)'; Desc = 'ADR-021 mandates .adaptive_window(false)' },
    @{ File = 'docs/adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md'; Pattern = 'mvp_budgets'; Desc = 'ADR-021 cites CI mvp_budgets' },
    @{ File = 'docs/adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md'; Pattern = 'EngineWriteBudget'; Desc = 'ADR-022 cites global EngineWriteBudget' },
    @{ File = 'docs/adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md'; Pattern = 'IocpDispatcher'; Desc = 'ADR-022 cites IocpDispatcher' },
    @{ File = 'docs/adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md'; Pattern = '\.adaptive_window\(false\)'; Desc = 'ADR-022 mandates .adaptive_window(false)' },
    @{ File = 'docs/adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md'; Pattern = 'mvp_budgets'; Desc = 'ADR-022 cites CI mvp_budgets' },
    @{ File = 'docs/HANDOFF.md'; Pattern = 'pnpm format:check'; Desc = 'HANDOFF pre-close gate includes pnpm format:check' },
    @{ File = 'docs/HANDOFF.md'; Pattern = 'cargo check -p vortex-bridge --locked'; Desc = 'HANDOFF pre-close gate includes standalone vortex-bridge' },
    @{ File = 'docs/HANDOFF.md'; Pattern = 'cargo deny check advisories licenses bans sources'; Desc = 'HANDOFF pre-close gate includes full cargo deny' },
    @{ File = 'docs/HANDOFF.md'; Pattern = 'verify-gpl-compliance\.ps1'; Desc = 'HANDOFF pre-close gate includes verify-gpl-compliance.ps1' },
    @{ File = 'docs/HANDOFF.md'; Pattern = 'check-docs-truth\.ps1'; Desc = 'HANDOFF pre-close gate includes check-docs-truth.ps1' },
    @{ File = 'docs/Design-System.md'; Pattern = '56px'; Desc = 'Design-System enforces unified 56px row height' },
    @{ File = 'docs/Ultra-High-Throughput-Engine-Spec.md'; Pattern = '\.adaptive_window\(false\)'; Desc = 'Ultra-High-Throughput spec mandates .adaptive_window(false)' }
)

foreach ($a in $TruthAssertions) {
    if (-not $DocTexts.ContainsKey($a.File)) {
        Add-Failure 'CHECK5-TRUTH' "Missing required doc '$($a.File)' ($($a.Desc))"
        continue
    }
    if (-not [regex]::IsMatch($DocTexts[$a.File], $a.Pattern)) {
        Add-Failure 'CHECK5-TRUTH' "$($a.File) failed assertion: $($a.Desc)"
    }
}

# ==============================================================================
# CHECK 6: Windows PowerShell 5.1 Command & Tooling Hygiene (INV-DOC04)
# ==============================================================================
$ShellHygieneDocs = @('README.md', 'CONTRIBUTING.md', 'docs/HANDOFF.md', '.github/PULL_REQUEST_TEMPLATE.md')
foreach ($doc in $ShellHygieneDocs) {
    if (-not (Test-Path -LiteralPath (Join-RepoPath $doc))) { continue }
    $raw = if ($DocTexts.ContainsKey($doc)) { $DocTexts[$doc] } else { Read-RepoUtf8 $doc }
    $inFence = $false
    $lines = $raw -split "`n"
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*```') {
            $inFence = -not $inFence
            continue
        }
        if (-not $inFence) { continue }
        if ($line -match '^\s*#') { continue }
        if ($line -match '&&') {
            Add-Failure 'CHECK6-PS51' ("{0}:{1} uses POSIX '&&' inside a command block (use PowerShell 5.1 ';' chaining)" -f $doc, ($i + 1))
        }
        if ($line -match '(?<!\w)rg\s') {
            Add-Failure 'CHECK6-TOOLING' ("{0}:{1} invokes 'rg' inside a command block (use 'git grep')" -f $doc, ($i + 1))
        }
    }
}

# ==============================================================================
# Final Verdict
# ==============================================================================
if ($Failures.Count -gt 0) {
    Write-Error ("DOCS_TRUTH_GATE_FAILED ({0} violation(s)):`n - {1}" -f $Failures.Count, ($Failures -join "`n - "))
    exit 1
}

Write-Output ("DOCS_TRUTH_OK: {0} active docs | 29/29 ErrorCode parity | 0 broken links & 100% LF | Tasks.md arithmetic exact ({1} total: [x]={2}, [~]={3}, [ ]={4}) | {5}/{5} ADRs indexed & verified | PS 5.1 hygiene clean." -f $ActiveDocs.Count, ($globalDone + $globalPromoted + $globalRemaining), $globalDone, $globalPromoted, $globalRemaining, $adrFiles.Count)
exit 0
