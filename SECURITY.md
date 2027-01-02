# Security Policy

## Supported Versions

- **Current (`v0.x` / `main` — pre-`v1.0`):** Security fixes are developed on `main` and distributed via manual GitHub releases (`v0.1.1` is the current tagged milestone; no automatic updater is active yet).
- **Planned (`Stage PR-4` / `v1.0` — `P2-T22` & `P2-T23`):** Signed `Stable` and `Beta` release channels with Ed25519-verified `tauri-plugin-updater` auto-updates, Azure Trusted Signing, SLSA Level 3 provenance, and CycloneDX SBOM artifacts.

| Release Track | Status | Security Updates |
|---|---|---|
| `main` / latest `v0.x` (`v0.1.1`) | Active | Manual patches & GitHub releases |
| `v1.0+` `Stable` & `Beta` channels | Planned (`Stage PR-4`: `P2-T22`/`P2-T23`) | Signed Ed25519 auto-updates & Authenticode installers |
| Older pre-release tags (`< v0.1.1`) | Unsupported | Upgrade to latest `main` / `v0.1.1` |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please use **GitHub Private Vulnerability Reporting** on this repository (`Security -> Advisories -> Report a vulnerability`, or <https://github.com/shehabhassanpro-stack/vortex-download-manager/security/advisories/new>).

Include as much of the following as possible:
- Affected component (`vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-io`, `vortex-storage`, `vortex-engine`, `vortex-ipc`, `vortex-platform`, `vortex-bridge`, `extension` [Chromium MV3 / Firefox MV3], `desktop` [`src-tauri` / React UI], `installer`, or CI/build tooling)
- Vortex version / commit SHA, OS version, and browser version (if applicable)
- Reproduction steps or proof-of-concept (please scrub any real cookies, tokens, or credentials)
- Expected vs. actual security impact

## Response Targets (per `docs/Threat-Model.md` §5)

| Milestone | Current `v0.x` Target | `v1.0+` (`Stage PR-4` — `P2-T22`/`P2-T23`) |
|---|---|---|
| Initial acknowledgement | **≤ 48 hours** | **≤ 48 hours** |
| Severity triage (CVSS) & remediation plan | **≤ 5 days** | **≤ 5 days** |
| Critical vulnerability remediation | **≤ 7 days** (patch on `main` & manual GitHub release) | **≤ 7 days** (signed Ed25519 auto-update & Authenticode release) |

## Scope & Hard Non-Goals

- **In Scope (Full Repository):** All `14` production crates/binaries, `4` TypeScript packages (including Chromium MV3 & Firefox MV3 extensions), Windows NSIS/WiX installers, reproducible FFmpeg build recipe (`tools/ffmpeg-min-build/`), and CI supply-chain workflows — including HTTP/2 & HTTP/1.1 transport (`vortex-net`), FTP/FTPS & `PASV 227` anti-FTP-bounce (`vortex-proto-ftp`), YouTube/HLS/DASH/`AES-128` & on-demand `yt-dlp`/`FFmpeg-min` sidecar execution (`vortex-media`), DPAPI secret storage (`vortex-storage`), NTFS reparse-point TOCTOU & MotW/AV (`vortex-io`/`vortex-platform`), Win32 clipboard privacy gate (`ADR-019`), Owner-SID Named Pipe IPC (`vortex-ipc`/`vortex-bridge`), and `WebView2` origin/capability isolation (`apps/desktop`).
- Reference our full Microsoft SDL STRIDE matrix in [`docs/Threat-Model.md`](./docs/Threat-Model.md) (`TH-01` through `TH-33`), defense-in-depth & misuse-prevention controls in [`docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md`](./docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md), and anti-deception capture controls in [`docs/Smart-Capture-And-Anti-Abuse-Spec.md`](./docs/Smart-Capture-And-Anti-Abuse-Spec.md).
- **DRM & CAPTCHA Policy (`ADR-011`):** Vortex explicitly and permanently prohibits DRM circumvention or CAPTCHA bypasses. Pull requests or reports requesting DRM bypass functionality will be rejected.
- **Privacy Guarantee (`ADR-014`):** Zero telemetry by default. Any unauthorized outbound network call or secret leakage into logs/diagnostics is treated as a high-severity security bug.
