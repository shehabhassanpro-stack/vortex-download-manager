# Vortex Reproducible GPLv3-Only `ffmpeg-min` Build Recipe (`P2-T07`)

This directory contains the reproducible build recipe and automated legal compliance verifier for
Vortex's minimal Windows `ffmpeg.exe` sidecar binary (`~12–15 MB` target).

> **Packaging Invariant (`ADR-013` / `ADR-020`):**
> `ffmpeg.exe` and `yt-dlp.exe` are **NEVER** bundled inside the base Vortex desktop installer
> (keeping the base installer strictly `< 15 MB`). They are fetched on-demand by
> `vortex_media::MediaToolchainManager` under `%LOCALAPPDATA%\Vortex\toolchains\` only after
> detached `Ed25519` manifest signature verification and streaming `SHA-256` verification.

## Files

- [`versions.env`](versions.env) — Pinned upstream release versions, HTTPS source URLs, `SOURCE_DATE_EPOCH`, and `SHA-256` checksums for FFmpeg, LAME, and Opus.
- [`build-ffmpeg-min.sh`](build-ffmpeg-min.sh) — Reproducible static minimal builder (`x86_64-w64-mingw32` cross-build or `msvc` native build) tailored for fast `-c copy` stream muxing and clean audio extraction (`aac`, `libmp3lame`, `libopus`, `flac`, `pcm_s16le`).
- [`verify-gpl-compliance.ps1`](verify-gpl-compliance.ps1) — Fail-fast PowerShell compliance verifier auditing both recipe flags and runtime `ffmpeg -buildconf` output.

## Reproducible Build Instructions

### Option A: Linux / WSL2 `x86_64-w64-mingw32` Cross-Build (Recommended for CI)

Install prerequisites (`mingw-w64`, `nasm`, `yasm`, `pkg-config`, `make`, `curl`, `tar`, `xz-utils`), then run:

```bash
cd tools/ffmpeg-min-build
./build-ffmpeg-min.sh mingw
```

Artifacts emitted to `tools/ffmpeg-min-build/dist/`:
- `ffmpeg.exe` (stripped static PE64 binary)
- `COPYING.GPLv3`
- `SHA256SUMS`
- `BUILD-PROVENANCE.txt`

### Option B: Windows Native MSVC (MSYS2 + Visual Studio Developer Prompt)

From an x64 Native Tools Command Prompt launching MSYS2 bash (`MSYS2_PATH_TYPE=inherit`):

```bash
cd tools/ffmpeg-min-build
./build-ffmpeg-min.sh msvc
```

## Compliance Verification

Run the fail-fast compliance audit on Windows before signing any release manifest:

```powershell
pwsh -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1 -FfmpegPath tools/ffmpeg-min-build/dist/ffmpeg.exe
```

Both `build-ffmpeg-min.sh` and `verify-gpl-compliance.ps1` **fail fast (`exit 1`)** if:
- `--enable-gpl` or `--enable-version3` is missing; or
- Any nonfree or GPLv3-incompatible component (`--enable-nonfree`, `libfdk_aac`, `fdk-aac`, or `openssl`) appears in configure flags, `ffbuild/config.mak`, or `ffmpeg -buildconf`.

## GPLv3 Complete Corresponding Source (CCS) Obligations (`ADR-013` / `ADR-020`)

Because `ffmpeg-min` is compiled with `--enable-gpl --enable-version3` and distributed as a binary
under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**, every Vortex release that
serves `ffmpeg.exe` MUST comply with GPLv3 Section 6:

1. **Co-Hosted Complete Corresponding Source (GPLv3 §6(d)):** Publish the exact pinned source
   tarballs referenced in `versions.env` (`ffmpeg-7.1.1.tar.xz`, `lame-3.100.tar.gz`,
   `opus-1.5.2.tar.gz`), together with the exact `versions.env`, `build-ffmpeg-min.sh`,
   `BUILD-PROVENANCE.txt`, and `COPYING.GPLv3`, on the same release distribution server (e.g.,
   attached directly to the same GitHub Release / CDN directory as the signed `ffmpeg.exe`).
2. **Retention & Integrity:** Retain the matching CCS archive for at least **3 years** after the
   last distribution of that binary, with matching `SHA256SUMS` published alongside it.
3. **License & Attribution Notice:** Keep `COPYING.GPLv3` alongside the release artifacts and
   surface GPLv3 license attribution in Vortex's About / Licenses UI.
4. **Zero Nonfree Components:** Never enable `--enable-nonfree`, `libfdk_aac` / `fdk-aac`, or
   `openssl` (whose legacy license is incompatible with pure GPL without exception).
