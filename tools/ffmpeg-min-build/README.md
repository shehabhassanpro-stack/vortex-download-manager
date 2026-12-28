# Vortex Reproducible GPLv3-Only `ffmpeg-min` Build Recipe (`P2-T07` / `R3-T04`)

This directory contains the reproducible build recipe and tamper-proof automated legal compliance
verifier for Vortex's minimal Windows `ffmpeg.exe` sidecar binary (strict **`< 15 MiB`** /
`15,728,640` bytes ceiling, importing stock Windows OS DLLs only).

> **Packaging Invariant (`ADR-013` / `ADR-020`):**
> `ffmpeg.exe` and `yt-dlp.exe` are **NEVER** bundled inside the base Vortex desktop installer
> (keeping the base installer strictly `< 15 MiB`). They are fetched on-demand by
> `vortex_media::MediaToolchainManager` under `%LOCALAPPDATA%\Vortex\toolchains\` only after
> detached `Ed25519` manifest signature verification and streaming `SHA-256` verification.

## Files

- [`versions.env`](versions.env) — Pinned upstream release versions, HTTPS source URLs, `MINGW_TARGET_TRIPLE="x86_64-pc-windows-gnu"`, `SOURCE_DATE_EPOCH`, `FFMPEG_MAX_BINARY_BYTES`, and verified `SHA-256` checksums for FFmpeg, LAME, and Opus.
- [`build-ffmpeg-min.sh`](build-ffmpeg-min.sh) — Bit-for-bit reproducible static `x86_64-w64-mingw32` (`mingw`) cross-builder tailored 1:1 for `FfmpegMuxer`: `-c copy` stream muxing, `mov_text` MP4 subtitle transcoding, `ffmetadata` chapters, lossless `.opus` remux, `ttml`/`webvtt`/`srt`/`ass` subtitles, and `libmp3lame` / `libopus` / `aac` / `flac` audio extraction, with `--disable-network`, `--disable-pthreads --enable-w32threads`, and **zero** `hls`/`dash`/`crypto` attack surface.
- [`verify-gpl-compliance.ps1`](verify-gpl-compliance.ps1) — Fail-fast PowerShell 5.1 & PowerShell 7 compliance verifier auditing the whole comment-stripped recipe, `versions.env`, PE32+ DLL import table, `< 15 MiB` budget, live `-buildconf` / `-L` / `-version`, and complete `dist/` legal & CCS bundle.

## Reproducible Build Instructions

### Canonical Production & CI Target: `x86_64-w64-mingw32` (`mingw`)

`mingw` (`x86_64-pc-windows-gnu`) is the sole supported production and CI target. It uses relative
`--prefix="../prefix"`, a generated `repro.specs` prefix-map (`-ffile-prefix-map` /
`-fmacro-prefix-map`), isolated `PKG_CONFIG_LIBDIR` (`unset PKG_CONFIG_PATH`),
`-Wl,--no-insert-timestamp`, `SOURCE_DATE_EPOCH`, `ZERO_AR_DATE=1`, and
`--disable-pthreads --enable-w32threads` so `ffmpeg.exe` has zero host-path leakage and zero
third-party or CRT DLL dependencies (`libwinpthread-1.dll`, `VCRUNTIME140.dll`, etc.).

Install prerequisites (`mingw-w64`, `nasm`, `yasm`, `pkg-config`, `make`, `curl`, `tar`, `xz-utils`,
and **`wine`** on Linux CI hosts for mandatory runtime `-buildconf`/`-L` verification), then run:

```bash
cd tools/ffmpeg-min-build
./build-ffmpeg-min.sh mingw
```

Artifacts emitted to `tools/ffmpeg-min-build/dist/`:
- `ffmpeg.exe` (stripped static PE64 binary, `< 15 MiB`, Windows OS DLL imports only)
- `COPYING.GPLv3` (FFmpeg GNU GPL v3.0 license notice)
- `COPYING.LAME-LGPLv2.1` (LAME LGPL v2.0/2.1 license notice)
- `COPYING.OPUS-BSD3` (Opus BSD-3-Clause license notice)
- `BUILD-PROVENANCE.txt` (`license=GPL-3.0-or-later`, `target_triple=x86_64-pc-windows-gnu`, `toolchain_mode=mingw`)
- `ccs/ffmpeg-7.1.1.tar.xz`, `ccs/lame-3.100.tar.gz`, `ccs/opus-1.5.2.tar.gz` (pinned Complete Corresponding Source tarballs)
- `SHA256SUMS` (covering all 8 release & CCS artifacts)

## Compliance Verification

Run the fail-fast static recipe compliance gate on Windows PowerShell 5.1:

```powershell
powershell.exe -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1
```

Before signing any release manifest, run the full binary + PE import + legal/CCS bundle audit:

```powershell
powershell.exe -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1 -RequireBinary -FfmpegPath tools/ffmpeg-min-build/dist/ffmpeg.exe -DistDir tools/ffmpeg-min-build/dist
```

Both `build-ffmpeg-min.sh` and `verify-gpl-compliance.ps1` **fail fast (`exit 1`)** if:
- `--enable-gpl` or `--enable-version3` is missing, commented out, or overridden by `--disable-gpl` / `--disable-version3`;
- Any nonfree or GPLv3-incompatible component (`--enable-nonfree`, `libfdk_aac`, `fdk-aac`, `libfdk-aac`, `openssl`, `libnpp`, `cuda-nvcc`, `decklink`, `libndi_newtek`, or `"nonfree and unredistributable"`) appears anywhere in executable recipe lines, `ffbuild/config.mak`, or runtime `-buildconf`/`-L`;
- Forbidden `hls`/`dash`/`crypto` network/local-exfiltration flags are enabled or required `FfmpegMuxer` capabilities (`ffmetadata`, `opus`, `mov_text`, `ttml`, `concat`, `libmp3lame`, `libopus`) are omitted;
- `ffmpeg.exe` imports any non-OS DLL, exceeds `15 MiB`, fails `-L` (`GPL version 3 or later`), or omits any required `COPYING.*` / `ccs/` / `SHA256SUMS` artifact; or
- Linux CI attempts to skip runtime `-buildconf`/`-L` verification without `wine`.

## GPLv3 Complete Corresponding Source (CCS) Obligations (`ADR-013` / `ADR-020`)

Because `ffmpeg-min` is compiled with `--enable-gpl --enable-version3` and links static `libmp3lame`
(LGPL-2.0-or-later) and `libopus` (BSD-3-Clause) under **GNU General Public License v3.0 or later
(`GPL-3.0-or-later`)**, every Vortex release that serves `ffmpeg.exe` MUST comply with GPLv3 Section 6
and BSD-3-Clause Section 2:

1. **Co-Hosted Complete Corresponding Source (GPLv3 §6(d)):** Publish the exact pinned source
   tarballs staged in `dist/ccs/` (`ffmpeg-7.1.1.tar.xz`, `lame-3.100.tar.gz`, `opus-1.5.2.tar.gz`),
   together with `versions.env`, `build-ffmpeg-min.sh`, `BUILD-PROVENANCE.txt`, `COPYING.GPLv3`,
   `COPYING.LAME-LGPLv2.1`, `COPYING.OPUS-BSD3`, and `SHA256SUMS`, on the same release distribution
   server as the signed `ffmpeg.exe`.
2. **Retention & Integrity:** Retain the matching CCS archive for at least **3 years** after the
   last distribution of that binary, with matching `SHA256SUMS` published alongside it.
3. **License & Attribution Notices:** Distribute `COPYING.GPLv3`, `COPYING.LAME-LGPLv2.1`, and
   `COPYING.OPUS-BSD3` alongside the release artifacts and surface attribution in Vortex's About /
   Licenses UI.
4. **Zero Nonfree Components:** Never enable `--enable-nonfree`, `libfdk_aac` / `fdk-aac`,
   `openssl`, `libnpp`, `cuda-nvcc`, `decklink`, or `libndi_newtek`.
