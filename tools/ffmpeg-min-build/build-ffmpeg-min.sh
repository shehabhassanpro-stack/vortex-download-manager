#!/usr/bin/env bash
# Reproducible GPLv3-only minimal `ffmpeg-min` static builder for Vortex (`P2-T07` / `R3-T04`).
# Produces a `< 15 MiB` static Windows `ffmpeg.exe` (`x86_64-pc-windows-gnu`, stock OS DLLs only)
# with 1:1 `FfmpegMuxer` parity (stream-copy muxing, `mov_text` subtitles, `ffmetadata` chapters,
# lossless `.opus` remux, and `libmp3lame` / `libopus` audio extraction) and zero network/HLS/DASH
# attack surface.
# NEVER bundled in the base Vortex desktop installer; delivered on-demand via MediaToolchainManager.
#
# Usage:
#   ./build-ffmpeg-min.sh [mingw]
#
# Environment overrides:
#   BUILD_ROOT                 Working directory (default: ./build)
#   OUTPUT_DIR                 Artifact output directory (default: ./dist)
#   JOBS                       Parallel make jobs (default: nproc)
#   ALLOW_OFFLINE_STATIC_ONLY  Local developer override (NEVER set in CI) if wine is unavailable

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=versions.env
source "${SCRIPT_DIR}/versions.env"

TOOLCHAIN_MODE="${1:-mingw}"
BUILD_ROOT="${BUILD_ROOT:-${SCRIPT_DIR}/build}"
OUTPUT_DIR="${OUTPUT_DIR:-${SCRIPT_DIR}/dist}"
PREFIX_DIR="${BUILD_ROOT}/prefix"
SRC_DIR="${BUILD_ROOT}/src"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"
MAX_BINARY_BYTES="${FFMPEG_MAX_BINARY_BYTES:-15728640}"

export SOURCE_DATE_EPOCH
export ZERO_AR_DATE=1
export TZ=UTC
export LC_ALL=C

# Isolate pkg-config completely from host system libraries (INV-FF03 / C5-026).
unset PKG_CONFIG_PATH
export PKG_CONFIG_LIBDIR="${PREFIX_DIR}/lib/pkgconfig"

mkdir -p "${SRC_DIR}" "${PREFIX_DIR}" "${OUTPUT_DIR}/ccs"

verify_sha256() {
    local file_path="$1"
    local expected="$2"
    local actual
    actual="$(sha256sum "${file_path}" | awk '{print tolower($1)}')"
    if [[ "${actual}" != "${expected}" ]]; then
        echo "FATAL: SHA-256 mismatch for ${file_path}" >&2
        echo "  expected: ${expected}" >&2
        echo "  actual:   ${actual}" >&2
        exit 1
    fi
}

fetch_and_verify() {
    local url="$1"
    local dest="$2"
    local expected_sha="$3"
    if [[ ! -f "${dest}" ]]; then
        curl -fsSL --proto '=https' --tlsv1.2 -o "${dest}.tmp" "${url}"
        mv "${dest}.tmp" "${dest}"
    fi
    verify_sha256 "${dest}" "${expected_sha}"
}

assert_gplv3_only_flags() {
    local joined="$1"
    local lowered
    lowered="$(printf '%s' "${joined}" | tr '[:upper:]' '[:lower:]')"

    if [[ "${lowered}" != *"--enable-gpl"* || "${lowered}" != *"--enable-version3"* ]]; then
        echo "FATAL [ADR-013/ADR-020]: Missing mandatory --enable-gpl and --enable-version3 flags." >&2
        exit 1
    fi

    if [[ "${lowered}" == *"--disable-gpl"* || "${lowered}" == *"--disable-version3"* ]]; then
        echo "FATAL [ADR-013/ADR-020]: Forbidden GPLv3 license downgrade override detected." >&2
        exit 1
    fi

    local forbidden_patterns=(
        "--enable-"'nonfree'
        "libfdk_aac"
        "fdk-aac"
        "libfdk-aac"
        "openssl"
        "libnpp"
        "cuda-nvcc"
        "decklink"
        "libndi_newtek"
        "nonfree and unredistributable"
    )
    for token in "${forbidden_patterns[@]}"; do
        if [[ "${lowered}" == *"${token}"* ]]; then
            echo "FATAL [ADR-013/ADR-020]: Forbidden nonfree/incompatible token detected: ${token}" >&2
            exit 1
        fi
    done
}

assert_gplv3_license_text() {
    local license_text="$1"
    local lowered
    lowered="$(printf '%s' "${license_text}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${lowered}" != *"gpl version 3 or later"* ]]; then
        echo "FATAL [ADR-013/ADR-020]: Runtime 'ffmpeg.exe -L' did not report 'GPL version 3 or later'." >&2
        exit 1
    fi
    if [[ "${lowered}" == *"nonfree and unredistributable"* ]]; then
        echo "FATAL [ADR-013/ADR-020]: Runtime 'ffmpeg.exe -L' reported nonfree status." >&2
        exit 1
    fi
}

assert_pe_dll_imports_clean() {
    local binary_path="$1"
    local objdump_bin="${CROSS_PREFIX}objdump"
    if ! command -v "${objdump_bin}" >/dev/null 2>&1; then
        echo "FATAL [INV-FF02]: Required PE inspector '${objdump_bin}' not found on PATH." >&2
        exit 1
    fi

    local dll_list
    dll_list="$("${objdump_bin}" -p "${binary_path}" | awk '/DLL Name:/ {print tolower($3)}')"
    if [[ -z "${dll_list}" ]]; then
        echo "FATAL [INV-FF02]: Failed to extract PE DLL import table from ${binary_path}." >&2
        exit 1
    fi

    local dll
    while IFS= read -r dll; do
        [[ -z "${dll}" ]] && continue
        case "${dll}" in
            kernel32.dll|msvcrt.dll|ucrtbase.dll|advapi32.dll|bcrypt.dll|ws2_32.dll|shell32.dll|user32.dll|ole32.dll|shlwapi.dll|iphlpapi.dll)
                ;;
            *)
                echo "FATAL [INV-FF02]: Unauthorized non-OS PE DLL import detected: ${dll}" >&2
                exit 1
                ;;
        esac
    done <<< "${dll_list}"
}

# BEGIN CONFIGURE_FLAGS
CONFIGURE_FLAGS=(
    --prefix="../prefix"
    --enable-gpl
    --enable-version3
    --disable-everything
    --disable-debug
    --disable-doc
    --disable-autodetect
    --disable-network
    --disable-ffplay
    --disable-ffprobe
    --disable-shared
    --enable-static
    --enable-small
    --disable-pthreads
    --enable-w32threads
    --enable-ffmpeg
    --enable-avcodec
    --enable-avformat
    --enable-avutil
    --enable-swresample
    --enable-avfilter
    --enable-demuxer=mov,matroska,mpegts,mp3,ogg,flac,aac,ac3,eac3,wav,concat,ffmetadata,srt,webvtt,ass,ttml
    --enable-muxer=mp4,mov,ipod,matroska,webm,mpegts,mp3,ogg,opus,flac,adts,wav,ffmetadata,srt,webvtt,ass
    --enable-parser=aac,aac_latm,flac,h264,hevc,mpegaudio,opus,vorbis,vp8,vp9,av1
    --enable-bsf=aac_adtstoasc,h264_mp4toannexb,hevc_mp4toannexb,vp9_superframe,av1_metadata
    --enable-protocol=file,pipe
    --enable-decoder=aac,mp3,mp3float,opus,libopus,flac,vorbis,pcm_s16le,pcm_f32le,srt,subrip,webvtt,ass,ssa,mov_text,ttml
    --enable-encoder=aac,libmp3lame,libopus,flac,pcm_s16le,mov_text,srt,subrip,webvtt,ass,ssa
    --enable-filter=aresample,anull,aformat,volume
    --enable-libmp3lame
    --enable-libopus
)
# END CONFIGURE_FLAGS

case "${TOOLCHAIN_MODE}" in
    mingw)
        TARGET_TRIPLE="${MINGW_TARGET_TRIPLE}"
        CONFIGURE_FLAGS+=(
            --arch="${TARGET_ARCH}"
            --target-os=mingw32
            --cross-prefix="${CROSS_PREFIX}"
            --pkg-config=pkg-config
            --pkg-config-flags="--static --define-prefix"
            --extra-cflags="-I../prefix/include -O2 -ffunction-sections -fdata-sections -specs=../repro.specs"
            --extra-ldflags="-L../prefix/lib -static -static-libgcc -static-libstdc++ -Wl,--gc-sections -Wl,--no-insert-timestamp"
        )
        ;;
    *)
        echo "FATAL: Unsupported toolchain mode '${TOOLCHAIN_MODE}'. Only reproducible 'mingw' (x86_64-w64-mingw32) builds are supported." >&2
        exit 1
        ;;
esac

# Emit relative-referenced GCC specs file mapping host BUILD_ROOT -> /build so zero host
# path bytes enter FFMPEG_CONFIGURATION or compiled object debug/macro prefixes (INV-FF03).
cat > "${BUILD_ROOT}/repro.specs" <<EOF
*cc1:
+ -ffile-prefix-map=${BUILD_ROOT}=/build -fmacro-prefix-map=${BUILD_ROOT}=/build

*cc1plus:
+ -ffile-prefix-map=${BUILD_ROOT}=/build -fmacro-prefix-map=${BUILD_ROOT}=/build
EOF

# Hard pre-configure legal compliance guard (ADR-013 / ADR-020).
assert_gplv3_only_flags "${CONFIGURE_FLAGS[*]}"

echo "[1/5] Fetching and verifying pinned GPLv3-compatible upstream tarballs..."
fetch_and_verify "${LAME_URL}" "${SRC_DIR}/${LAME_TARBALL}" "${LAME_TARBALL_SHA256}"
fetch_and_verify "${OPUS_URL}" "${SRC_DIR}/${OPUS_TARBALL}" "${OPUS_TARBALL_SHA256}"
fetch_and_verify "${FFMPEG_URL}" "${SRC_DIR}/${FFMPEG_TARBALL}" "${FFMPEG_TARBALL_SHA256}"

echo "[2/5] Building static libmp3lame (${LAME_VERSION})..."
rm -rf "${BUILD_ROOT}/lame-${LAME_VERSION}"
tar -xzf "${SRC_DIR}/${LAME_TARBALL}" -C "${BUILD_ROOT}"
pushd "${BUILD_ROOT}/lame-${LAME_VERSION}" >/dev/null
./configure \
    --host="${CROSS_PREFIX%-}" \
    --prefix="/prefix" \
    --enable-static \
    --disable-shared \
    --disable-frontend \
    --disable-gtktest \
    CFLAGS="-O2 -ffile-prefix-map=${BUILD_ROOT}=/build -fmacro-prefix-map=${BUILD_ROOT}=/build"
make -j"${JOBS}"
make install DESTDIR="${BUILD_ROOT}"
cp -f COPYING "${OUTPUT_DIR}/COPYING.LAME-LGPLv2.1"
popd >/dev/null

echo "[3/5] Building static libopus (${OPUS_VERSION})..."
rm -rf "${BUILD_ROOT}/opus-${OPUS_VERSION}"
tar -xzf "${SRC_DIR}/${OPUS_TARBALL}" -C "${BUILD_ROOT}"
pushd "${BUILD_ROOT}/opus-${OPUS_VERSION}" >/dev/null
./configure \
    --host="${CROSS_PREFIX%-}" \
    --prefix="/prefix" \
    --enable-static \
    --disable-shared \
    --disable-doc \
    --disable-extra-programs \
    CFLAGS="-O2 -ffile-prefix-map=${BUILD_ROOT}=/build -fmacro-prefix-map=${BUILD_ROOT}=/build"
make -j"${JOBS}"
make install DESTDIR="${BUILD_ROOT}"
cp -f COPYING "${OUTPUT_DIR}/COPYING.OPUS-BSD3"
popd >/dev/null

echo "[4/5] Configuring and building minimal GPLv3-only ffmpeg (${FFMPEG_VERSION})..."
rm -rf "${BUILD_ROOT}/ffmpeg-${FFMPEG_VERSION}"
tar -xJf "${SRC_DIR}/${FFMPEG_TARBALL}" -C "${BUILD_ROOT}"
pushd "${BUILD_ROOT}/ffmpeg-${FFMPEG_VERSION}" >/dev/null

./configure "${CONFIGURE_FLAGS[@]}"

# Hard post-configure guard on generated FFmpeg config files.
if grep -Eqi '(CONFIG_NONFREE=yes|CONFIG_LIBFDK_AAC=yes|CONFIG_OPENSSL=yes|CONFIG_LIBNPP=yes|CONFIG_CUDA_NVCC=yes|CONFIG_DECKLINK=yes|CONFIG_LIBNDI_NEWTEK=yes|CONFIG_HLS_DEMUXER=yes|CONFIG_DASH_DEMUXER=yes|CONFIG_CRYPTO_PROTOCOL=yes|CONFIG_NETWORK=yes)' ffbuild/config.mak; then
    echo "FATAL [ADR-013/ADR-020]: Forbidden nonfree or network component enabled in ffbuild/config.mak!" >&2
    exit 1
fi
for required_cfg in \
    '^CONFIG_GPL=yes$' \
    '^CONFIG_GPLV3=yes$' \
    '^CONFIG_W32THREADS=yes$' \
    '^CONFIG_LIBMP3LAME=yes$' \
    '^CONFIG_LIBOPUS=yes$' \
    '^CONFIG_FFMETADATA_DEMUXER=yes$' \
    '^CONFIG_OPUS_MUXER=yes$' \
    '^CONFIG_MOV_?TEXT_ENCODER=yes$' \
    '^CONFIG_TTML_DEMUXER=yes$'; do
    if ! grep -Eq "${required_cfg}" ffbuild/config.mak; then
        echo "FATAL [INV-FF01/INV-FF04]: Required component '${required_cfg}' is missing in ffbuild/config.mak!" >&2
        exit 1
    fi
done

make -j"${JOBS}"

"${CROSS_PREFIX}strip" --strip-all ffmpeg.exe

cp -f ffmpeg.exe "${OUTPUT_DIR}/ffmpeg.exe"
cp -f COPYING.GPLv3 "${OUTPUT_DIR}/COPYING.GPLv3"
popd >/dev/null

# Stage Complete Corresponding Source (CCS) tarballs alongside binaries (GPLv3 Section 6).
cp -f "${SRC_DIR}/${FFMPEG_TARBALL}" "${OUTPUT_DIR}/ccs/${FFMPEG_TARBALL}"
cp -f "${SRC_DIR}/${LAME_TARBALL}" "${OUTPUT_DIR}/ccs/${LAME_TARBALL}"
cp -f "${SRC_DIR}/${OPUS_TARBALL}" "${OUTPUT_DIR}/ccs/${OPUS_TARBALL}"

echo "[5/5] Verifying PE DLL imports, < 15 MiB ceiling, host-path purity, runtime compliance & SHA256SUMS..."
BIN_SIZE="$(wc -c < "${OUTPUT_DIR}/ffmpeg.exe" | tr -d '[:space:]')"
if [[ "${BIN_SIZE}" -le 0 || "${BIN_SIZE}" -ge "${MAX_BINARY_BYTES}" ]]; then
    echo "FATAL [INV-FF02]: ffmpeg.exe size (${BIN_SIZE} bytes) violates strict < ${MAX_BINARY_BYTES} bytes (15 MiB) ceiling." >&2
    exit 1
fi

assert_pe_dll_imports_clean "${OUTPUT_DIR}/ffmpeg.exe"

if grep -aFq "${BUILD_ROOT}" "${OUTPUT_DIR}/ffmpeg.exe"; then
    echo "FATAL [INV-FF03]: Absolute host BUILD_ROOT leaked into ${OUTPUT_DIR}/ffmpeg.exe." >&2
    exit 1
fi

if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* || "$(uname -s)" == CYGWIN* ]]; then
    BUILDCONF_OUTPUT="$("${OUTPUT_DIR}/ffmpeg.exe" -hide_banner -buildconf 2>&1)"
    LICENSE_OUTPUT="$("${OUTPUT_DIR}/ffmpeg.exe" -hide_banner -L 2>&1)"
    assert_gplv3_only_flags "${BUILDCONF_OUTPUT}"
    assert_gplv3_license_text "${LICENSE_OUTPUT}"
elif command -v wine >/dev/null 2>&1; then
    BUILDCONF_OUTPUT="$(wine "${OUTPUT_DIR}/ffmpeg.exe" -hide_banner -buildconf 2>&1)"
    LICENSE_OUTPUT="$(wine "${OUTPUT_DIR}/ffmpeg.exe" -hide_banner -L 2>&1)"
    assert_gplv3_only_flags "${BUILDCONF_OUTPUT}"
    assert_gplv3_license_text "${LICENSE_OUTPUT}"
elif [[ "${ALLOW_OFFLINE_STATIC_ONLY:-0}" == "1" ]]; then
    echo "WARNING [ALLOW_OFFLINE_STATIC_ONLY=1]: Skipping runtime -buildconf/-L check (NEVER permitted in CI)." >&2
else
    echo "FATAL [INV-FF01]: Neither native Windows nor wine is available to verify runtime ffmpeg.exe -buildconf and -L." >&2
    exit 1
fi

cat > "${OUTPUT_DIR}/BUILD-PROVENANCE.txt" <<EOF
artifact=ffmpeg.exe
license=${LICENSE_SPDX}
third_party_licenses=LAME-LGPL-2.0-or-later,Opus-BSD-3-Clause
target_triple=${TARGET_TRIPLE}
toolchain_mode=${TOOLCHAIN_MODE}
source_date_epoch=${SOURCE_DATE_EPOCH}
ffmpeg_version=${FFMPEG_VERSION}
ffmpeg_tarball_sha256=${FFMPEG_TARBALL_SHA256}
lame_version=${LAME_VERSION}
lame_tarball_sha256=${LAME_TARBALL_SHA256}
opus_version=${OPUS_VERSION}
opus_tarball_sha256=${OPUS_TARBALL_SHA256}
EOF

(
    cd "${OUTPUT_DIR}"
    sha256sum \
        ffmpeg.exe \
        COPYING.GPLv3 \
        COPYING.LAME-LGPLv2.1 \
        COPYING.OPUS-BSD3 \
        BUILD-PROVENANCE.txt \
        "ccs/${FFMPEG_TARBALL}" \
        "ccs/${LAME_TARBALL}" \
        "ccs/${OPUS_TARBALL}" \
        > SHA256SUMS
)

echo "SUCCESS: Built reproducible GPLv3-only ${OUTPUT_DIR}/ffmpeg.exe (${BIN_SIZE} bytes, ${TARGET_TRIPLE})"
cat "${OUTPUT_DIR}/SHA256SUMS"
