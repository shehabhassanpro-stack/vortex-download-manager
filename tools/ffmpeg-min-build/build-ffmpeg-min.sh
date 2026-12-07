#!/usr/bin/env bash
# Reproducible GPLv3-only minimal `ffmpeg-min` static builder for Vortex (`P2-T07`).
# Produces a ~12-15 MB Windows `ffmpeg.exe` for `-c copy` muxing & clean audio extraction.
# NEVER bundled in the base Vortex desktop installer; delivered on-demand via MediaToolchainManager.
#
# Usage:
#   ./build-ffmpeg-min.sh [mingw|msvc]
#
# Environment overrides:
#   BUILD_ROOT   Working directory (default: ./build)
#   OUTPUT_DIR   Artifact output directory (default: ./dist)
#   JOBS         Parallel make jobs (default: nproc)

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

export SOURCE_DATE_EPOCH
export ZERO_AR_DATE=1
export TZ=UTC
export LC_ALL=C

mkdir -p "${SRC_DIR}" "${PREFIX_DIR}" "${OUTPUT_DIR}"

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
    if [[ "${joined}" != *"--enable-gpl"* || "${joined}" != *"--enable-version3"* ]]; then
        echo "FATAL [ADR-013/ADR-020]: Missing mandatory --enable-gpl and --enable-version3 flags." >&2
        exit 1
    fi

    local forbidden_patterns=(
        "--enable-nonfree"
        "libfdk_aac"
        "fdk-aac"
        "libfdk-aac"
        "openssl"
    )
    local lowered
    lowered="$(printf '%s' "${joined}" | tr '[:upper:]' '[:lower:]')"
    for token in "${forbidden_patterns[@]}"; do
        if [[ "${lowered}" == *"${token}"* ]]; then
            echo "FATAL [ADR-013/ADR-020]: Forbidden nonfree/incompatible token detected: ${token}" >&2
            exit 1
        fi
    done
}

# BEGIN CONFIGURE_FLAGS
CONFIGURE_FLAGS=(
    --prefix="${PREFIX_DIR}"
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
    --enable-ffmpeg
    --enable-avcodec
    --enable-avformat
    --enable-avutil
    --enable-swresample
    --enable-avfilter
    --enable-demuxer=mov,matroska,mpegts,hls,dash,mp3,ogg,flac,aac,wav,srt,webvtt,ass
    --enable-muxer=mp4,mov,matroska,webm,mpegts,mp3,ogg,flac,adts,wav,srt,webvtt,ass
    --enable-parser=aac,aac_latm,flac,h264,hevc,mpegaudio,opus,vp8,vp9,av1
    --enable-bsf=aac_adtstoasc,h264_mp4toannexb,hevc_mp4toannexb,vp9_superframe
    --enable-protocol=file,pipe,crypto
    --enable-decoder=aac,mp3,mp3float,opus,libopus,flac,vorbis,pcm_s16le,pcm_f32le,srt,subrip,webvtt,ass
    --enable-encoder=aac,libmp3lame,libopus,flac,pcm_s16le,srt,subrip,webvtt,ass
    --enable-filter=aresample,anull,aformat,volume
    --enable-libmp3lame
    --enable-libopus
)
# END CONFIGURE_FLAGS

case "${TOOLCHAIN_MODE}" in
    mingw)
        CONFIGURE_FLAGS+=(
            --arch="${TARGET_ARCH}"
            --target-os=mingw32
            --cross-prefix="${CROSS_PREFIX}"
            --pkg-config=pkg-config
            --pkg-config-flags="--static"
            --extra-cflags="-I${PREFIX_DIR}/include -O2 -ffunction-sections -fdata-sections -ffile-prefix-map=${BUILD_ROOT}=/build"
            --extra-ldflags="-L${PREFIX_DIR}/lib -static -static-libgcc -static-libstdc++ -Wl,--gc-sections"
        )
        ;;
    msvc)
        CONFIGURE_FLAGS+=(
            --arch="${TARGET_ARCH}"
            --target-os=win64
            --toolchain=msvc
            --pkg-config=pkg-config
            --pkg-config-flags="--static"
            --extra-cflags="-I${PREFIX_DIR}/include"
            --extra-ldflags="-LIBPATH:${PREFIX_DIR}/lib"
        )
        ;;
    *)
        echo "FATAL: Unsupported toolchain mode '${TOOLCHAIN_MODE}' (use 'mingw' or 'msvc')" >&2
        exit 1
        ;;
esac

# Hard pre-configure legal compliance guard (ADR-013 / ADR-020).
assert_gplv3_only_flags "${CONFIGURE_FLAGS[*]}"

echo "[1/5] Fetching and verifying pinned GPLv3-compatible upstream tarballs..."
fetch_and_verify "${LAME_URL}" "${SRC_DIR}/${LAME_TARBALL}" "${LAME_TARBALL_SHA256}"
fetch_and_verify "${OPUS_URL}" "${SRC_DIR}/${OPUS_TARBALL}" "${OPUS_TARBALL_SHA256}"
fetch_and_verify "${FFMPEG_URL}" "${SRC_DIR}/${FFMPEG_TARBALL}" "${FFMPEG_TARBALL_SHA256}"

export PKG_CONFIG_PATH="${PREFIX_DIR}/lib/pkgconfig"

echo "[2/5] Building static libmp3lame (${LAME_VERSION})..."
rm -rf "${BUILD_ROOT}/lame-${LAME_VERSION}"
tar -xzf "${SRC_DIR}/${LAME_TARBALL}" -C "${BUILD_ROOT}"
pushd "${BUILD_ROOT}/lame-${LAME_VERSION}" >/dev/null
if [[ "${TOOLCHAIN_MODE}" == "mingw" ]]; then
    ./configure \
        --host="${CROSS_PREFIX%-}" \
        --prefix="${PREFIX_DIR}" \
        --enable-static \
        --disable-shared \
        --disable-frontend \
        --disable-gtktest \
        CFLAGS="-O2 -ffile-prefix-map=${BUILD_ROOT}=/build"
else
    ./configure \
        --prefix="${PREFIX_DIR}" \
        --enable-static \
        --disable-shared \
        --disable-frontend \
        --disable-gtktest
fi
make -j"${JOBS}"
make install
popd >/dev/null

echo "[3/5] Building static libopus (${OPUS_VERSION})..."
rm -rf "${BUILD_ROOT}/opus-${OPUS_VERSION}"
tar -xzf "${SRC_DIR}/${OPUS_TARBALL}" -C "${BUILD_ROOT}"
pushd "${BUILD_ROOT}/opus-${OPUS_VERSION}" >/dev/null
if [[ "${TOOLCHAIN_MODE}" == "mingw" ]]; then
    ./configure \
        --host="${CROSS_PREFIX%-}" \
        --prefix="${PREFIX_DIR}" \
        --enable-static \
        --disable-shared \
        --disable-doc \
        --disable-extra-programs \
        CFLAGS="-O2 -ffile-prefix-map=${BUILD_ROOT}=/build"
else
    ./configure \
        --prefix="${PREFIX_DIR}" \
        --enable-static \
        --disable-shared \
        --disable-doc \
        --disable-extra-programs
fi
make -j"${JOBS}"
make install
popd >/dev/null

echo "[4/5] Configuring and building minimal GPLv3-only ffmpeg (${FFMPEG_VERSION})..."
rm -rf "${BUILD_ROOT}/ffmpeg-${FFMPEG_VERSION}"
tar -xJf "${SRC_DIR}/${FFMPEG_TARBALL}" -C "${BUILD_ROOT}"
pushd "${BUILD_ROOT}/ffmpeg-${FFMPEG_VERSION}" >/dev/null

./configure "${CONFIGURE_FLAGS[@]}"

# Hard post-configure guard on generated FFmpeg config files.
if grep -Eqi '(CONFIG_NONFREE=yes|CONFIG_LIBFDK_AAC=yes|CONFIG_OPENSSL=yes)' ffbuild/config.mak; then
    echo "FATAL [ADR-013/ADR-020]: Forbidden component enabled in ffbuild/config.mak!" >&2
    exit 1
fi
if ! grep -Eq '^CONFIG_GPL=yes$' ffbuild/config.mak || ! grep -Eq '^CONFIG_GPLV3=yes$' ffbuild/config.mak; then
    echo "FATAL [ADR-013/ADR-020]: CONFIG_GPL=yes and CONFIG_GPLV3=yes must be active!" >&2
    exit 1
fi

make -j"${JOBS}"

if [[ "${TOOLCHAIN_MODE}" == "mingw" ]]; then
    "${CROSS_PREFIX}strip" --strip-all ffmpeg.exe
fi

cp -f ffmpeg.exe "${OUTPUT_DIR}/ffmpeg.exe"
cp -f COPYING.GPLv3 "${OUTPUT_DIR}/COPYING.GPLv3"
popd >/dev/null

echo "[5/5] Verifying built binary compliance & emitting SHA256SUMS..."
if command -v wine >/dev/null 2>&1; then
    BUILDCONF_OUTPUT="$(wine "${OUTPUT_DIR}/ffmpeg.exe" -hide_banner -buildconf 2>&1 || true)"
    assert_gplv3_only_flags "${BUILDCONF_OUTPUT}"
elif [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* || "$(uname -s)" == CYGWIN* ]]; then
    BUILDCONF_OUTPUT="$("${OUTPUT_DIR}/ffmpeg.exe" -hide_banner -buildconf 2>&1)"
    assert_gplv3_only_flags "${BUILDCONF_OUTPUT}"
fi

(
    cd "${OUTPUT_DIR}"
    sha256sum ffmpeg.exe > SHA256SUMS
)

cat > "${OUTPUT_DIR}/BUILD-PROVENANCE.txt" <<EOF
artifact=ffmpeg.exe
license=${LICENSE_SPDX}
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

echo "SUCCESS: Built GPLv3-only ${OUTPUT_DIR}/ffmpeg.exe"
cat "${OUTPUT_DIR}/SHA256SUMS"
