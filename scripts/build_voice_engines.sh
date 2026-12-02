#!/usr/bin/env bash
# Build whisper.cpp + llama.cpp into .cache/voice-engines (not git).
# Then configure PLNA with -DPLNA_WITH_VOICE_ENGINES=ON.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="${ROOT}/.cache"
SRC="${CACHE}/engine-src"
PREFIX="${CACHE}/voice-engines/install"
WHISPER_TAG="v1.9.6"
LLAMA_TAG="b12931"
JOBS="${JOBS:-$(nproc)}"

mkdir -p "${SRC}" "${PREFIX}"

clone() {
  local url="$1" dest="$2" tag="$3"
  if [[ -d "${dest}/.git" ]]; then
    echo "have $(basename "${dest}")"
    return 0
  fi
  GIT_HTTP_VERSION=HTTP/1.1 git clone --depth 1 --branch "${tag}" "${url}" "${dest}"
}

echo "== fetch whisper ${WHISPER_TAG} / llama ${LLAMA_TAG} =="
clone "https://github.com/ggml-org/whisper.cpp.git" "${SRC}/whisper.cpp" "${WHISPER_TAG}"
clone "https://github.com/ggml-org/llama.cpp.git" "${SRC}/llama.cpp" "${LLAMA_TAG}"

# This host may be AVX-only. GCC optimizes ggml's SIMD probe into a no-op, so
# the build otherwise emits AVX2/FMA and the brokers die with SIGILL.
GGML_EXTRA=()
if ! grep -m1 '^flags' /proc/cpuinfo | grep -qw avx2; then
  echo "CPU has no AVX2 — pinning ggml to AVX/SSE4.2"
  GGML_EXTRA+=(
    -DGGML_AVX=ON -DGGML_SSE42=ON
    -DGGML_AVX2=OFF -DGGML_AVX512=OFF -DGGML_FMA=OFF
    -DGGML_F16C=OFF -DGGML_BMI2=OFF
  )
  for simd in "${SRC}/whisper.cpp/ggml/src/ggml-cpu/cmake/FindSIMD.cmake" \
              "${SRC}/llama.cpp/ggml/src/ggml-cpu/cmake/FindSIMD.cmake"; do
    [[ -f "${simd}" ]] || continue
    sed -i 's/set(GGML_AVX2 ON)/set(GGML_AVX2 OFF)/' "${simd}"
    sed -i 's/set(GGML_AVX512 ON)/set(GGML_AVX512 OFF)/' "${simd}"
  done
fi

build_one() {
  local name="$1" src="$2"
  shift 2
  echo "== build ${name} =="
  rm -rf "${CACHE}/voice-engines/build-${name}"
  cmake -S "${src}" -B "${CACHE}/voice-engines/build-${name}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="${PREFIX}/${name}" \
    -DBUILD_SHARED_LIBS=OFF \
    -DGGML_NATIVE=OFF \
    "${GGML_EXTRA[@]}" \
    "$@"
  cmake --build "${CACHE}/voice-engines/build-${name}" --parallel "${JOBS}"
  cmake --install "${CACHE}/voice-engines/build-${name}"
}

build_one whisper "${SRC}/whisper.cpp" \
  -DWHISPER_BUILD_TESTS=OFF \
  -DWHISPER_BUILD_EXAMPLES=OFF \
  -DWHISPER_BUILD_SERVER=OFF \
  -DWHISPER_SDL2=OFF \
  -DWHISPER_CURL=OFF

build_one llama "${SRC}/llama.cpp" \
  -DLLAMA_BUILD_TESTS=OFF \
  -DLLAMA_BUILD_TOOLS=OFF \
  -DLLAMA_BUILD_EXAMPLES=OFF \
  -DLLAMA_BUILD_SERVER=OFF \
  -DLLAMA_BUILD_APP=OFF \
  -DLLAMA_BUILD_COMMON=OFF \
  -DLLAMA_OPENSSL=OFF \
  -DLLAMA_CURL=OFF

# Headers for Piper (espeak-ng + onnxruntime). Shared libs stay the system ones.
HOST="${CACHE}/voice-engines/host-dev"
if [[ ! -f "${HOST}/ort/usr/include/onnxruntime/onnxruntime_c_api.h" ]]; then
  echo "== extract espeak-ng / onnxruntime headers =="
  mkdir -p /tmp/plna-debs "${HOST}/lib"
  (cd /tmp/plna-debs && apt-get download libespeak-ng-dev libonnxruntime-dev)
  shopt -s nullglob
  for deb in /tmp/plna-debs/libespeak-ng-dev_*.deb; do dpkg-deb -x "$deb" "${HOST}/espeak"; done
  for deb in /tmp/plna-debs/libonnxruntime-dev_*.deb; do dpkg-deb -x "$deb" "${HOST}/ort"; done
  shopt -u nullglob
fi
mkdir -p "${HOST}/lib"
ln -sfn /usr/lib/x86_64-linux-gnu/libespeak-ng.so.1 "${HOST}/lib/libespeak-ng.so"
ort="$(ls -1 /usr/lib/x86_64-linux-gnu/libonnxruntime.so.* | grep -v '\.so\.1$' | head -1)"
if [[ -z "${ort}" ]]; then
  echo "libonnxruntime not found under /usr/lib" >&2
  exit 1
fi
ln -sfn "${ort}" "${HOST}/lib/libonnxruntime.so"

echo
echo "OK engines in ${PREFIX}"
echo "Next: cmake -S . -B build -DPLNA_WITH_VOICE_ENGINES=ON && cmake --build build"
