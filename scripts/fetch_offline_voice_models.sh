#!/usr/bin/env bash
# Fetch offline STT/LLM/TTS weights into a sysroot (ADR-010).
# Weights stay out of git (.cache/voice-models + gitignore).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:-${ROOT}/sysroot}"
VOICE="${DEST}/plna/voice"
CACHE="${ROOT}/.cache/voice-models"
DOWNLOAD="${DOWNLOAD:-1}"

mkdir -p "${CACHE}" \
  "${VOICE}/asr" "${VOICE}/llm" "${VOICE}/tts/voices" "${VOICE}/wake"

cp -f "${ROOT}/system/policy/voice.offline.default.json" \
  "${VOICE}/POLICY.json"

# Official / pinned sources (x86_64 + aarch64 weights are architecture-agnostic).
LLM_URL="https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
LLM_NAME="qwen2.5-1.5b-instruct-q4_k_m.gguf"
ASR_URL="https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.bin"
ASR_NAME="ggml-base.bin"
TTS_ONNX_URL="https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0/ru/ru_RU/dmitri/medium/ru_RU-dmitri-medium.onnx"
TTS_JSON_URL="https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0/ru/ru_RU/dmitri/medium/ru_RU-dmitri-medium.onnx.json"
TTS_ONNX_NAME="ru_RU-dmitri-medium.onnx"
TTS_JSON_NAME="ru_RU-dmitri-medium.onnx.json"

fetch() {
  local url="$1" out="$2"
  if [[ -f "$out" && -s "$out" ]]; then
    echo "cached $(basename "$out") ($(du -h "$out" | awk '{print $1}'))"
    return 0
  fi
  echo "GET $url"
  curl -fL --retry 3 --retry-delay 2 -o "${out}.partial" "$url"
  mv "${out}.partial" "$out"
  echo "OK $(basename "$out") ($(du -h "$out" | awk '{print $1}'))"
}

if [[ "$DOWNLOAD" == "1" ]]; then
  echo "Downloading into ${CACHE} …"
  fetch "$ASR_URL" "${CACHE}/${ASR_NAME}"
  fetch "$TTS_ONNX_URL" "${CACHE}/${TTS_ONNX_NAME}"
  fetch "$TTS_JSON_URL" "${CACHE}/${TTS_JSON_NAME}"
  fetch "$LLM_URL" "${CACHE}/${LLM_NAME}"
fi

echo
echo "Installing into ${VOICE}"
installed=0
if [[ -f "${CACHE}/${ASR_NAME}" ]]; then
  cp -f "${CACHE}/${ASR_NAME}" "${VOICE}/asr/ggml-base.bin"
  echo "OK asr ← ggml-base.bin"
  installed=1
fi
if [[ -f "${CACHE}/${LLM_NAME}" ]]; then
  cp -f "${CACHE}/${LLM_NAME}" "${VOICE}/llm/${LLM_NAME}"
  echo "OK llm ← ${LLM_NAME}"
  installed=1
fi
if [[ -f "${CACHE}/${TTS_ONNX_NAME}" ]]; then
  cp -f "${CACHE}/${TTS_ONNX_NAME}" "${VOICE}/tts/voices/${TTS_ONNX_NAME}"
  echo "OK tts ← ${TTS_ONNX_NAME}"
  installed=1
fi
if [[ -f "${CACHE}/${TTS_JSON_NAME}" ]]; then
  # Prefer NAME.onnx.json next to onnx (Piper convention).
  cp -f "${CACHE}/${TTS_JSON_NAME}" \
    "${VOICE}/tts/voices/${TTS_ONNX_NAME}.json"
  echo "OK tts ← ${TTS_ONNX_NAME}.json"
fi

# Also pick up any extra gguf/onnx already in cache.
shopt -s nullglob
for f in "${CACHE}"/*.gguf; do
  base="$(basename "$f")"
  [[ "$base" == "$LLM_NAME" ]] && continue
  cp -f "$f" "${VOICE}/llm/"
  echo "OK llm ← $base"
  installed=1
done
shopt -u nullglob

if [[ "$installed" -eq 0 ]]; then
  echo "No weights found. Re-run with network: DOWNLOAD=1 $0 ${DEST}"
  exit 1
fi

echo
echo "Layout:"
find "${VOICE}" -type f | sort
echo
echo "Probe: aid/voiced status → models.asr/llm/tts"
