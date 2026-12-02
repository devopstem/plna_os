# ADR-010: Offline Voice AI (STT + LLM + TTS)

| Field | Value |
|-------|-------|
| **Status** | Accepted — **scaffold complete**; engines deferred |
| **Date** | 2026-12-01 |
| **Author** | Security by **devopstem** |
| **Depends on** | ADR-001, ADR-007, ADR-008, ADR-009 |

---

## Context

Retail / Game Club / smart-home kiosks need an offline “Daemon” assistant: speech → intent → brokers → spoken reply. Temptation: drop ChatGPT into each `.plna`, or let a model run `apt` / raw shell.

## Decision

### Pipeline (Zero Trust)

```text
Mic ──► audiod (PCM only) ──► voiced (wake + orchestrator)
                                  │
                                  ├─ STT  (whisper.cpp)   /plna/voice/asr/
                                  ├─ LLM  (llama.cpp)     /plna/voice/llm/   via aid
                                  └─ TTS  (piper)         /plna/voice/tts/
                                  │
                                  ▼
                         JSON intent + slots
                                  │
                    ipcd → gpiod / datad / netd / apps …
                                  │
                         reply text ──► audiod playback
```

| Component | Role | Apps see |
|-----------|------|----------|
| `audiod` | Capture/playback PCM; mic exclusive to platform voice path | tones / volume — **never** mic PCM |
| `aid` (`plna.service.aid/v1`) | Local GGUF LLM → **structured intent JSON only** | not for product apps directly |
| `voiced` | Wake, STT orchestration, intent bus, TTS request | intents + transcripts (`VOICE_LISTEN`) |

### Model layout (RO slot — not `/system/models` dump)

```
/plna/voice/
  asr/ggml-base.bin          # Whisper.cpp
  llm/*.gguf                 # e.g. Qwen2.5-1.5B-Instruct Q4_K_M
  tts/voices/*.onnx          # Piper
  tts/voices/*.onnx.json
  wake/                      # optional wake-word
  POLICY.json                # allowed intent prefixes
```

Fetch script: `scripts/fetch_offline_voice_models.sh` → copies into sysroot/cache. **Weights are not committed to git.**

Pinned operator set (x86_64 / aarch64-agnostic weights):

| Role | File | ~Size |
|------|------|-------|
| ASR | `ggml-base.bin` (Whisper base) | 142 MiB |
| LLM | `qwen2.5-1.5b-instruct-q4_k_m.gguf` | 1.1 GiB |
| TTS | `ru_RU-dmitri-medium.onnx` (+ `.json`) | 61 MiB |

### Rejected

- LLM free-form shell / `apt` / `os.apt_update` — PLNA has no on-device apt; actions = allowlisted `plna.intent.*` only.
- Apps bundling their own LLM with mic access.
- Cloud STT/LLM as the default path (optional later via `netd`, OEM policy).

### ARM

Engines (llama.cpp / whisper.cpp / piper) must build for `aarch64` and `x86_64`. Scaffold ships **rules + hops** until `PLNA_WITH_VOICE_ENGINES=ON` links real libs.

## Done (scaffold)

- Directory layout in `plna-init` + bootstrap; `POLICY.json`.
- `aid` + `voiced` + `audiod` IPC methods + capability map (`VOICE_LISTEN` / OEM `VOICE_RAW`).
- `voiced.utterance` → gateway hop to `aid.complete_intent` (local rules fallback if aid down).
- `voiced.speak` → gateway hop to `audiod.play_pcm` stub.
- Rule-based NLU (`plna.intent.*` only) when GGUF engine not linked.
- Model probe in `status` (`models.asr/llm/tts`).
- Operator fetch script + `.gitignore` for weights; bootstrap installs from `.cache/voice-models` when present.
- Unit test `test_voice_pipeline`.

## Engines (opt-in, not the CI default)

`PLNA_WITH_VOICE_ENGINES=OFF` by default so GitHub CI stays a userspace scaffold build.

```bash
./scripts/build_voice_engines.sh
cmake -S . -B build -DPLNA_WITH_VOICE_ENGINES=ON
cmake --build build
```

| Broker | Library | Role |
|--------|---------|------|
| `voiced` | whisper.cpp v1.9.6 | `pcm_path` float32 16 kHz → transcript |
| `aid` | llama.cpp b12931 | GGUF → JSON, then `IntentAllowed` rail (rules if JSON fails) |
| `voiced` | ONNX Runtime + espeak-ng | Piper → `data/system/last_tts.wav` |

Weights stay in `.cache` / `/plna/voice` and are not linked into apps.

## Still deferred

- Live mic capture (`audiod.capture_*` device read) and speaker playback (ALSA/PipeWire).
- Wake-word under `/plna/voice/wake/`.
- aarch64 engine build (same script; host libs differ).
