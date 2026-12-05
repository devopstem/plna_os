#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${ROOT}/build"
SYSROOT="${ROOT}/sysroot"
KEYS="${ROOT}/keys/dev"
PKG="${ROOT}/build/packages/hello.plna"
PIDS=()
# Scaffold demo: allow default IPC secret (production must set PLNA_IPC_SECRET).
export PLNA_DEMO="${PLNA_DEMO:-1}"

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill -TERM "${pid}" 2>/dev/null || true
  done
  sleep 0.2
  for pid in "${PIDS[@]:-}"; do
    kill -KILL "${pid}" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT

cmake -S "${ROOT}" -B "${BUILD}" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build "${BUILD}"
ctest --test-dir "${BUILD}" --output-on-failure

"${BUILD}/system/plna-init/plna-init" --root "${SYSROOT}"
mkdir -p "${SYSROOT}/plna/themes" "${SYSROOT}/data/system"
cp "${ROOT}/system/themes/glass_neon.json" "${SYSROOT}/plna/themes/"
cp "${ROOT}/system/themes/graphite.json" "${SYSROOT}/plna/themes/"
# Demo default remains terminal/kiosk unless PLNA_BOARD_PROFILE=site.hub.
cp "${ROOT}/system/policy/kiosk.retail.merchandiser.json" \
  "${SYSROOT}/data/system/kiosk.json"
cp "${ROOT}/system/policy/wifi.trusted.default.json" \
  "${SYSROOT}/data/system/wifi_profiles.json"
cp "${ROOT}/system/policy/gpio.club.default.json" \
  "${SYSROOT}/data/system/gpio_pins.json"

mkdir -p "${KEYS}"
"${BUILD}/tools/mkplna/mkplna" gen-keys --out "${KEYS}"
cp "${KEYS}/publisher.pub" "${SYSROOT}/plna/keys/publishers/plna-store.pub"
mkdir -p "${SYSROOT}/plna/voice/asr" "${SYSROOT}/plna/voice/llm" \
  "${SYSROOT}/plna/voice/tts/voices" "${SYSROOT}/plna/voice/wake"
cp "${ROOT}/system/policy/voice.offline.default.json" \
  "${SYSROOT}/plna/voice/POLICY.json"
# Install offline weights from local cache if present (never download in CI).
if [[ -d "${ROOT}/.cache/voice-models" ]]; then
  DOWNLOAD=0 "${ROOT}/scripts/fetch_offline_voice_models.sh" "${SYSROOT}" || true
fi

# Refresh ADR-009 RO attest after themes/keys land (init wrote an empty digest).
"${BUILD}/system/securityd/securityd" write-ro-manifest --root "${SYSROOT}"

rm -rf "${PKG}"
"${BUILD}/tools/mkplna/mkplna" build \
  --content "${ROOT}/examples/hello/content" \
  --manifest "${ROOT}/examples/hello/manifest.json.in" \
  --privkey "${KEYS}/publisher.priv" \
  --out "${PKG}"

# Confirm real squashfs magic
file "${PKG}/content.sqfs" || true

"${BUILD}/system/packaged/packaged" verify "${PKG}" --pubkey "${KEYS}/publisher.pub"
"${BUILD}/system/packaged/packaged" install "${PKG}" --pubkey "${KEYS}/publisher.pub" --root "${SYSROOT}"
"${BUILD}/system/packaged/packaged" list --root "${SYSROOT}"
"${BUILD}/system/packaged/packaged" inspect com.plna.demo.hello --root "${SYSROOT}" | head -20

"${BUILD}/system/datad/datad" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/notifd/notifd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/netd/netd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/camerad/camerad" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/voiced/voiced" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/aid/aid" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/bled/bled" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/mqttd/mqttd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/gpiod/gpiod" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/usbd/usbd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/powerd/powerd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/locd/locd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/audiod/audiod" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/inputd/inputd" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/updated/updated" serve --root "${SYSROOT}" &
PIDS+=($!)
"${BUILD}/system/ipcd/ipcd" serve --root "${SYSROOT}" &
PIDS+=($!)
sleep 0.3

# v0.15: first product .plna + optional glass UI smoke.
# Binary name stays `planogram` (staged by apps/retail_planogram/stage_content.sh).
PLANOGRAM_SRC="${ROOT}/apps/retail_planogram"
PLANOGRAM_BIN="${BUILD}/apps/retail_planogram/planogram"
PLANOGRAM_PKG="${BUILD}/packages/planogram.plna"
PLANOGRAM_ID="com.plna.retail.planogram"
PLANOGRAM_TOKEN=""
if [[ -d "${PLANOGRAM_SRC}" && -x "${PLANOGRAM_BIN}" && -f "${PLANOGRAM_SRC}/manifest.json.in" ]]; then
  echo
  echo "== retail planogram .plna (first product app) =="
  if [[ -x "${PLANOGRAM_SRC}/stage_content.sh" ]]; then
    BUILD_DIR="${BUILD}" "${PLANOGRAM_SRC}/stage_content.sh"
  fi
  if [[ -x "${PLANOGRAM_SRC}/content/app/bin/planogram" ]]; then
    rm -rf "${PLANOGRAM_PKG}"
    "${BUILD}/tools/mkplna/mkplna" build \
      --content "${PLANOGRAM_SRC}/content" \
      --manifest "${PLANOGRAM_SRC}/manifest.json.in" \
      --privkey "${KEYS}/publisher.priv" \
      --out "${PLANOGRAM_PKG}"
    "${BUILD}/system/packaged/packaged" verify "${PLANOGRAM_PKG}" \
      --pubkey "${KEYS}/publisher.pub"
    "${BUILD}/system/packaged/packaged" install "${PLANOGRAM_PKG}" \
      --pubkey "${KEYS}/publisher.pub" --root "${SYSROOT}"
    "${BUILD}/system/packaged/packaged" list --root "${SYSROOT}"
    PLANOGRAM_TOKEN="$("${BUILD}/system/securityd/securityd" mint \
      --root "${SYSROOT}" \
      --package "${PLANOGRAM_ID}" \
      --ttl 600)"
    echo "planogram token minted from manifest.permissions (${#PLANOGRAM_TOKEN} chars)"
  else
    echo "planogram content not staged — skip .plna"
  fi
else
  echo
  echo "== retail planogram skipped (apps/retail_planogram or binary not present) =="
fi

TOKEN="$("${BUILD}/system/securityd/securityd" mint \
  --package com.plna.demo.hello \
  --perm plna.permission.NOTIFY \
  --perm plna.permission.DATA_READ \
  --perm plna.permission.DATA_WRITE \
  --perm plna.permission.NETWORK \
  --perm plna.permission.CAMERA \
  --perm plna.permission.VOICE_LISTEN \
  --perm plna.permission.BLUETOOTH_SCAN \
  --perm plna.permission.IOT_MQTT \
  --perm plna.permission.USB_PERIPHERAL \
  --perm plna.permission.POWER_READ \
  --perm plna.permission.POWER_HINT \
  --perm plna.permission.LOCATION \
  --perm plna.permission.AUDIO_PLAY \
  --ttl 600)"

SEAL_OUT="${SYSROOT}/run/plna-ipc/cap-hello.token"
"${BUILD}/system/securityd/securityd" mint-seal \
  --package com.plna.demo.hello \
  --perm plna.permission.NOTIFY \
  --out "${SEAL_OUT}"
"${BUILD}/system/securityd/securityd" check-seal \
  --file "${SEAL_OUT}" \
  --perm plna.permission.NOTIFY

echo
echo "== hard core selfcheck =="
"${BUILD}/system/securityd/securityd" selfcheck --root "${SYSROOT}" --require-assets

echo
echo "== TPM seal stub =="
"${BUILD}/system/securityd/securityd" tpm-status --root "${SYSROOT}"
"${BUILD}/system/securityd/securityd" tpm-seal --root "${SYSROOT}" \
  --name store-key --data "plna-secret-demo"
UNSEALED="$("${BUILD}/system/securityd/securityd" tpm-unseal --root "${SYSROOT}" \
  --name store-key)"
if [[ "${UNSEALED}" != "plna-secret-demo" ]]; then
  echo "ERROR: tpm unseal mismatch: ${UNSEALED}" >&2; exit 1
fi
echo "tpm seal/unseal OK"

echo
echo "== OEM-restricted mint deny =="
if "${BUILD}/system/securityd/securityd" mint \
  --package com.plna.demo.hello \
  --perm plna.permission.VOICE_RAW \
  --ttl 60; then
  echo "ERROR: expected OEM deny" >&2; exit 1
else
  echo "OEM VOICE_RAW deny as expected"
fi

echo
echo "== plna-shell TTY HUD =="
"${BUILD}/system/plna-shell/plna-shell" --tty --root "${SYSROOT}"

echo
echo "== plna-shell nested compositor + hello_gui (3s) =="
if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
  rm -f "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/plna-0"
  timeout 3s "${BUILD}/system/plna-shell/plna-shell" --wayland --root "${SYSROOT}" \
    --launch "${BUILD}/examples/hello_gui/hello_gui" \
    && true || true
  echo "nested wayland smoke done"
else
  echo "WAYLAND_DISPLAY not set — skip"
fi

echo
echo "== hello_sdk (libplna-sdk) =="
"${BUILD}/examples/hello_sdk/hello_sdk" --root "${SYSROOT}" --token "${TOKEN}"

echo
echo "== notifd via ipcd =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.notifd/v1 \
  --method post \
  --need-perm plna.permission.NOTIFY \
  --body '{"title":"PLNA","body":"Hello from Zero Trust IPC"}'

echo
echo "== datad roundtrip =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.datad/v1 \
  --method ensure_schema \
  --need-perm plna.permission.DATA_WRITE \
  --body '{"sql":"CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, title TEXT NOT NULL)"}'
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.datad/v1 \
  --method exec \
  --need-perm plna.permission.DATA_WRITE \
  --body '{"sql":"INSERT INTO notes(title) VALUES(:title)","params":{"title":"first note"}}'
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.datad/v1 \
  --method query \
  --need-perm plna.permission.DATA_READ \
  --body '{"sql":"SELECT id, title FROM notes ORDER BY id"}'

echo
echo "== netd resolve + http_get =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.netd/v1 \
  --method resolve \
  --need-perm plna.permission.NETWORK \
  --body '{"host":"example.com"}'
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.netd/v1 \
  --method http_get \
  --need-perm plna.permission.NETWORK \
  --body '{"host":"example.com","path":"/","max_bytes":2048}' | head -c 400
echo

echo
echo "== camerad still capture =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.camerad/v1 \
  --method list_devices \
  --need-perm plna.permission.CAMERA
STILL_OUT="${SYSROOT}/data/cache/camerad-still.png"
mkdir -p "$(dirname "${STILL_OUT}")"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.camerad/v1 \
  --method capture_still \
  --need-perm plna.permission.CAMERA \
  --body '{"width":320,"height":240}' \
  | python3 -c "
import json,sys,base64,pathlib
j=json.load(sys.stdin)
b=base64.b64decode(j['png_b64'])
path=pathlib.Path('${STILL_OUT}')
path.write_bytes(b)
print(f\"still bytes={j['bytes']} source={j['source']} -> {path}\")
"

echo
echo "== voiced / aid offline pipeline (ADR-010) =="
mkdir -p "${SYSROOT}/data/system"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.voiced/v1 \
  --method status \
  --need-perm plna.permission.VOICE_LISTEN \
  > "${SYSROOT}/data/system/voice_status.json"
cat "${SYSROOT}/data/system/voice_status.json"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.aid/v1 \
  --method status \
  --need-perm plna.permission.VOICE_LISTEN \
  > "${SYSROOT}/data/system/aid_status.json"
cat "${SYSROOT}/data/system/aid_status.json"
python3 -c "
import json, pathlib
cache = pathlib.Path('${ROOT}') / '.cache' / 'voice-models'
vs = json.loads(pathlib.Path('${SYSROOT}/data/system/voice_status.json').read_text())
aid = json.loads(pathlib.Path('${SYSROOT}/data/system/aid_status.json').read_text())
models = vs.get('models', {})
print('voiced models:', models.get('detail'))
print('aid engine:', aid.get('engine'))
have = (
    cache.is_dir()
    and (cache / 'ggml-base.bin').is_file()
    and any(cache.glob('*.gguf'))
    and any(cache.glob('*.onnx'))
)
if have:
    assert models.get('asr') and models.get('llm') and models.get('tts'), models
    assert aid.get('models', {}).get('llm') is True
    print('OK: offline weights probed asr/llm/tts=yes')
else:
    print('NOTE: no .cache/voice-models — scaffold rules-fallback only')
"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.voiced/v1 \
  --method utterance \
  --need-perm plna.permission.VOICE_LISTEN \
  --body '{"transcript":"открой планограмму"}' \
  > "${SYSROOT}/data/system/voice_utter.json"
cat "${SYSROOT}/data/system/voice_utter.json"
python3 -c "
import json, pathlib
j = json.loads(pathlib.Path('${SYSROOT}/data/system/voice_utter.json').read_text())
assert j.get('intent') == 'plna.intent.planogram.open', j
assert j.get('via') in ('aid', 'rules-local-fallback'), j
print('OK: utterance via', j.get('via'), '→', j.get('intent'))
"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.aid/v1 \
  --method complete_intent \
  --need-perm plna.permission.VOICE_LISTEN \
  --body '{"transcript":"включи свет"}'
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.voiced/v1 \
  --method push_intent \
  --need-perm plna.permission.VOICE_LISTEN \
  --body '{"transcript":"open planogram aisle three","intent":"plna.intent.planogram.open","slots":{"aisle":3}}'
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.voiced/v1 \
  --method speak \
  --need-perm plna.permission.VOICE_LISTEN \
  --body '{"text":"Планограмма открыта"}' \
  > "${SYSROOT}/data/system/voice_speak.json"
cat "${SYSROOT}/data/system/voice_speak.json"
python3 -c "
import json, pathlib
j = json.loads(pathlib.Path('${SYSROOT}/data/system/voice_speak.json').read_text())
assert j.get('accepted') is True, j
assert j.get('audiod_queued') is True, j
print('OK: speak queued to audiod')
"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.voiced/v1 \
  --method last_intent \
  --need-perm plna.permission.VOICE_LISTEN

echo
echo "== netd wifi trusted profiles stub =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.netd/v1 \
  --method wifi_list_trusted \
  --need-perm plna.permission.NETWORK
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.netd/v1 \
  --method wifi_connect_trusted \
  --need-perm plna.permission.NETWORK \
  --body '{"ssid":"PLNA-Store"}'
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.netd/v1 \
  --method wifi_failover \
  --need-perm plna.permission.NETWORK

echo
echo "== bled indoor nearest (Planogram) =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.bled/v1 \
  --method scan_start \
  --need-perm plna.permission.BLUETOOTH_SCAN
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.bled/v1 \
  --method nearest \
  --need-perm plna.permission.BLUETOOTH_SCAN

echo
echo "== mqttd ESP32 topic publish =="
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.mqttd/v1 \
  --method publish \
  --need-perm plna.permission.IOT_MQTT \
  --body '{"topic":"plna/club/lights/room1/set","payload":{"on":true,"bri":70}}'
if "${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.mqttd/v1 \
  --method publish \
  --need-perm plna.permission.IOT_MQTT \
  --body '{"topic":"evil/raw/#","payload":{"x":1}}'; then
  echo "ERROR: expected topic deny" >&2; exit 1
else
  echo "mqtt topic deny as expected"
fi
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${TOKEN}" \
  --service plna.service.mqttd/v1 \
  --method simulate_telemetry \
  --need-perm plna.permission.IOT_MQTT \
  --body '{"topic":"plna/club/lights/room1/state","payload":{"on":true}}'

echo
echo "== HAL probe (sysfs / v4l2 / bt / audio) =="
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.powerd/v1 --method battery \
  --need-perm plna.permission.POWER_READ
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.netd/v1 --method ifaces \
  --need-perm plna.permission.NETWORK
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.camerad/v1 --method status \
  --need-perm plna.permission.CAMERA | head -c 500
echo
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.bled/v1 --method status \
  --need-perm plna.permission.BLUETOOTH_SCAN | head -c 400
echo
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.audiod/v1 --method status \
  --need-perm plna.permission.AUDIO_PLAY | head -c 400
echo
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.mqttd/v1 --method status \
  --need-perm plna.permission.IOT_MQTT | head -c 400
echo

echo
echo "== core brokers usbd/powerd/locd/audiod/inputd/updated =="
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.usbd/v1 --method read_scale \
  --need-perm plna.permission.USB_PERIPHERAL --body '{"id":"scale-0"}'
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.powerd/v1 --method set_saver \
  --need-perm plna.permission.POWER_HINT --body '{"enabled":true}'
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.locd/v1 --method fix \
  --need-perm plna.permission.LOCATION
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.audiod/v1 --method play_tone \
  --need-perm plna.permission.AUDIO_PLAY --body '{"hz":880}'
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${TOKEN}" \
  --service plna.service.inputd/v1 --method get_calib \
  --need-perm plna.permission.DATA_READ
UPD_TOKEN="$("${BUILD}/system/securityd/securityd" mint \
  --package com.plna.system.updater --perm plna.permission.SYSTEM_UPDATE \
  --oem-allow --ttl 120)"
"${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${UPD_TOKEN}" \
  --service plna.service.updated/v1 --method status \
  --need-perm plna.permission.SYSTEM_UPDATE

echo
echo "== gpiod OEM relay (Game Club) =="
GPIO_TOKEN="$("${BUILD}/system/securityd/securityd" mint \
  --package com.plna.club.controller \
  --perm plna.permission.GPIO_CONTROL \
  --oem-allow --ttl 120)"
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${GPIO_TOKEN}" \
  --service plna.service.gpiod/v1 \
  --method list_pins \
  --need-perm plna.permission.GPIO_CONTROL
"${BUILD}/tools/plna-call/plna-call" \
  --root "${SYSROOT}" \
  --token "${GPIO_TOKEN}" \
  --service plna.service.gpiod/v1 \
  --method set_pin \
  --need-perm plna.permission.GPIO_CONTROL \
  --body '{"number":17,"value":true}'
if "${BUILD}/system/securityd/securityd" mint \
  --package com.plna.demo.hello \
  --perm plna.permission.GPIO_CONTROL \
  --ttl 60; then
  echo "ERROR: expected GPIO OEM deny" >&2; exit 1
else
  echo "GPIO without --oem-allow denied as expected"
fi

echo
echo "== deny NETWORK without permission =="
BAD="$("${BUILD}/system/securityd/securityd" mint --package com.plna.demo.hello --perm plna.permission.NOTIFY --ttl 60)"
if "${BUILD}/tools/plna-call/plna-call" --root "${SYSROOT}" --token "${BAD}" \
  --service plna.service.netd/v1 --method resolve --need-perm plna.permission.NETWORK \
  --body '{"host":"example.com"}'; then
  echo "ERROR: expected deny" >&2; exit 1
else
  echo "denied as expected"
fi

echo
echo "== namespaces + landlock + squashfuse spawn + CAP_TOKEN =="
"${BUILD}/system/plna-spawn/plna-spawn" --check-landlock || true
# Host exec override is gated; enable only for this scaffold smoke.
PLNA_ALLOW_SPAWN_OVERRIDE=1 \
"${BUILD}/system/plna-spawn/plna-spawn" \
  --root "${SYSROOT}" \
  --package com.plna.demo.hello \
  --squashfuse "${ROOT}/third_party/host-sdk/bin/squashfuse" \
  -- /usr/bin/env bash -c 'test -n "$PLNA_CAP_TOKEN" && echo "PLNA_CAP_TOKEN set (${#PLNA_CAP_TOKEN} chars)" && echo "spawned under PLNA sandbox"'

if [[ -n "${PLANOGRAM_TOKEN}" ]]; then
  echo
  echo "== planogram spawn with PLNA_CAP_TOKEN (headless) =="
  # --headless / PLNA_HEADLESS keep this path non-blocking if the app grows a UI.
  # Current binaries ignore unknown flags; spawn appends extra argv after --.
  set +e
  PLNA_HEADLESS=1 \
  "${BUILD}/system/plna-spawn/plna-spawn" \
    --root "${SYSROOT}" \
    --package "${PLANOGRAM_ID}" \
    --squashfuse "${ROOT}/third_party/host-sdk/bin/squashfuse" \
    -- --headless
  spawn_rc=$?
  set -e
  if [[ ${spawn_rc} -eq 0 ]]; then
    echo "planogram plna-spawn OK"
  else
    echo "plna-spawn planogram exit ${spawn_rc} — direct --headless smoke with PLNA_CAP_TOKEN"
    PLNA_HEADLESS=1 PLNA_CAP_TOKEN="${PLANOGRAM_TOKEN}" \
      "${PLANOGRAM_BIN}" --root "${SYSROOT}" --token "${PLANOGRAM_TOKEN}" --headless
  fi
fi

echo
echo "== planogram glass UI nested compositor (5s) =="
if [[ -z "${WAYLAND_DISPLAY:-}" ]]; then
  echo "WAYLAND_DISPLAY not set — skip planogram glass UI smoke (headless path still valid)"
elif [[ -z "${PLANOGRAM_TOKEN}" || ! -x "${PLANOGRAM_BIN}" ]]; then
  echo "planogram binary/token not ready — skip UI smoke"
else
  # plna-shell --launch execs a single path (no extra argv). Wrap so --root /
  # --token / --ui-smoke reach planogram; token is JSON so printf %q is required.
  # PLNA_CAP_TOKEN + PLNA_UI_SMOKE_SEC are inherited by the child as well.
  ui_wrap="${BUILD}/planogram_ui_smoke_launch"
  {
    printf '%s\n' '#!/usr/bin/env bash'
    printf 'exec %q --root %q --token %q --ui-smoke "$@"\n' \
      "${PLANOGRAM_BIN}" "${SYSROOT}" "${PLANOGRAM_TOKEN}"
  } > "${ui_wrap}"
  chmod +x "${ui_wrap}"
  rm -f "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/plna-0"
  PLNA_CAP_TOKEN="${PLANOGRAM_TOKEN}" \
  PLNA_UI_SMOKE_SEC=4 \
    timeout 5s "${BUILD}/system/plna-shell/plna-shell" --wayland --root "${SYSROOT}" \
      --launch "${ui_wrap}" \
    && true || true
  echo "planogram nested wayland smoke done"
fi

echo
echo "PLNA OS demo OK (v0.15: planogram glass UI)"
echo "  sysroot: ${SYSROOT}"
echo "  ui: planogram Wayland/Cairo via plna-shell (skipped without WAYLAND_DISPLAY)"
echo "  sdk: libs/plna_sdk ABI 1.0 (unchanged)"
echo "  spawn: PLNA_CAP_TOKEN from installed manifest.permissions (--headless)"
echo "  product: ${PLANOGRAM_ID} .plna (if apps/retail_planogram present)"
echo "  hal: libs/plna_hal (battery/net/usb/input/sound/bt/gpio/v4l2 probe)"
echo "  brokers: all L3 online; real nodes when present, stub otherwise"
