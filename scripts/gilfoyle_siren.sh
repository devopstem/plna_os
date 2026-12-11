#!/usr/bin/env bash
# PLNA OS — optional "Gilfoyle shame siren" (Silicon Valley homage).
# Security by devopstem.
#
# DEFAULT: OFF. Does nothing unless you opt in. CI never plays audio.
#
# Enable for yourself (put in ~/.zshrc if you want it always on locally):
#   export PLNA_GILFOYLE_SIREN=1
# Optional custom track:
#   export PLNA_GILFOYLE_SIREN_FILE="$HOME/Music/gilfoyle.ogg"
#
# Usage:
#   bash scripts/gilfoyle_siren.sh              # play once (if enabled)
#   bash scripts/gilfoyle_siren.sh --wrap -- cmake --build build
#   bash scripts/gilfoyle_siren.sh --wrap -- bash scripts/ci_style.sh
#
# Wrap mode: run the command after `--`; on non-zero exit, fire the siren
# (still only if PLNA_GILFOYLE_SIREN=1). Exit status of the command is preserved.
set -euo pipefail

siren_wanted() {
  # Exact "1" only — same style as PLNA_DEMO / PLNA_ALLOW_* fail-closed gates.
  [[ "${PLNA_GILFOYLE_SIREN:-}" == "1" ]] || return 1
  # Never blast CI / headless runners.
  [[ "${CI:-}" == "true" || -n "${GITHUB_ACTIONS:-}" || -n "${GITLAB_CI:-}" ]] && return 1
  return 0
}

# Prefer a real .ogg the desktop already ships (paplay/pw-play work on Kali).
default_siren_file() {
  local c
  for c in \
    /usr/share/sounds/Oxygen-Im-Error-On-Connection.ogg \
    /usr/share/sounds/oxygen/stereo/Oxygen-Im-Error-On-Connection.ogg \
    /usr/share/sounds/freedesktop/stereo/dialog-error.oga \
    /usr/share/sounds/freedesktop/stereo/bell.oga \
    /usr/share/sounds/gnome/default/alerts/bark.ogg
  do
    if [[ -f "${c}" ]]; then
      printf '%s' "${c}"
      return 0
    fi
  done
  return 1
}

play_file() {
  local file="$1"
  if command -v paplay >/dev/null 2>&1; then
    paplay "${file}" && return 0
  fi
  if command -v pw-play >/dev/null 2>&1; then
    pw-play "${file}" && return 0
  fi
  if command -v ffplay >/dev/null 2>&1; then
    ffplay -nodisp -autoexit -loglevel quiet "${file}" && return 0
  fi
  if command -v aplay >/dev/null 2>&1; then
    aplay -q "${file}" && return 0
  fi
  return 1
}

play_siren() {
  if ! siren_wanted; then
    echo "plna: gilfoyle siren skipped (export PLNA_GILFOYLE_SIREN=1 to enable)" >&2
    return 0
  fi

  local file="${PLNA_GILFOYLE_SIREN_FILE:-}"
  if [[ -z "${file}" || ! -f "${file}" ]]; then
    file="$(default_siren_file || true)"
  fi

  if [[ -n "${file}" && -f "${file}" ]]; then
    if play_file "${file}"; then
      echo "plna: gilfoyle siren — fix the fail (${file})" >&2
      return 0
    fi
    echo "plna: gilfoyle siren: player failed for ${file}" >&2
  else
    echo "plna: gilfoyle siren: no sound file (set PLNA_GILFOYLE_SIREN_FILE=...)" >&2
  fi

  # Last resort: terminal bell (many GUI terminals mute this).
  printf '\a' >&2 || true
  echo "plna: gilfoyle siren (opt-in) — fix the fail" >&2
}

if [[ "${1:-}" == "--wrap" ]]; then
  shift
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  if (($# == 0)); then
    echo "usage: $0 --wrap -- <command> [args...]" >&2
    exit 2
  fi
  set +e
  "$@"
  rc=$?
  set -e
  if ((rc != 0)); then
    play_siren
  fi
  exit "${rc}"
fi

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,22p' "$0" | sed 's/^# \?//'
  exit 0
fi

play_siren
exit 0
