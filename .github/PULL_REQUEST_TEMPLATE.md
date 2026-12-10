<!-- PLNA OS — Security by devopstem. Incomplete checklist = do not merge. -->

## Summary

-

## Risk / surface

- [ ] Touches TCB (`ipcd`, brokers, sandbox, harden, crypto, Store, enroll, Hub claim) — describe threat model impact
- [ ] Does **not** touch TCB

## Zero Trust checklist (required)

- [ ] Apps/examples: no raw `socket`/`connect`/`bind`, no `/dev/video*`, no GPIO sysfs, no MQTT TCP
- [ ] Caps: HMAC-SHA-512 (or stronger); no `strcmp` on tokens; no unsigned JSON claims
- [ ] Brokers: only ipcd/plna-shell hop — no client-socket trust
- [ ] Landlock: apps get `run/plna-app-ipc` only
- [ ] Demo flags (`PLNA_DEMO`, `PLNA_ALLOW_*`) never default-on in product paths
- [ ] Fail closed (deny / empty / error) — no “TODO: allow” stubs
- [ ] No secrets (`keys/`, `.env`, private `.pem`, voice `*.gguf`)

## Style / bots (required green)

- [ ] `scripts/ci_style.sh` (clang-format Google)
- [ ] `scripts/ci_static_gates.sh`
- [ ] Semgrep `ci/semgrep/plna-zero-trust.yml`
- [ ] Rust: `rustfmt` + `clippy -D warnings` + `cargo deny` (if Rust touched)
- [ ] SonarCloud Quality Gate
- [ ] CodeQL (no new High/Critical)

## Test plan

- [ ] `ctest --test-dir build --output-on-failure`
- [ ] New/changed behavior covered by a test or explicit risk acceptance by CODEOWNER
