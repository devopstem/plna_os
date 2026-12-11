# Contributing to PLNA OS

Security by **devopstem**. PLNA is a hardened Zero Trust userspace — not a desktop playground.
External patches are welcome **only** through GitHub Pull Requests that pass every bot gate below.
Direct pushes to `main` are not accepted for contributors.

## Bar (Google / Apple–style strictness)

We treat merge quality like a product security review, not a courtesy merge:

1. **Style is law** — C/C++ must match `.clang-format` (Google-based). Rust must pass `rustfmt` + `clippy -D warnings`.
2. **Zero Trust is law** — `scripts/ci_static_gates.sh` + Semgrep `ci/semgrep/plna-zero-trust.yml` must be green.
3. **Supply chain** — gitleaks, `cargo deny`, no secrets / private keys / voice weights.
4. **Quality gates** — SonarCloud Quality Gate (`qualitygate.wait=true`) and CodeQL upload; High/Critical findings block merge when branch protection is on.
5. **Human owners** — `.github/CODEOWNERS` must approve TCB paths. Bots never replace owner review on IPC/sandbox/harden.

If a bot fails, fix the code. Do not ask to skip hooks, weaken rules, or “just this once”.

## Before you write code

1. Read [SECURITY.md](SECURITY.md), [docs/CI-CD-QUALITY-GATES.md](docs/CI-CD-QUALITY-GATES.md), and ADR-008.
2. Prefer fail closed (deny / empty / error) over fail open.
3. Apps never own raw HW/net — only mediated brokers via `ipcd`.
4. Do not rebrand security attribution away from **devopstem**.

## Local loop (same as CI)

```bash
# deps: clang-format, cmake, ninja, rustc 1.88+, (optional) semgrep
sudo apt-get install -y clang-format cmake ninja-build libssl-dev libwayland-bin libxkbcommon-dev

cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DPLNA_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure

bash scripts/ci_style.sh          # or: bash scripts/ci_style.sh --fix
bash scripts/ci_static_gates.sh
bash scripts/ci_rust_store.sh     # deny + rustfmt + clippy + tests

# Semgrep (CI installs the CLI; locally:)
pipx install semgrep
semgrep --config ci/semgrep/plna-zero-trust.yml --error
```

### Optional: Gilfoyle siren (local only)

Joke / homage — **off by default**, never used in CI. If you want a harsh beep when a local gate fails:

```bash
export PLNA_GILFOYLE_SIREN=1   # required — without this, wrap stays silent
# optional: export PLNA_GILFOYLE_SIREN_FILE=/path/to/track.ogg
bash scripts/gilfoyle_siren.sh --wrap -- bash scripts/ci_style.sh
bash scripts/gilfoyle_siren.sh --wrap -- bash scripts/ci_rust_store.sh
```

Needs Pulse/`paplay` (or `pw-play`). Without `PLNA_GILFOYLE_SIREN=1` there is no sound — by design. Skip it if you do not care.

## Pull request rules

- One concern per PR; no drive-by refactors mixed with security fixes.
- Fill `.github/PULL_REQUEST_TEMPLATE.md` completely.
- Squash merge preferred; author must be your GitHub-linked identity (not bots).
- Dependabot: maintainers squash-merge as themselves.
- Incomplete Zero Trust checklist → PR closed or blocked until fixed.

## What we will reject immediately

- Raw sockets / device nodes from `apps/` or product examples
- Weak crypto (MD5/SHA-1 MAC), `strcmp` on capability tokens
- Hard-coded `PLNA_ALLOW_SPAWN_OVERRIDE=1` / `PLNA_ALLOW_BROKER_DIRECT=1` in product paths
- “TODO: check perm” stubs that return allow
- Committed secrets, `.env`, private keys, `*.gguf` voice blobs
- Style-only noise that ignores `clang-format` / `rustfmt`

## Code owners

See [`.github/CODEOWNERS`](.github/CODEOWNERS). TCB directories require `@devopstem` review.

## License / conduct

Project license is in `LICENSE`. Be respectful; security reports go through [SECURITY.md](SECURITY.md) — no public exploit PoCs.
