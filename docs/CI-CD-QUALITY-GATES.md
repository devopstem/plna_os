# CI/CD + SonarCloud — hard quality gates (AI Code Assurance)

Security by **devopstem**. Bots are mandatory reviewers. Green CI is not optional.
Agent / AI-assisted changes must pass the same (or stricter) gate as human commits.

## Pipelines (GitHub Actions)

| Workflow / job | What it enforces |
|----------------|------------------|
| `Build + tests` | CMake+Ninja, `ctest`, Rust Store (`rustfmt` + `clippy -D warnings` + `cargo deny` + tests), `scripts/ci_static_gates.sh` |
| `Style (clang-format Google)` | `scripts/ci_style.sh` — Google-based `.clang-format`, pinned `clang-format==23.1.5`, dry-run `-Werror` |
| `Semgrep Zero Trust` | `ci/semgrep/plna-zero-trust.yml` — apps no raw net/devices, no weak MAC, no strcmp in IPC TCB, no hard-coded allow overrides |
| `Secrets scan (gitleaks)` | No committed secrets |
| `SonarCloud quality gate` | `sonar.qualitygate.wait=true` (AI Code Assurance) |
| `Analyze C/C++` (CodeQL) | `security-and-quality` **+** `security-extended`; vendor paths ignored via `.github/codeql/codeql-config.yml`. Job success = analysis uploaded — **block merge via repo Security / rulesets** |
| Dependabot | Weekly GitHub Actions dependency bumps (squash-merge as maintainer) |

Contributor policy: [CONTRIBUTING.md](../CONTRIBUTING.md), [`.github/CODEOWNERS`](../.github/CODEOWNERS), PR template.

## One-time SonarCloud setup

1. Open [SonarCloud](https://sonarcloud.io) → log in with GitHub → **Import** `devopstem/plna_os`.
2. Confirm / create organization key **`devopstem`** and project key **`devopstem_plna_os`** (must match `sonar-project.properties`).
3. Create a token: *My Account → Security → Generate Tokens*.
4. In GitHub repo **Settings → Secrets and variables → Actions**:
   - Secret: `SONAR_TOKEN` = that token (name must be exact)
5. In SonarCloud project **Administration → Analysis Method**: turn **Automatic Analysis OFF**
   (CI scan owns C/C++ via `compile_commands`; Autoscan leaves `version=not provided`).
6. Re-run the **CI** workflow. The `SonarCloud quality gate` job must run (not skipped) and go green.

## AI Code Assurance (required for this repo)

PLNA is developed with agents. Treat Sonar **AI Code Assurance** as part of the TCB review surface.

1. In SonarCloud: *Project → Project Information / AI Code Assurance* → **label the project as containing AI-generated code**.
2. Quality Gates → use built-in **Sonar way for agentic AI**, **or** create **PLNA Hard Gate AI** (below) and *Actions → Qualify for AI Code Assurance*.
3. *Project → Administration → AI Code Assurance* → apply that AI-qualified gate.
4. Optional: publish the AI Code Assurance badge next to the Quality Gate badge in `README.md`.

Reference: [Set up AI Code Assurance](https://docs.sonarsource.com/sonarqube-cloud/managing-your-projects/administering-your-projects/ai-features/set-up-ai-code-assurance), [Sonar way for agentic AI](https://docs.sonarsource.com/sonarqube-cloud/standards/ai-code-assurance/quality-gate-for-agentic-ai).

## Quality Gate — “PLNA Hard Gate AI”

Prefer **Sonar way for agentic AI** as the org/project gate. If you customize, keep at least:

**On New Code (required — fail the gate):**

| Condition | Operator | Value |
|-----------|----------|-------|
| Reliability issues (severity ≥ Low) / Bugs ≥ Minor | greater than | 0 |
| Security issues (severity ≥ Low) / Vulnerabilities ≥ Minor | greater than | 0 |
| Maintainability issues (severity ≥ Medium) / Code Smells ≥ Major | greater than | 0 |
| Security Hotspots Reviewed | less than | 100% |
| Coverage *(when gcov/llvm-cov reports are wired)* | less than | **80%** |
| Duplicated Lines (%) | greater than | **3%** |
| Blocker / Critical Issues | greater than | 0 |

Until coverage reports are uploaded from CI, do **not** enable the coverage condition (missing data is treated as 0% and would false-fail). Default **Sonar way** includes “Coverage on New Code ≥ 80%” — either switch the project to **PLNA Hard Gate AI** / agentic AI gate **without** coverage, or keep `sonar.coverage.exclusions=**/*` until `llvm-cov`/`gcov` is wired. Track real coverage as a follow-up; document the 80% target now.

**New Code tip:** CI sets `sonar.projectVersion` (currently **0.20.2**). In SonarCloud → *Project Settings → New Code* use **Previous version** (not a sliding day window). Bump `sonar.projectVersion` after large baselines (e.g. mass `clang-format`) so the gate evaluates only the next delta — the analysis that introduces the new version still sees the big diff; the following analysis is clean.

**On Overall Code (keep debt from rotting):**

| Condition | Operator | Value |
|-----------|----------|-------|
| Reliability Rating | worse than | A |
| Security Rating | worse than | A |
| Security Hotspots Reviewed | less than | 100% |
| Blocker Issues | greater than | 0 |
| Critical Issues | greater than | 0 |

Set New Code definition to **Reference branch: `main`** (or previous version).  
CI already passes `sonar.qualitygate.wait=true` — a failed gate **fails the workflow**.

## Vendor / third_party / voice weights noise

Sonar must **not** gate on vendor trees or multi‑GB offline weights. Enforced in:

- `sonar-project.properties` — `sonar.exclusions` + `sonar.issue.ignore.multicriteria` (`ruleKey=*` on vendor paths); also `.cache/**`, `*.gguf`, `ggml-*.bin`, `/plna/voice/{asr,llm,tts/voices}/**`
- `scripts/ci_filter_compile_commands.sh` — drops third_party/generated TUs from the compile DB before scan

Do not “fix” vendor headers in-tree to silence Sonar.

## GitHub branch protection / rulesets (mandatory before public contributors)

On `main` (Settings → Rules → Rulesets, or classic Branch protection):

- Require pull request before merge; **require CODEOWNER review**
- Dismiss stale reviews; no admin bypass on production releases
- Require status checks to pass:
  - `Build + tests`
  - `Style (clang-format Google)`
  - `Semgrep Zero Trust`
  - `Secrets scan (gitleaks)`
  - `Analyze C/C++` (CodeQL)
  - `SonarCloud quality gate`
- **Security → Code scanning**: enable *Block pull requests* that introduce High/Critical alerts (or worse)
- Squash merge preferred; Dependabot merged by maintainer identity (keeps Contributors clean)

## Local pre-push

```bash
# CI uses system wayland-scanner (libwayland-bin). Vendored host-sdk scanner
# needs libxml2.so.16 and may not run on Ubuntu 24.04 runners.
sudo apt-get install -y libwayland-bin libxkbcommon-dev   # Debian/Ubuntu CI hosts
pipx install 'clang-format==23.1.5'   # must match CI pin
pipx install semgrep

cmake -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
# tests/ force -UNDEBUG so <cassert> suites still run under RelWithDebInfo.
ctest --test-dir build --output-on-failure
bash scripts/ci_style.sh
bash scripts/ci_static_gates.sh
bash scripts/ci_rust_store.sh
semgrep --config ci/semgrep/plna-zero-trust.yml --error --metrics=off
```

See also [CONTRIBUTING.md](../CONTRIBUTING.md).

## Cursor / agent rule

`.cursor/rules/plna-zero-trust-ci.mdc` is `alwaysApply` — agents must not weaken Zero Trust, landlock, HMAC tokens, or broker mediation. Sonar AI Code Assurance + CodeQL + Semgrep + clang-format are part of the same review surface.
