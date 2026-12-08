# CI/CD + SonarCloud — hard quality gates (AI Code Assurance)

Security by **devopstem**. Bots are mandatory reviewers. Green CI is not optional.
Agent / AI-assisted changes must pass the same (or stricter) gate as human commits.

## Pipelines (GitHub Actions)

| Workflow | What it enforces |
|----------|------------------|
| `.github/workflows/ci.yml` | CMake+Ninja build, `ctest`, Rust Store (`scripts/ci_rust_store.sh` / `plna-stored`), `scripts/ci_static_gates.sh`, SonarCloud Quality Gate (`qualitygate.wait=true`) |
| `.github/workflows/codeql.yml` | CodeQL C/C++ `security-and-quality` **+** `security-extended` on every PR/push + weekly cron. Job success = analysis finished; **findings do not fail the workflow** — enforce via GitHub code-scanning / branch protection |
| `.github/dependabot.yml` | Weekly GitHub Actions dependency bumps |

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

**New Code tip:** CI sets `sonar.projectVersion` (currently **0.19.1**, aligned with `CMakeLists.txt` / `rust/Cargo.toml`). Bump when you want the `previous_version` leak period to reset so the gate evaluates only the delta.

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

## GitHub branch protection (recommended)

On `main`:

- Require pull request before merge
- Require status checks:
  - `Build + tests`
  - `Secrets scan (gitleaks)`
  - `Analyze C/C++` (CodeQL)
  - `SonarCloud quality gate` (after `ENABLE_SONARCLOUD=true`)
- Do not allow bypass for admins on production releases

## Local pre-push

```bash
# CI uses system wayland-scanner (libwayland-bin). Vendored host-sdk scanner
# needs libxml2.so.16 and may not run on Ubuntu 24.04 runners.
sudo apt-get install -y libwayland-bin libxkbcommon-dev   # Debian/Ubuntu CI hosts
cmake -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
# tests/ force -UNDEBUG so <cassert> suites still run under RelWithDebInfo.
ctest --test-dir build --output-on-failure
bash scripts/ci_static_gates.sh
```

## Cursor / agent rule

`.cursor/rules/plna-zero-trust-ci.mdc` is `alwaysApply` — agents must not weaken Zero Trust, landlock, HMAC tokens, or broker mediation. Sonar AI Code Assurance + CodeQL are part of the same review surface.
