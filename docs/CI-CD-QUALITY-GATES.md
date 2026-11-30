# CI/CD + SonarCloud — hard quality gates

Security by **devopstem**. Bots are mandatory reviewers. Green CI is not optional.

## Pipelines (GitHub Actions)

| Workflow | What it enforces |
|----------|------------------|
| `.github/workflows/ci.yml` | CMake+Ninja build, `ctest`, `scripts/ci_static_gates.sh`, optional SonarCloud Quality Gate |
| `.github/workflows/codeql.yml` | CodeQL C/C++ `security-and-quality` on every PR/push + weekly cron |
| `.github/dependabot.yml` | Weekly GitHub Actions dependency bumps |

## One-time SonarCloud setup

1. Open [SonarCloud](https://sonarcloud.io) → log in with GitHub → **Import** `devopstem/plna_os`.
2. Confirm / create organization key **`devopstem`** and project key **`devopstem_plna_os`** (must match `sonar-project.properties`).
3. Create a token: *My Account → Security → Generate Tokens*.
4. In GitHub repo **Settings → Secrets and variables → Actions**:
   - Secret: `SONAR_TOKEN` = that token
   - Variable: `ENABLE_SONARCLOUD` = `true`
5. Re-run the **CI** workflow. The `SonarCloud quality gate` job must go green.

## Quality Gate — configure as “PLNA Hard Gate”

In SonarCloud: *Project → Quality Gates → Create* (or set as default for the org).

**On New Code (required — fail the gate):**

| Condition | Operator | Value |
|-----------|----------|-------|
| Reliability Rating | worse than | A |
| Security Rating | worse than | A |
| Security Hotspots Reviewed | less than | 100% |
| Maintainability Rating | worse than | A |
| Coverage | less than | 40% *(raise to 70% once tests expand)* |
| Duplicated Lines (%) | greater than | 3% |
| Issues | greater than | 0 *(Blocker + Critical)* |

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

## Vendor / third_party noise

Sonar must **not** gate on `third_party/**` (nlohmann, sqlite, host-sdk, …). Enforced in:

- `sonar-project.properties` — `sonar.exclusions` + `sonar.issue.ignore.multicriteria` (`ruleKey=*` on vendor paths)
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
sudo apt-get install -y libwayland-bin   # Debian/Ubuntu CI hosts
cmake -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build
ctest --test-dir build --output-on-failure
bash scripts/ci_static_gates.sh
```

## Cursor / agent rule

`.cursor/rules/plna-zero-trust-ci.mdc` is `alwaysApply` — agents must not weaken Zero Trust, landlock, HMAC tokens, or broker mediation.
