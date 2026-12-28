# SLA PUNK — Pre-Release Verification Checklist & GitHub Actions Guide

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) (`SPDX-License-Identifier: AGPL-3.0-or-later`)

Use this checklist before cutting the initial `v0.1.0` tag (and every subsequent Semantic Version release) on GitHub to guarantee **GNU AGPLv3 compliance**, **legal/evidentiary chain-of-custody integrity**, **100% YAML & CLI documentation parity**, and **clean GitHub Actions CI/Release execution**.

---

## 1. Licensing, Attribution & OPSEC Gate

- [ ] **GNU AGPLv3 License Enforcement:** Confirm root `LICENSE` contains the full [GNU Affero General Public License v3.0](https://www.gnu.org/licenses/agpl-3.0.en.html) text, `pyproject.toml` sets `license = { text = "AGPL-3.0-or-later" }`, and every Python source file (`src/sla_punk/*.py`, `tests/**/*.py`), shell script (`scripts/*.sh`), and manual page (`man/sla-punk.1`) carries `SPDX-License-Identifier: AGPL-3.0-or-later`.
- [ ] **Companion Tool Backlinks:** Confirm `README.md`, `CHANGELOG.md`, and `docs/*.md` include direct official backlinks for external libraries and binaries ([FastAPI](https://fastapi.tiangolo.com/), [Pydantic](https://docs.pydantic.dev/), [HTTPX](https://www.python-httpx.org/), [MTR](https://www.bitwizard.nl/mtr/), [iPerf3](https://iperf.fr/), [Chrony](https://chrony-project.org/), [Prometheus](https://prometheus.io/), [LibreNMS](https://www.librenms.org/), [PostgreSQL](https://www.postgresql.org/), [SQLite](https://www.sqlite.org/), [Docker](https://www.docker.com/)).
- [ ] **Secret & PII Hygiene:** Confirm `.env`, `data/*.sqlite3`, `config/sla-punk.local.yaml`, real carrier account numbers, and customer MSA documents are excluded via `.gitignore` and absent from `git status` / `git diff --cached`.

---

## 2. Legal Defensibility & Chain-of-Custody Gate

- [ ] **Append-Only Database Triggers:** Verify SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers reject mutation/deletion on both `arbitration_evidence` and `incident_audit_log`.
- [ ] **Breach-Time Contract Snapshot Survival:** Verify that editing a live contract's MRC/tiers—or deleting the contract completely via Web UI or `sla-punk delete`—does **not** alter historical credit math or break `/incidents/{id}` / `sla-punk export-evidence` (`contract_snapshot_json` + `contract_sha256` frozen at breach detection).
- [ ] **Honest NTP Clock Synchronization Metadata:** Verify `read_local_ntp_status()` never fabricates `0.0 ms` when [Chrony](https://chrony-project.org/) (`chronyc -c tracking`) or `timedatectl` is unsynchronized or unavailable, and logs an explicit warning when drift exceeds `max_warn_ntp_offset_ms` (`250 ms`).
- [ ] **Vantage, Command & Provenance Attribution:** Verify `ProbeResult.executed_command`, `vantage_host`, `provenance` (`automated_probe` vs. `manual_operator_entry`), and authenticated claim actor (`actor_email`, `actor_role`, `auth_method`) appear in `evidence_chain.json` and `claim_audit_log.json`.
- [ ] **Standalone POSIX Checksum Verification:** Export a test Arbitration ZIP via `sla-punk export-evidence`, extract it into an empty directory, and verify:
  ```bash
  sha256sum -c sha256sums.txt
  ```
  exits `0` across `VERIFY.md`, `contract_snapshot.yaml`, `evidence_chain.json`, `claim_audit_log.json`, and `logs/*.log`.
- [ ] **Evidentiary Disclaimer Presence:** Confirm `LEGAL_EVIDENTIARY_NOTICE` (*"technical diagnostic evidence and operational accounting estimates — not formal legal advice"*) renders in the Web UI footer, breach emails, `VERIFY.md`, `sla-punk --help`, and `man/sla-punk.1`.

---

## 3. Automated Lint, Test, Template & Manual Page Gate

Run all five local verification checks from the repository root before tagging:

```bash
# 1. Static analysis & code formatting (0 warnings/errors)
ruff check src tests

# 2. Full unit, integration, security, E2E, wiring & 58-case contract traceability suite
pytest -v

# 3. Validate all 29 built-in ISP, SSO, Cloud/SaaS & Website/API YAML templates
PYTHONPATH=src python3 -m sla_punk.cli validate templates/providers

# 4. Companion remote iPerf3 deployment script syntax check
bash -n scripts/deploy-iperf3-receiver.sh

# 5. Strict troff/groff lint of the Unix manual page (0 stderr warnings)
groff -man -Tutf8 -ww man/sla-punk.1 > /dev/null
```

- [ ] **Version Sync Check:** Confirm version strings match across `pyproject.toml` (`version = "0.1.0"`), `src/sla_punk/cli.py` (`--version`), `src/sla_punk/webapp.py` (`FastAPI(version="0.1.0")`), `man/sla-punk.1` (`.TH SLA-PUNK 1 ... "sla-punk 0.1.0"`), and `CHANGELOG.md` (`## [0.1.0] - YYYY-MM-DD`).

---

## 4. Production Container & Security Hardening Gate

- [ ] **Non-Root Container + Network Capabilities:** Verify `Dockerfile` runs as non-root user `slapunk` while `docker-compose.yml` grants only `CAP_NET_RAW` and `CAP_NET_ADMIN` for `ping`, `mtr`, and multi-NIC interface binding (`-I`).
- [ ] **Production Authentication Enforcement:** Confirm production startup documentation and `docker-compose` / systemd units pass `--enforce-auth` (or `SLA_PUNK_ENFORCE_AUTH=1`), a generated `SLA_PUNK_MASTER_KEY` (`sla-punk init-key`), and a tested offline Break-Glass Local Admin hash (`SLA_PUNK_BREAKGLASS_PASSWORD_HASH`).

---

## 5. GitHub Actions Workflows & Operational Notes

SLA PUNK ships two hardened [GitHub Actions](https://docs.github.com/en/actions) workflows under `.github/workflows/`:

### 5.1 Continuous Integration (`.github/workflows/ci.yml`)
- **Triggers:** Every `push` to `main` and every `pull_request` targeting `main`.
- **Permissions:** Strictly read-only (`permissions: contents: read`).
- **What It Enforces:**
  1. Installs `iputils-ping`, `mtr-tiny`, `iperf3`, and `groff-base` on `ubuntu-latest`.
  2. Sets up Python (`actions/setup-python@v5`) and installs `.[dev]`.
  3. Runs [Ruff](https://docs.astral.sh/ruff/) (`ruff check src tests`), [pytest](https://docs.pytest.org/) (`pytest -v`), `sla-punk validate templates/providers` (29/29 presets), `bash -n scripts/deploy-iperf3-receiver.sh`, and `groff -man -Tutf8 -ww man/sla-punk.1`.
  4. Executes a `docker/build-push-action@v6` (`push: false`) container build verification so broken `Dockerfile` changes never merge into `main`.
- **Recommended Repository Branch Protection (`Settings -> Branches -> main`):**
  - Require status checks `lint-test-and-manpage` and `docker-build-check` to pass before merging.
  - Require pull request reviews and linear history.

### 5.2 Tagged Release, GHCR Container & GitHub Pages (`.github/workflows/release.yml`)
- **Triggers:** Pushing an annotated SemVer tag matching `v*.*.*` (e.g., `v0.1.0`), plus manual `workflow_dispatch` for Pages refreshes.
- **Jobs & Least-Privilege Permissions:**
  1. **`verify-and-build-dist` (`contents: read`):** Re-runs the full test/template/`groff` gate, verifies that `CHANGELOG.md` contains an explicit `## [<tag-without-v>]` section (failing the release early if changelog notes were forgotten!), builds Python wheel + sdist (`python -m build`), extracts the version's Markdown release notes from `CHANGELOG.md`, and generates `SHA256SUMS.txt` covering wheels, tarballs, `man/sla-punk.1`, and `scripts/deploy-iperf3-receiver.sh`.
  2. **`publish-ghcr` (`contents: read`, `packages: write`):** Authenticates to [GitHub Container Registry (GHCR)](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) using the built-in `GITHUB_TOKEN` (no external PAT required!) and pushes `ghcr.io/<owner>/sla-punk:<version>`, `<major>.<minor>`, and `latest` with OCI provenance labels.
  3. **`publish-github-release` (`contents: write`):** Publishes the GitHub Release via `softprops/action-gh-release@v2` using the extracted `CHANGELOG.md` section as the release body and attaches `dist/*`, `man/sla-punk.1`, `scripts/deploy-iperf3-receiver.sh`, and `SHA256SUMS.txt`.
  4. **`deploy-pages` (`contents: read`, `pages: write`, `id-token: write`):** Deploys the `docs/` directory (including the 80s/90s Punk Zine landing page `docs/index.html`, `docs/quickstart.md`, `docs/yaml-wiring-and-reference.md`, and `docs/release-checklist.md`) to [GitHub Pages](https://docs.github.com/en/pages).
- **One-Time GitHub Repository Settings Required Before First Release:**
  1. **GitHub Pages Source:** Go to `Settings -> Pages -> Build and deployment` and set **Source** to **GitHub Actions** (so `deploy-pages` can publish `docs/`).
  2. **Actions Workflow Permissions:** Go to `Settings -> Actions -> General -> Workflow permissions` and keep **Read repository contents and packages permissions** as the default (individual release jobs elevate only the exact scope they need).
  3. **GHCR Package Visibility:** After the first `v0.1.0` tag push creates `ghcr.io/<owner>/sla-punk`, open **Package settings** on GitHub and set visibility to **Public** if publishing an open-source AGPLv3 image.

### 5.3 Cutting the First Published Release (`v0.1.0`)

```bash
git status
git add -A
git commit -m "release: SLA PUNK v0.1.0 initial AGPLv3 release"
git tag -a v0.1.0 -m "SLA PUNK v0.1.0"
git push origin main --follow-tags
```
