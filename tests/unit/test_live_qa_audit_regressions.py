# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDD regression suite for defects discovered during live E2E, wheel, Docker, and security QA testing."""

from __future__ import annotations

import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.cli import run_cli
from sla_punk.incidents import IncidentRecord
from sla_punk.schema import validate_contract_yaml
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_out_of_directory_cwd_resolves_29_presets_and_prompts_and_wheel_bundles_assets(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Switch CWD to an empty temporary directory outside the repository root
    monkeypatch.chdir(tmp_path)
    app = create_app(db_path=tmp_path / "cwd_test.db", master_key=generate_master_key())
    client = TestClient(app)

    resp = client.get("/contracts/new")
    assert resp.status_code == 200
    html = resp.text
    assert "isp/att_dedicated_internet.yaml" in html
    assert "websites_and_apis/fastly_edge_cloud_cdn.yaml" in html
    assert "monitored_service:" in html  # BYO_LLM_PROMPT loaded even from /tmp CWD!

    # 2. Built Python wheel (.whl) MUST bundle templates/ and config/ so pip installs work anywhere
    whl_dir = tmp_path / "wheel_out"
    whl_dir.mkdir()
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-w", str(whl_dir), str(project_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    wheels = list(whl_dir.glob("sla_punk-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0], "r") as zf:
        names = zf.namelist()
    assert any("templates/BYO_LLM_PROMPT.md" in n for n in names)
    assert any("templates/providers/websites_and_apis/fastly_edge_cloud_cdn.yaml" in n for n in names)
    assert any("config/sla-punk.default.yaml" in n for n in names)


def test_non_usd_cny_currency_displays_accurately_without_polluting_usd_totals(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "cny_ui.db"
    key = generate_master_key()
    app = create_app(db_path=db_path, templates_root=project_root / "templates", master_key=key)
    client = TestClient(app)
    db = SqliteStorageEngine(db_path)

    cny_contract = validate_contract_yaml(
        project_root / "templates/providers/cloud_saas/azure_21vianet_vms_iaas.yaml"
    )
    cny_contract.service_identifier = "21V-CNY-UI-01"
    cny_contract.billing.monthly_recurring_charge = 10000.0
    cny_contract.billing.currency = "CNY"
    db.upsert_contract(cny_contract)

    now = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
    inc = IncidentRecord(
        incident_id="INC-CNY-001",
        service_id="21V-CNY-UI-01",
        started_at_utc=now - timedelta(minutes=60),
        last_failure_utc=now,
        resolved_at_utc=now,
    )
    db.upsert_incident(inc, now_utc=now, contract=cny_contract)

    # Dashboard MUST NOT pollute USD total ($0.00 USD) and MUST label row credit as CNY (not $)
    dash = client.get("/")
    assert dash.status_code == 200
    assert "1,000.00 CNY" in dash.text
    assert "$1,000.00" not in dash.text

    # Monthly CBO Report HTML MUST show 1000.00 CNY (not $0.00)
    rep = client.get("/reports/monthly?year=2026&month=12")
    assert rep.status_code == 200
    assert "1,000.00 CNY" in rep.text or "1000.00 CNY" in rep.text


def test_dockerfile_postgres_extra_release_playwright_step_and_env_example(
    project_root: Path,
) -> None:
    dockerfile_txt = (project_root / "Dockerfile").read_text(encoding="utf-8")
    assert ".[postgres]" in dockerfile_txt

    release_yml = (project_root / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "playwright install --with-deps chromium" in release_yml

    env_example = (project_root / ".env.example").read_text(encoding="utf-8")
    for var in ("SLA_PUNK_EVIDENCE_PRIVATE_KEY", "SLA_PUNK_TSA_URL", "SLA_PUNK_AGENT_SHARED_KEY"):
        assert var in env_example


def test_cli_catches_contract_import_error_cleanly_and_api_rejects_malformed_inputs(
    project_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text("monitored_service:\n  name: [\n", encoding="utf-8")

    # CLI subcommands must return exit code 1 with friendly plain-English stderr instead of raising
    for argv in (
        ["schedule", "preview", str(bad_yaml)],
        ["probe", "run", "--contract", str(bad_yaml), "--db", str(tmp_path / "b.db")],
        ["ingest-logs", "--contract", str(bad_yaml), "--file", str(bad_yaml), "--db", str(tmp_path / "b.db")],
    ):
        rc = run_cli(argv)
        assert rc == 1
        err_out = capsys.readouterr().err
        assert "couldn't import this contract" in err_out

    # Web API must return 400/401 (never 500) on malformed JSON at /api/v1/vantage/report & bad dates at /admin/maintenance/add
    app = create_app(db_path=tmp_path / "edge.db", templates_root=project_root / "templates")
    client = TestClient(app)

    bad_json_resp = client.post(
        "/api/v1/vantage/report",
        content=b"{not-valid-json",
        headers={"Content-Type": "application/json", "X-SLA-Punk-Signature": "deadbeef"},
    )
    assert bad_json_resp.status_code in (400, 401, 422)

    bad_maint_resp = client.post(
        "/admin/maintenance/add",
        data={
            "service_identifier": "*",
            "reason": "Reversed window",
            "start_utc": "2026-12-31T05:00:00Z",
            "end_utc": "2026-12-31T02:00:00Z",
        },
    )
    assert bad_maint_resp.status_code == 400
