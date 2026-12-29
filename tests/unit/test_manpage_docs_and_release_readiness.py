# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verification tests for YAML wiring docs, `man/sla-punk.1`, `CHANGELOG.md`, release checklist & GitHub Actions."""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

import yaml
from pydantic import BaseModel

from sla_punk.cli import build_parser
from sla_punk.schema import (
    AppSettings,
    AutoMonitorSsoSlaSettings,
    BillingConfig,
    BreakGlassSettings,
    BusinessCalendarSettings,
    ChronicOutageRule,
    CreditRules,
    CreditTier,
    EvidenceRetentionSettings,
    ExternalContacts,
    HttpProbeConfig,
    IncidentEngineSettings,
    InternalContacts,
    LocalCanarySettings,
    MonitoredServiceContract,
    ProbeConfig,
    RoleMappingSettings,
    SchedulerSettings,
    SecuritySettings,
    SlaTargets,
    SsoSettings,
    SystemConfig,
)


def test_every_yaml_declaration_in_contract_and_system_schema_is_documented(project_root: Path) -> None:
    doc_path = project_root / "docs/yaml-wiring-and-reference.md"
    assert doc_path.is_file(), "Missing docs/yaml-wiring-and-reference.md"
    text = doc_path.read_text(encoding="utf-8")

    # Must include Mermaid Test -> Contract -> Dashboard architecture diagram
    assert "```mermaid" in text
    assert "Test" in text and "Contract" in text and "Dashboard" in text

    models: list[type[BaseModel]] = [
        MonitoredServiceContract,
        BillingConfig,
        ProbeConfig,
        HttpProbeConfig,
        SlaTargets,
        CreditRules,
        CreditTier,
        ChronicOutageRule,
        InternalContacts,
        ExternalContacts,
        SystemConfig,
        AppSettings,
        SecuritySettings,
        BreakGlassSettings,
        SsoSettings,
        AutoMonitorSsoSlaSettings,
        RoleMappingSettings,
        SchedulerSettings,
        LocalCanarySettings,
        IncidentEngineSettings,
        BusinessCalendarSettings,
        EvidenceRetentionSettings,
    ]
    missing_fields: list[str] = []
    for model_cls in models:
        for field_name in model_cls.model_fields:
            if f"`{field_name}`" not in text and f".{field_name}`" not in text:
                missing_fields.append(f"{model_cls.__name__}.{field_name}")

    assert not missing_fields, f"Undocumented YAML fields in docs/yaml-wiring-and-reference.md: {missing_fields}"


def test_man_page_documents_all_cli_subcommands_and_passes_groff_strict_lint(project_root: Path) -> None:
    man_path = project_root / "man/sla-punk.1"
    assert man_path.is_file(), "Missing man/sla-punk.1"
    man_text = man_path.read_text(encoding="utf-8")

    # Introspect all top-level CLI subcommands from build_parser()
    parser = build_parser()
    subcommands: set[str] = set()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            subcommands.update(action.choices.keys())

    assert subcommands, "Expected subcommands on sla-punk CLI parser"
    proc = subprocess.run(
        ["groff", "-man", "-Tutf8", "-ww", str(man_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"groff failed: {proc.stderr}"
    assert proc.stderr.strip() == "", f"groff emitted roff warnings:\n{proc.stderr}"

    normalized_roff = man_text.replace(r"\-", "-")
    for cmd in sorted(subcommands):
        assert cmd in normalized_roff, f"CLI subcommand `{cmd}` missing from man/sla-punk.1"

    for required_token in (
        ".TH SLA-PUNK 1",
        "SLA_PUNK_MASTER_KEY",
        "SLA_PUNK_ENFORCE_AUTH",
        "AGPL",
        "not formal legal advice",
    ):
        assert required_token.lower() in normalized_roff.lower(), f"Missing `{required_token}` in man/sla-punk.1"


def test_changelog_release_checklist_and_github_actions_workflows_are_valid(project_root: Path) -> None:
    changelog = project_root / "CHANGELOG.md"
    checklist = project_root / "docs/release-checklist.md"
    ci_wf = project_root / ".github/workflows/ci.yml"
    rel_wf = project_root / ".github/workflows/release.yml"

    assert changelog.is_file(), "Missing CHANGELOG.md"
    cl_text = changelog.read_text(encoding="utf-8")
    assert "[0.1.0]" in cl_text
    assert "Keep a Changelog" in cl_text
    assert "AGPL" in cl_text

    assert checklist.is_file(), "Missing docs/release-checklist.md"
    rc_text = checklist.read_text(encoding="utf-8")
    assert "GitHub Actions" in rc_text
    assert "sha256sum" in rc_text
    assert "man/sla-punk.1" in rc_text

    for wf_path in (ci_wf, rel_wf):
        assert wf_path.is_file(), f"Missing workflow {wf_path}"
        raw_wf = wf_path.read_text(encoding="utf-8")
        assert "@latest" not in raw_wf and "@master" not in raw_wf
        parsed = yaml.safe_load(raw_wf)
        assert isinstance(parsed, dict)
        assert "permissions" in parsed or all("permissions" in j for j in parsed.get("jobs", {}).values())
