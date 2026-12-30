# SPDX-License-Identifier: AGPL-3.0-or-later
"""First-run `sla-punk setup` wizard & automatic SSO Connector SLA provisioner."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

import yaml

from sla_punk.auth_and_mail import encrypt_secret
from sla_punk.schema import validate_contract_dict
from sla_punk.storage import SqliteStorageEngine


class SsoProviderType(StrEnum):
    MICROSOFT_ENTRA_ID = "microsoft_entra_id"
    GOOGLE_WORKSPACE = "google_workspace"
    OKTA = "okta"


SSO_TEMPLATE_RELPATHS: dict[SsoProviderType, str] = {
    SsoProviderType.MICROSOFT_ENTRA_ID: "providers/sso_identity/microsoft_entra_id.yaml",
    SsoProviderType.GOOGLE_WORKSPACE: "providers/sso_identity/google_cloud_identity_workspace_sso.yaml",
    SsoProviderType.OKTA: "providers/sso_identity/okta_auth0_enterprise.yaml",
}


@dataclass(slots=True)
class SsoConnectorSetupInput:
    provider: SsoProviderType
    tenant_or_domain: str
    client_id: str
    client_secret: str
    auto_enable_sso_sla_monitor: bool = True
    monthly_identity_spend_usd: float | None = None
    reseller_csp_email: str | None = None


def configure_sso_and_provision_sla(
    setup_input: SsoConnectorSetupInput,
    templates_root: Path,
    output_contracts_dir: Path,
    storage: SqliteStorageEngine,
    master_key: str,
) -> Path | None:
    """Encrypt OIDC SSO credentials and optionally auto-provision the SSO provider's own SLA contract."""
    now = datetime.now(UTC)
    encrypted_secret = encrypt_secret(setup_input.client_secret, master_key)
    auto_service_id: str | None = None
    written_path: Path | None = None

    if setup_input.auto_enable_sso_sla_monitor:
        preset_path = templates_root / SSO_TEMPLATE_RELPATHS[setup_input.provider]
        template_text = preset_path.read_text(encoding="utf-8")
        tenant = setup_input.tenant_or_domain.strip()
        rendered_text = (
            template_text.replace("${ENTRA_TENANT_ID}", tenant)
            .replace("${GOOGLE_WORKSPACE_DOMAIN}", tenant)
            .replace("REPLACE-WITH-OKTA-ORG-DOMAIN", tenant)
            .replace("REPLACE-ORG.okta.com", tenant if ".okta." in tenant else f"{tenant}.okta.com")
        )

        raw_dict = yaml.safe_load(rendered_text)
        svc = raw_dict["monitored_service"]
        if setup_input.monthly_identity_spend_usd is not None:
            svc.setdefault("billing", {})["monthly_recurring_charge"] = setup_input.monthly_identity_spend_usd
        if setup_input.reseller_csp_email is not None:
            svc.setdefault("external_contacts", {})["reseller_csp_email"] = setup_input.reseller_csp_email

        probe_cfg = svc.setdefault("probe_config", {})
        lw_list = list(probe_cfg.get("lightweight_probes") or [])
        if "oidc_deep_health" not in lw_list:
            lw_list.insert(0, "oidc_deep_health")
        probe_cfg["lightweight_probes"] = lw_list

        contract = validate_contract_dict(raw_dict)
        storage.upsert_contract(contract, now_utc=now)
        auto_service_id = contract.service_identifier

        output_contracts_dir.mkdir(parents=True, exist_ok=True)
        written_path = output_contracts_dir / f"sso_{setup_input.provider.value}.yaml"
        written_path.write_text(
            yaml.safe_dump({"monitored_service": contract.model_dump(mode="json")}, sort_keys=False),
            encoding="utf-8",
        )

    storage.save_sso_connector(
        provider=setup_input.provider.value,
        tenant_or_domain=setup_input.tenant_or_domain,
        client_id=setup_input.client_id,
        encrypted_client_secret=encrypted_secret,
        auto_sla_service_identifier=auto_service_id,
        now_utc=now,
    )
    return written_path
