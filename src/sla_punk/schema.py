# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contract YAML/JSON schema models (`monitored_service` / `monitored_services`) and System Config."""

from __future__ import annotations

import os
import re
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator


class ServiceCategory(StrEnum):
    ISP_CIRCUIT = "isp_circuit"
    PRIVATE_CIRCUIT = "private_circuit"
    SSO_IDENTITY = "sso_identity"
    CLOUD_IAAS = "cloud_iaas"
    SAAS = "saas"
    WEB_APP = "web_app"
    API_PROVIDER = "api_provider"


class SlaTierMode(StrEnum):
    CONTRACTUAL = "contractual"
    BEST_EFFORT = "best_effort"
    UMBRELLA_TEMPLATE = "umbrella_template"  # Multi-service master SLA draft awaiting SKU/target selection


class BillingPeriodType(StrEnum):
    CALENDAR_MONTH = "calendar_month"
    ROLLING_30D_PRIOR_TO_INCIDENT = "rolling_30d_prior_to_incident"  # e.g., Azure / 21Vianet metered PAYG


class ClockStartsOn(StrEnum):
    OUTAGE_START = "outage_start"
    TICKET_OPEN = "ticket_open"


class CreditIssuance(StrEnum):
    MANUAL_CLAIM = "manual_claim"
    AUTOMATIC_VERIFY = "automatic_verify"


class CreditUnit(StrEnum):
    PCT_MRC = "pct_mrc"
    SERVICE_DAYS = "service_days"
    PCT_MRC_OR_SERVICE_DAYS = "pct_mrc_or_service_days"  # Vendor discretion (e.g., 21Vianet Online Services)


class ClaimDeadlineAnchor(StrEnum):
    INCIDENT_END = "incident_end"
    END_OF_FOLLOWING_MONTH = "end_of_following_month"  # e.g., M365 / Dynamics / Power Platform / Intune


class BillingConfig(BaseModel):
    period_type: BillingPeriodType = BillingPeriodType.CALENDAR_MONTH
    monthly_recurring_charge: float | None = Field(default=None, ge=0.0)
    currency: str = "USD"
    billing_cycle_anchor_day: int | None = Field(default=1, ge=1, le=28)

    @field_validator("period_type", mode="before")
    @classmethod
    def _default_period_type(cls, v: Any) -> Any:
        return BillingPeriodType.CALENDAR_MONTH if v is None else v

    @field_validator("currency", mode="before")
    @classmethod
    def _default_currency(cls, v: Any) -> str:
        return "USD" if not v else str(v)


class HttpProbeConfig(BaseModel):
    method: str = "GET"
    expected_status_codes: list[int] = Field(default_factory=lambda: [200])
    max_response_time_ms: int | None = Field(default=None, gt=0)
    expected_body_substring: str | None = None
    capture_response_headers: list[str] = Field(default_factory=lambda: ["x-request-id"])
    status_page_feed_url: str | None = None

    @field_validator("method", mode="before")
    @classmethod
    def _default_method(cls, v: Any) -> str:
        return "GET" if not v else str(v)

    @field_validator("expected_status_codes", mode="before")
    @classmethod
    def _default_status_codes(cls, v: Any) -> list[int]:
        return [200] if v is None else list(v)

    @field_validator("capture_response_headers", mode="before")
    @classmethod
    def _default_headers(cls, v: Any) -> list[str]:
        return [] if v is None else list(v)


_PLACEHOLDER_TARGET_TOKENS = ("REPLACE-", "${", "api.vendor.example")


class ProbeConfig(BaseModel):
    source_binding: str | None = None
    local_gateway_canary: str | None = None
    target: str | None = None
    recommended_interval_sec: int | None = Field(default=None, ge=10)
    breach_consecutive_failures: int = Field(default=3, ge=1)
    lightweight_probes: list[str] = Field(default_factory=lambda: ["icmp", "tcp", "mtr"])
    heavy_probes: list[str] = Field(default_factory=list)
    http_config: HttpProbeConfig | None = None

    @field_validator("recommended_interval_sec", mode="before")
    @classmethod
    def _default_interval(cls, v: Any) -> int | None:
        return None if v is None else int(v)

    @field_validator("breach_consecutive_failures", mode="before")
    @classmethod
    def _default_failures(cls, v: Any) -> int:
        return 3 if v is None else int(v)

    @field_validator("lightweight_probes", "heavy_probes", mode="before")
    @classmethod
    def _default_probe_lists(cls, v: Any) -> list[str]:
        return [] if v is None else list(v)

    @property
    def is_probe_ready(self) -> bool:
        if not self.target or not self.target.strip():
            return False
        cleaned = self.target.strip()
        return not any(tok in cleaned for tok in _PLACEHOLDER_TARGET_TOKENS)


class SlaTargets(BaseModel):
    availability_pct: float | None = Field(default=None, gt=0.0, le=100.0)
    max_latency_ms: float | None = Field(default=None, gt=0.0)
    max_packet_loss_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    max_jitter_ms: float | None = Field(default=None, gt=0.0)
    min_throughput_mbps: float | None = Field(default=None, gt=0.0)
    max_http_error_rate_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    min_continuous_outage_minutes: float | None = Field(default=None, ge=0.0)
    mttr_hours: float | None = Field(default=None, gt=0.0)


class CreditTier(BaseModel):
    downtime_min: float | None = Field(default=None, ge=0.0)
    downtime_max: float | None = Field(default=None, ge=0.0)
    uptime_below_pct: float | None = Field(default=None, gt=0.0, le=100.0)
    credit_value: float = Field(gt=0.0)

    @model_validator(mode="after")
    def require_trigger_threshold(self) -> CreditTier:
        if self.downtime_min is None and self.uptime_below_pct is None:
            raise ValueError("CreditTier must specify either `downtime_min` or `uptime_below_pct`.")
        if (
            self.downtime_min is not None
            and self.downtime_max is not None
            and self.downtime_max < self.downtime_min
        ):
            raise ValueError("`downtime_max` cannot be less than `downtime_min`.")
        return self


class ChronicOutageRule(BaseModel):
    """Contractual Chronic Outage right-of-termination rule (penalty-free ETF exit)."""

    rolling_window_days: int = Field(default=30, ge=1)
    max_qualifying_incidents: int | None = Field(default=None, ge=1)
    cumulative_downtime_hours_trigger: float | None = Field(default=None, gt=0.0)
    single_outage_hours_trigger: float | None = Field(default=None, gt=0.0)


class CreditRules(BaseModel):
    clock_starts_on: ClockStartsOn = ClockStartsOn.OUTAGE_START
    credit_issuance: CreditIssuance = CreditIssuance.MANUAL_CLAIM
    credit_unit: CreditUnit = CreditUnit.PCT_MRC
    claim_deadline_anchor: ClaimDeadlineAnchor = ClaimDeadlineAnchor.INCIDENT_END
    ticket_open_deadline_hours: float | None = Field(default=None, gt=0.0)
    initial_notice_business_days: int | None = Field(default=None, gt=0)
    claim_window_days: int | None = Field(default=30, gt=0)
    monthly_credit_cap_pct: float = Field(default=100.0, ge=0.0, le=100.0)
    required_claim_fields: list[str] = Field(default_factory=list)
    credit_tiers: list[CreditTier] = Field(default_factory=list)
    chronic_outage_rule: ChronicOutageRule | None = None

    @field_validator("monthly_credit_cap_pct", mode="before")
    @classmethod
    def _default_cap(cls, v: Any) -> float:
        return 100.0 if v is None else float(v)

    @field_validator("credit_tiers", "required_claim_fields", mode="before")
    @classmethod
    def _default_lists(cls, v: Any) -> list[Any]:
        return [] if v is None else list(v)


class InternalContacts(BaseModel):
    helpdesk_email: str = Field(default="helpdesk@example.org", min_length=3)
    neteng_email: str | None = None
    business_office_email: str | None = None

    @field_validator("helpdesk_email", mode="before")
    @classmethod
    def _fallback_helpdesk_email(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return "helpdesk@example.org"
        return str(v).strip()


class ExternalContacts(BaseModel):
    noc_email: str | None = None
    noc_phone: str | None = None
    support_portal_url: str | None = None
    additional_support_portals: dict[str, str] = Field(default_factory=dict)
    reseller_csp_email: str | None = None
    billing_dispute_email: str | None = None
    account_rep_email: str | None = None


def _slugify_draft_id(name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").upper()[:32]
    return f"DRAFT-{slug or 'UMBRELLA'}"


class MonitoredServiceContract(BaseModel):
    """Validated representation of a `monitored_service` contract YAML (supports Umbrella drafts)."""

    name: str = Field(min_length=1)
    service_category: ServiceCategory
    provider: str = Field(min_length=1)
    sla_tier_mode: SlaTierMode = SlaTierMode.CONTRACTUAL
    service_identifier: str = ""
    account_number: str | None = None
    billing: BillingConfig = Field(default_factory=BillingConfig)
    probe_config: ProbeConfig
    sla_targets: SlaTargets = Field(default_factory=SlaTargets)
    credit_rules: CreditRules = Field(default_factory=CreditRules)
    internal_contacts: InternalContacts = Field(default_factory=InternalContacts)
    external_contacts: ExternalContacts = Field(default_factory=ExternalContacts)

    @field_validator("service_identifier", mode="before")
    @classmethod
    def _allow_null_identifier(cls, v: Any) -> str:
        return "" if v is None else str(v).strip()

    @model_validator(mode="after")
    def validate_contractual_or_umbrella_draft(self) -> MonitoredServiceContract:
        missing_identity_or_target = not self.service_identifier or not self.probe_config.is_probe_ready
        if not self.service_identifier:
            self.service_identifier = _slugify_draft_id(self.name)

        if self.sla_tier_mode == SlaTierMode.CONTRACTUAL and not self.credit_rules.credit_tiers:
            if missing_identity_or_target:
                # Raw BYO-LLM paste of a multi-service Master Umbrella SLA (no single SKU selected yet)
                self.sla_tier_mode = SlaTierMode.UMBRELLA_TEMPLATE
            else:
                raise ValueError(
                    "Contractual SLA mode requires at least one entry in `credit_rules.credit_tiers` "
                    "(or set `sla_tier_mode: best_effort` / `umbrella_template`)."
                )
        return self


_FENCED_YAML_RE = re.compile(
    r"```(?:ya?ml)?\s*\n(?P<body>.*?\bmonitored_services?\b.*?)```",
    re.DOTALL | re.IGNORECASE,
)
_NUMERIC_CLEAN_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?")

_FIELD_LABELS: dict[str, str] = {
    "name": "Service Name (`name`)",
    "provider": "Provider / Vendor Name (`provider`)",
    "service_category": "Service Category (`service_category`)",
    "sla_tier_mode": "SLA Tier Mode (`sla_tier_mode`)",
    "service_identifier": "Service / Circuit / Tenant ID (`service_identifier`)",
    "billing.monthly_recurring_charge": "Monthly Recurring Charge (`billing.monthly_recurring_charge`)",
    "billing.billing_cycle_anchor_day": "Billing Cycle Day (`billing.billing_cycle_anchor_day`)",
    "probe_config.target": "Probe Target IP or URL (`probe_config.target`)",
    "probe_config.recommended_interval_sec": "Probe Interval (`probe_config.recommended_interval_sec`)",
    "probe_config.breach_consecutive_failures": "Consecutive Failures (`probe_config.breach_consecutive_failures`)",
    "sla_targets.availability_pct": "Availability Target (`sla_targets.availability_pct`)",
    "sla_targets.max_latency_ms": "Max Latency (`sla_targets.max_latency_ms`)",
    "sla_targets.max_packet_loss_pct": "Max Packet Loss (`sla_targets.max_packet_loss_pct`)",
    "credit_rules.claim_window_days": "Claim Window Days (`credit_rules.claim_window_days`)",
    "credit_rules.monthly_credit_cap_pct": "Monthly Credit Cap (`credit_rules.monthly_credit_cap_pct`)",
    "credit_rules.credit_tiers": "Credit Tiers (`credit_rules.credit_tiers`)",
    "internal_contacts.helpdesk_email": "Internal Help Desk Email (`internal_contacts.helpdesk_email`)",
}


class ContractImportError(ValueError):
    """Plain-English validation error raised when pasted YAML cannot be imported."""

    def __init__(self, issues: list[str]) -> None:
        self.issues = issues
        bullet_list = "\n".join(f"• {item}" for item in issues)
        super().__init__(f"We couldn't import this contract yet. Please check:\n{bullet_list}")


def extract_yaml_from_llm_paste(raw_text: str) -> str:
    """Extract clean YAML from a full LLM reply (stripping ```yaml fences and trailing Markdown notes)."""
    match = _FENCED_YAML_RE.search(raw_text)
    if match:
        return match.group("body").strip()

    # Fallback: strip generic fences or stop when trailing Markdown commentary begins
    lines: list[str] = []
    started_yaml = False
    for line in raw_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            if started_yaml:
                break
            continue
        if not started_yaml and stripped.startswith(("monitored_service:", "monitored_services:")):
            started_yaml = True
        if started_yaml and stripped.startswith(("**", "* **", "## ")):
            break
        if started_yaml or not raw_text.lstrip().startswith(("Here ", "Sure", "Below")):
            lines.append(line)
    return "\n".join(lines).strip()


def _coerce_numeric_token(val: Any, as_int: bool = False) -> Any:
    if val is None or isinstance(val, (int, float, bool)):
        return val
    if isinstance(val, str):
        cleaned = val.strip().replace("$", "").replace(",", "").replace("%", "").strip()
        if not cleaned:
            return None
        m = _NUMERIC_CLEAN_RE.match(cleaned)
        if m:
            num = float(m.group(0))
            return round(num) if as_int else num
    return val


def normalize_imported_service_dict(raw_svc: dict[str, Any]) -> dict[str, Any]:
    """Pre-filter an LLM/user YAML dictionary so nulls and formatted numbers match expected types."""
    svc = dict(raw_svc)

    # Replace null sub-mappings with empty dicts so Pydantic sub-model defaults apply cleanly
    for section in (
        "billing",
        "probe_config",
        "sla_targets",
        "credit_rules",
        "internal_contacts",
        "external_contacts",
    ):
        if svc.get(section) is None:
            svc[section] = {}

    if svc.get("sla_tier_mode") is None:
        svc["sla_tier_mode"] = "contractual"

    if isinstance(svc.get("billing"), dict):
        b = dict(svc["billing"])
        b["monthly_recurring_charge"] = _coerce_numeric_token(b.get("monthly_recurring_charge"))
        b["billing_cycle_anchor_day"] = _coerce_numeric_token(b.get("billing_cycle_anchor_day"), as_int=True)
        svc["billing"] = b

    if isinstance(svc.get("probe_config"), dict):
        p = dict(svc["probe_config"])
        p["recommended_interval_sec"] = _coerce_numeric_token(p.get("recommended_interval_sec"), as_int=True)
        p["breach_consecutive_failures"] = _coerce_numeric_token(p.get("breach_consecutive_failures"), as_int=True)
        if "http_config" in p and p["http_config"] is None:
            p.pop("http_config")
        elif isinstance(p.get("http_config"), dict):
            hc = dict(p["http_config"])
            hc["max_response_time_ms"] = _coerce_numeric_token(hc.get("max_response_time_ms"), as_int=True)
            p["http_config"] = hc
        svc["probe_config"] = p

    if isinstance(svc.get("sla_targets"), dict):
        st = dict(svc["sla_targets"])
        for float_key in (
            "availability_pct",
            "max_latency_ms",
            "max_packet_loss_pct",
            "max_jitter_ms",
            "min_throughput_mbps",
            "max_http_error_rate_pct",
            "min_continuous_outage_minutes",
            "mttr_hours",
        ):
            if float_key in st:
                st[float_key] = _coerce_numeric_token(st[float_key])
        svc["sla_targets"] = st

    if isinstance(svc.get("credit_rules"), dict):
        cr = dict(svc["credit_rules"])
        for enum_key, default_val in (
            ("clock_starts_on", "outage_start"),
            ("credit_issuance", "manual_claim"),
            ("credit_unit", "pct_mrc"),
            ("claim_deadline_anchor", "incident_end"),
        ):
            if cr.get(enum_key) is None:
                cr[enum_key] = default_val
        cr["ticket_open_deadline_hours"] = _coerce_numeric_token(cr.get("ticket_open_deadline_hours"))
        cr["initial_notice_business_days"] = _coerce_numeric_token(
            cr.get("initial_notice_business_days"), as_int=True
        )
        cr["claim_window_days"] = _coerce_numeric_token(cr.get("claim_window_days"), as_int=True)
        cr["monthly_credit_cap_pct"] = _coerce_numeric_token(cr.get("monthly_credit_cap_pct"))
        if isinstance(cr.get("credit_tiers"), list):
            cleaned_tiers = []
            for tier in cr["credit_tiers"]:
                if isinstance(tier, dict):
                    td = dict(tier)
                    for tk in ("downtime_min", "downtime_max", "uptime_below_pct", "credit_value"):
                        if tk in td:
                            td[tk] = _coerce_numeric_token(td[tk])
                    cleaned_tiers.append(td)
            cr["credit_tiers"] = cleaned_tiers
        svc["credit_rules"] = cr

    if isinstance(svc.get("external_contacts"), dict):
        ec = dict(svc["external_contacts"])
        if ec.get("additional_support_portals") is None:
            ec["additional_support_portals"] = {}
        svc["external_contacts"] = ec

    return svc


def format_validation_error_plain_english(exc: ValidationError, service_index: int | None = None) -> list[str]:
    """Translate raw Pydantic ValidationErrors into plain-English instructions with zero internal jargon."""
    prefix = f"[Service #{service_index + 1}] " if service_index is not None else ""
    friendly: list[str] = []

    for err in exc.errors():
        loc_parts = [str(part) for part in err.get("loc", ()) if not isinstance(part, int)]
        path = ".".join(loc_parts)
        label = _FIELD_LABELS.get(path, f"`{path or 'contract'}`")
        err_type = err.get("type", "")
        bad_val = err.get("input")

        if path == "service_category":
            valid = ", ".join(f"`{c.value}`" for c in ServiceCategory)
            friendly.append(
                f"{prefix}{label} was set to {bad_val!r}, which isn't a supported category. "
                f"Choose one of: {valid}."
            )
        elif path in ("name", "provider") and (bad_val is None or bad_val == "" or "string" in err_type or "missing" in err_type):
            example = "'HQ Primary Fiber'" if path == "name" else "'Comcast Business' or 'Microsoft Azure'"
            friendly.append(f"{prefix}{label} is required and cannot be blank (for example: {example}).")
        elif "availability_pct" in path or "loss_pct" in path or "cap_pct" in path or "error_rate_pct" in path:
            friendly.append(
                f"{prefix}{label} must be a percentage between 0 and 100% (received {bad_val!r})."
            )
        elif err_type in ("missing", "string_type", "string_too_short") and bad_val in (None, ""):
            friendly.append(f"{prefix}{label} is required and cannot be empty.")
        elif err_type in ("int_parsing", "float_parsing", "int_type", "float_type"):
            friendly.append(f"{prefix}{label} needs a number (received {bad_val!r}).")
        elif "greater_than" in err_type or "less_than" in err_type:
            friendly.append(f"{prefix}{label} value {bad_val!r} is outside the allowed range.")
        elif err_type == "enum":
            friendly.append(f"{prefix}{label} value {bad_val!r} is not one of the allowed options.")
        else:
            clean_msg = str(err.get("msg", "Invalid value")).removeprefix("Value error, ")
            friendly.append(f"{prefix}{label}: {clean_msg}")

    return friendly


def validate_contract_dict(payload: dict[str, Any]) -> MonitoredServiceContract:
    """Validate a single `monitored_service` mapping (programmatic strict entrypoint)."""
    body = payload.get("monitored_service", payload)
    if not isinstance(body, dict):
        raise TypeError("Expected `monitored_service` mapping in contract YAML.")
    return MonitoredServiceContract.model_validate(body)


def validate_contracts_dict(payload: dict[str, Any], apply_filter: bool = True) -> list[MonitoredServiceContract]:
    """Validate either a single `monitored_service:` or a multi-SKU `monitored_services:` list."""
    if "monitored_services" in payload:
        items = payload["monitored_services"]
        if not isinstance(items, list) or not items:
            raise ContractImportError(
                ["`monitored_services` must be a non-empty YAML list of services (each starting with `- name: ...`)."]
            )
        results: list[MonitoredServiceContract] = []
        all_issues: list[str] = []
        for idx, item in enumerate(items):
            body = item.get("monitored_service", item) if isinstance(item, dict) else item
            if not isinstance(body, dict):
                all_issues.append(f"[Service #{idx + 1}] Entry must be a key-value mapping, not {type(body).__name__}.")
                continue
            normalized = normalize_imported_service_dict(body) if apply_filter else body
            try:
                results.append(MonitoredServiceContract.model_validate(normalized))
            except ValidationError as exc:
                all_issues.extend(format_validation_error_plain_english(exc, service_index=idx))
        if all_issues:
            raise ContractImportError(all_issues)
        return results

    body = payload.get("monitored_service", payload)
    if not isinstance(body, dict):
        raise ContractImportError(
            ["Top-level YAML must start with `monitored_service:` (or `monitored_services:` for multiple SKUs)."]
        )
    normalized = normalize_imported_service_dict(body) if apply_filter else body
    try:
        return [MonitoredServiceContract.model_validate(normalized)]
    except ValidationError as exc:
        raise ContractImportError(format_validation_error_plain_english(exc)) from exc


def validate_contracts_yaml_str(yaml_content: str) -> list[MonitoredServiceContract]:
    """Extract, pre-filter, and validate pasted LLM/user YAML, raising Plain-English `ContractImportError`."""
    extracted = extract_yaml_from_llm_paste(yaml_content)
    if not extracted:
        raise ContractImportError(["The pasted text was empty. Paste a `monitored_service:` YAML block."])

    try:
        raw = yaml.safe_load(extracted)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" near line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
        raise ContractImportError(
            [
                (
                    f"Could not read the YAML syntax{where}. Check that indentation uses spaces (not tabs), "
                    "quotes/brackets are closed, and colons have a space after them (`key: value`)."
                )
            ]
        ) from exc

    if not isinstance(raw, dict):
        raise ContractImportError(
            ["Pasted text did not contain a valid `monitored_service:` YAML structure."]
        )
    return validate_contracts_dict(raw, apply_filter=True)


def validate_contract_yaml(path: Path) -> MonitoredServiceContract:
    """Load and validate a single-service provider preset YAML file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"YAML file {path} did not parse into a mapping.")
    return validate_contract_dict(raw)


# ============================================================================
# System Default Configuration Models (`config/sla-punk.default.yaml`)
# ============================================================================


class AppSettings(BaseModel):
    name: str = "SLA PUNK"
    webui_theme: str = "office"
    host: str = "0.0.0.0"
    port: int = Field(default=8080, ge=1, le=65535)
    storage_timezone: str = "UTC"
    display_timezone: str = "America/Los_Angeles"


class BreakGlassSettings(BaseModel):
    enabled: bool = True
    username_env: str = "SLA_PUNK_BREAKGLASS_USER"
    password_hash_env: str = "SLA_PUNK_BREAKGLASS_PASSWORD_HASH"
    require_password_rotation_on_first_boot: bool = True


class SecuritySettings(BaseModel):
    encrypt_secrets_at_rest: bool = True
    master_key_env: str = "SLA_PUNK_MASTER_KEY"
    break_glass_admin: BreakGlassSettings = Field(default_factory=BreakGlassSettings)


class AutoMonitorSsoSlaSettings(BaseModel):
    enabled_on_setup: bool = True
    prompt_admin_for_mrc: bool = True
    probe_endpoints: list[str] = Field(
        default_factory=lambda: ["oidc_discovery", "jwks_uri", "token_health", "vendor_status_feed"]
    )


class RoleMappingSettings(BaseModel):
    default_role: str = "helpdesk"
    group_claims: dict[str, list[str]] = Field(default_factory=dict)


class SsoSettings(BaseModel):
    enabled: bool = False
    active_providers: list[str] = Field(default_factory=list)
    auto_monitor_sso_sla: AutoMonitorSsoSlaSettings = Field(default_factory=AutoMonitorSsoSlaSettings)
    role_mapping: RoleMappingSettings = Field(default_factory=RoleMappingSettings)


class LocalCanarySettings(BaseModel):
    enabled: bool = True
    auto_detect_default_gateway: bool = True


class SchedulerSettings(BaseModel):
    auto_stagger_offsets: bool = True
    min_same_interface_gap_sec: int = 15
    exclusive_heavy_probe_lock: bool = True
    heartbeat_interval_sec: int = 30
    local_canary: LocalCanarySettings = Field(default_factory=LocalCanarySettings)
    default_intervals_by_sla_pct: dict[str, int] = Field(default_factory=dict)


class BusinessCalendarSettings(BaseModel):
    workdays: list[str] = Field(default_factory=lambda: ["MON", "TUE", "WED", "THU", "FRI"])
    country_holidays: str = "US"


class IncidentEngineSettings(BaseModel):
    breach_consecutive_failures_default: int = 3
    recovery_consecutive_healthy_probes: int = 3
    merge_flapping_window_sec: int = 900
    business_calendar: BusinessCalendarSettings = Field(default_factory=BusinessCalendarSettings)


class EvidenceRetentionSettings(BaseModel):
    hash_chain_algorithm: str = "sha256"
    record_ntp_clock_offset: bool = True
    max_warn_ntp_offset_ms: int = 250
    raw_healthy_metrics_retention_days: int = 90
    hourly_rollup_retention_days: int = 730
    arbitration_bundles_retention_years: int = 7


class SystemConfig(BaseModel):
    app: AppSettings = Field(default_factory=AppSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    sso: SsoSettings = Field(default_factory=SsoSettings)
    scheduler: SchedulerSettings = Field(default_factory=SchedulerSettings)
    incident_engine: IncidentEngineSettings = Field(default_factory=IncidentEngineSettings)
    evidence_and_retention: EvidenceRetentionSettings = Field(default_factory=EvidenceRetentionSettings)
    notifications: dict[str, Any] = Field(default_factory=dict)


def load_system_config(path: Path) -> SystemConfig:
    """Load and validate `config/sla-punk.default.yaml` (or local override)."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"System config {path} must be a YAML mapping.")
    return SystemConfig.model_validate(raw)


def _deep_merge_dicts(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_dicts(merged[key], val)
        else:
            merged[key] = val
    return merged


def resolve_bundled_path(rel_path: str) -> Path:
    """Resolve `templates` or `config/...` from CWD (if valid), bundled wheel data, or repo root."""
    cwd_candidate = Path(rel_path)
    if cwd_candidate.exists():
        if rel_path == "templates" or rel_path.startswith("templates/"):
            if (Path("templates") / "providers").is_dir():
                return cwd_candidate
        else:
            return cwd_candidate
    pkg_dir = Path(__file__).resolve().parent
    wheel_candidate = pkg_dir / "_bundled" / rel_path
    if wheel_candidate.exists():
        return wheel_candidate
    repo_candidate = pkg_dir.parents[1] / rel_path
    if repo_candidate.exists():
        return repo_candidate
    return cwd_candidate


def resolve_system_config(
    default_path: Path | None = None,
    local_override_path: Path | None = None,
) -> SystemConfig:
    """Resolve `SystemConfig` by merging `config/sla-punk.default.yaml` with `config/sla-punk.local.yaml`."""
    env_cfg = os.environ.get("SLA_PUNK_CONFIG", "").strip()
    def_file = (
        default_path
        or (Path(env_cfg) if env_cfg else None)
        or resolve_bundled_path("config/sla-punk.default.yaml")
    )
    if local_override_path is not None:
        loc_file = local_override_path
    else:
        cwd_loc = Path("config/sla-punk.local.yaml")
        repo_loc = Path(__file__).resolve().parents[2] / "config/sla-punk.local.yaml"
        if cwd_loc.is_file():
            loc_file = cwd_loc
        elif "PYTEST_CURRENT_TEST" not in os.environ and repo_loc.is_file():
            loc_file = repo_loc
        else:
            loc_file = cwd_loc

    combined: dict[str, Any] = {}
    if def_file.is_file():
        raw_def = yaml.safe_load(def_file.read_text(encoding="utf-8"))
        if isinstance(raw_def, dict):
            combined = raw_def

    if loc_file.is_file():
        raw_loc = yaml.safe_load(loc_file.read_text(encoding="utf-8"))
        if isinstance(raw_loc, dict):
            combined = _deep_merge_dicts(combined, raw_loc)

    return SystemConfig.model_validate(combined) if combined else SystemConfig()
