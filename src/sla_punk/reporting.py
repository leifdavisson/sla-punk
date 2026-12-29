# SPDX-License-Identifier: AGPL-3.0-or-later
"""Monthly Business Office (CBO) SLA Compliance, Fiscal/PAYG Windows, Per-Currency Totals & Retention."""

from __future__ import annotations

import calendar
import csv
import io
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sla_punk.incidents import ClaimStatus, estimate_service_credit
from sla_punk.schema import BillingPeriodType, CreditUnit, MonitoredServiceContract


@dataclass(frozen=True, slots=True)
class MonthlyServiceReportRow:
    service_identifier: str
    service_name: str
    provider: str
    sla_tier_mode: str
    target_availability_pct: float | None
    monthly_uptime_pct: float
    claimable_downtime_minutes: float
    excluded_downtime_minutes: float
    incident_count: int
    estimated_credit_usd: float
    estimated_service_days: int
    approved_credit_usd: float
    currency: str = "USD"
    estimated_credit_currency: float = 0.0
    approved_credit_currency: float = 0.0
    approved_service_days: int = 0
    is_service_days_unit: bool = False
    mttr_breach_count: int = 0


@dataclass(frozen=True, slots=True)
class MonthlyCboReport:
    year: int
    month: int
    total_month_minutes: float
    rows: list[MonthlyServiceReportRow]
    total_estimated_usd: float
    total_estimated_service_days: int
    total_approved_usd: float
    total_approved_service_days: int = 0
    totals_by_currency: dict[str, dict[str, float]] = field(default_factory=dict)


def _compute_contract_billing_window(
    contract: MonitoredServiceContract,
    year: int,
    month: int,
) -> tuple[datetime, datetime, float]:
    """Compute `[window_start, window_end)` and denominator minutes respecting `billing_cycle_anchor_day` & PAYG."""
    anchor_day = contract.billing.billing_cycle_anchor_day or 1
    if contract.billing.period_type == BillingPeriodType.ROLLING_30D_PRIOR_TO_INCIDENT:
        # Metered PAYG services evaluate incidents occurring inside the target month against a 30-day (43,200m) denominator
        days_in_month = calendar.monthrange(year, month)[1]
        start = datetime(year, month, 1, 0, 0, tzinfo=UTC)
        return start, start + timedelta(days=days_in_month), 43200.0

    if anchor_day <= 1:
        days_in_month = calendar.monthrange(year, month)[1]
        start = datetime(year, month, 1, 0, 0, tzinfo=UTC)
        end = start + timedelta(days=days_in_month)
        return start, end, float(days_in_month * 24 * 60)

    next_year, next_month = (year + 1, 1) if month == 12 else (year, month + 1)
    start = datetime(year, month, anchor_day, 0, 0, tzinfo=UTC)
    end = datetime(next_year, next_month, anchor_day, 0, 0, tzinfo=UTC)
    return start, end, max(1.0, (end - start).total_seconds() / 60.0)


def generate_monthly_cbo_report(
    storage: Any,
    year: int,
    month: int,
) -> MonthlyCboReport:
    """Compute monthly/fiscal SLA uptime %, excluded minutes, MTTR breaches, and per-currency credits."""
    days_in_month = calendar.monthrange(year, month)[1]
    default_total_minutes = float(days_in_month * 24 * 60)

    contracts = storage.list_contracts()
    all_incidents = storage.list_incidents()

    rows: list[MonthlyServiceReportRow] = []
    totals_by_currency: dict[str, dict[str, float]] = {}

    for contract in contracts:
        win_start, win_end, win_minutes = _compute_contract_billing_window(contract, year, month)
        claimable_min = 0.0
        excluded_min = 0.0
        approved_amt = 0.0
        inc_count = 0
        mttr_breaches = 0

        for inc in all_incidents:
            if inc["service_identifier"] != contract.service_identifier:
                continue
            started = datetime.fromisoformat(inc["started_at_utc"])
            end_dt = datetime.fromisoformat(inc.get("resolved_at_utc") or inc["last_failure_utc"])
            if end_dt <= win_start or started >= win_end:
                continue

            clipped_start = max(started, win_start)
            clipped_end = min(end_dt, win_end)
            dur_min = max(0.0, (clipped_end - clipped_start).total_seconds() / 60.0)
            full_inc_min = max(0.0, (end_dt - started).total_seconds() / 60.0)
            min_cont = contract.sla_targets.min_continuous_outage_minutes

            if inc["status"] == ClaimStatus.CLOSED_EXCLUDED.value or (
                min_cont is not None and full_inc_min < min_cont
            ):
                excluded_min += dur_min
            else:
                inc_count += 1
                claimable_min += dur_min
                if contract.sla_targets.mttr_hours is not None and (full_inc_min / 60.0) > contract.sla_targets.mttr_hours:
                    mttr_breaches += 1
                if inc.get("approved_credit_amount") is not None:
                    approved_amt += float(inc["approved_credit_amount"])

        uptime_pct = round(max(0.0, ((win_minutes - claimable_min) / win_minutes) * 100.0), 4)
        est = estimate_service_credit(
            claimable_downtime_min=claimable_min,
            monthly_uptime_pct=uptime_pct,
            contract=contract,
        )
        curr = contract.billing.currency.upper()
        is_days_contract = contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS
        is_days = is_days_contract or (est.eligible and est.credit_unit == "service_days")
        est_curr_amt = round(est.credit_amount, 2) if (est.eligible and not is_days) else 0.0
        est_days = int(est.credit_amount) if (est.eligible and is_days) else 0

        if is_days_contract:
            app_days = round(approved_amt)
            app_curr_amt = 0.0
            app_usd = 0.0
            est_usd = 0.0
        else:
            app_days = 0
            app_curr_amt = round(approved_amt, 2)
            est_usd = est_curr_amt if curr == "USD" else 0.0
            app_usd = app_curr_amt if curr == "USD" else 0.0
            bucket = totals_by_currency.setdefault(curr, {"estimated": 0.0, "approved": 0.0})
            bucket["estimated"] = round(bucket["estimated"] + est_curr_amt, 2)
            bucket["approved"] = round(bucket["approved"] + app_curr_amt, 2)

        rows.append(
            MonthlyServiceReportRow(
                service_identifier=contract.service_identifier,
                service_name=contract.name,
                provider=contract.provider,
                sla_tier_mode=contract.sla_tier_mode.value,
                target_availability_pct=contract.sla_targets.availability_pct,
                monthly_uptime_pct=uptime_pct,
                claimable_downtime_minutes=round(claimable_min, 2),
                excluded_downtime_minutes=round(excluded_min, 2),
                incident_count=inc_count,
                estimated_credit_usd=est_usd,
                estimated_service_days=est_days,
                approved_credit_usd=app_usd,
                currency=curr,
                estimated_credit_currency=est_curr_amt,
                approved_credit_currency=app_curr_amt,
                approved_service_days=app_days,
                is_service_days_unit=is_days_contract,
                mttr_breach_count=mttr_breaches,
            )
        )

    return MonthlyCboReport(
        year=year,
        month=month,
        total_month_minutes=default_total_minutes,
        rows=rows,
        total_estimated_usd=round(sum(r.estimated_credit_usd for r in rows), 2),
        total_estimated_service_days=sum(r.estimated_service_days for r in rows),
        total_approved_usd=round(sum(r.approved_credit_usd for r in rows), 2),
        total_approved_service_days=sum(r.approved_service_days for r in rows),
        totals_by_currency=totals_by_currency,
    )


def render_monthly_report_csv(report: MonthlyCboReport) -> str:
    """Serialize `MonthlyCboReport` into an RFC 4180 CSV spreadsheet for Business Office accounting."""
    buf = io.StringIO()
    fieldnames = [
        "year",
        "month",
        "service_identifier",
        "service_name",
        "provider",
        "sla_tier_mode",
        "currency",
        "target_availability_pct",
        "monthly_uptime_pct",
        "claimable_downtime_minutes",
        "excluded_downtime_minutes",
        "incident_count",
        "mttr_breach_count",
        "estimated_credit_currency",
        "estimated_credit_usd",
        "estimated_service_days",
        "approved_credit_currency",
        "approved_credit_usd",
        "approved_service_days",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in report.rows:
        writer.writerow(
            {
                "year": report.year,
                "month": report.month,
                "service_identifier": row.service_identifier,
                "service_name": row.service_name,
                "provider": row.provider,
                "sla_tier_mode": row.sla_tier_mode,
                "currency": row.currency,
                "target_availability_pct": row.target_availability_pct if row.target_availability_pct is not None else "",
                "monthly_uptime_pct": f"{row.monthly_uptime_pct:.4f}",
                "claimable_downtime_minutes": f"{row.claimable_downtime_minutes:.2f}",
                "excluded_downtime_minutes": f"{row.excluded_downtime_minutes:.2f}",
                "incident_count": row.incident_count,
                "mttr_breach_count": row.mttr_breach_count,
                "estimated_credit_currency": f"{row.estimated_credit_currency:.2f}",
                "estimated_credit_usd": f"{row.estimated_credit_usd:.2f}",
                "estimated_service_days": row.estimated_service_days,
                "approved_credit_currency": f"{row.approved_credit_currency:.2f}",
                "approved_credit_usd": f"{row.approved_credit_usd:.2f}",
                "approved_service_days": row.approved_service_days,
            }
        )
    return buf.getvalue()


def prune_and_rollup_raw_metrics(
    storage: Any,
    now_utc: datetime | None = None,
    raw_retention_days: int = 90,
) -> dict[str, int]:
    """Roll up raw `probe_metrics` older than `raw_retention_days` while keeping 7-year evidence bundles."""
    anchor = now_utc or datetime.now(UTC)
    cutoff = anchor - timedelta(days=raw_retention_days)
    return storage.rollup_and_prune_raw_metrics_before(cutoff)
