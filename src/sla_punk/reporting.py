# SPDX-License-Identifier: AGPL-3.0-or-later
"""Monthly Business Office (CBO) SLA Compliance & Credit Exposure Reports and 90-Day Metric Retention."""

from __future__ import annotations

import calendar
import csv
import io
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sla_punk.incidents import ClaimStatus, estimate_service_credit
from sla_punk.storage import SqliteStorageEngine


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


@dataclass(frozen=True, slots=True)
class MonthlyCboReport:
    year: int
    month: int
    total_month_minutes: float
    rows: list[MonthlyServiceReportRow]
    total_estimated_usd: float
    total_estimated_service_days: int
    total_approved_usd: float


def generate_monthly_cbo_report(
    storage: SqliteStorageEngine,
    year: int,
    month: int,
) -> MonthlyCboReport:
    """Compute monthly SLA uptime %, excluded maintenance/local-fault minutes, and $ / service-day credits."""
    days_in_month = calendar.monthrange(year, month)[1]
    month_start = datetime(year, month, 1, 0, 0, tzinfo=UTC)
    month_end = month_start + timedelta(days=days_in_month)
    total_minutes = float(days_in_month * 24 * 60)

    contracts = storage.list_contracts()
    all_incidents = storage.list_incidents()

    rows: list[MonthlyServiceReportRow] = []
    for contract in contracts:
        claimable_min = 0.0
        excluded_min = 0.0
        approved_usd = 0.0
        inc_count = 0

        for inc in all_incidents:
            if inc["service_identifier"] != contract.service_identifier:
                continue
            started = datetime.fromisoformat(inc["started_at_utc"])
            end_dt = datetime.fromisoformat(inc.get("resolved_at_utc") or inc["last_failure_utc"])
            if end_dt <= month_start or started >= month_end:
                continue

            clipped_start = max(started, month_start)
            clipped_end = min(end_dt, month_end)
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
                if inc.get("approved_credit_amount") is not None:
                    approved_usd += float(inc["approved_credit_amount"])

        uptime_pct = round(max(0.0, ((total_minutes - claimable_min) / total_minutes) * 100.0), 4)
        est = estimate_service_credit(
            claimable_downtime_min=claimable_min,
            monthly_uptime_pct=uptime_pct,
            contract=contract,
        )
        est_usd = est.credit_amount if (est.eligible and est.credit_unit != "service_days") else 0.0
        est_days = int(est.credit_amount) if (est.eligible and est.credit_unit == "service_days") else 0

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
                estimated_credit_usd=round(est_usd, 2),
                estimated_service_days=est_days,
                approved_credit_usd=round(approved_usd, 2),
            )
        )

    return MonthlyCboReport(
        year=year,
        month=month,
        total_month_minutes=total_minutes,
        rows=rows,
        total_estimated_usd=round(sum(r.estimated_credit_usd for r in rows), 2),
        total_estimated_service_days=sum(r.estimated_service_days for r in rows),
        total_approved_usd=round(sum(r.approved_credit_usd for r in rows), 2),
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
        "target_availability_pct",
        "monthly_uptime_pct",
        "claimable_downtime_minutes",
        "excluded_downtime_minutes",
        "incident_count",
        "estimated_credit_usd",
        "estimated_service_days",
        "approved_credit_usd",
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
                "target_availability_pct": row.target_availability_pct if row.target_availability_pct is not None else "",
                "monthly_uptime_pct": f"{row.monthly_uptime_pct:.4f}",
                "claimable_downtime_minutes": f"{row.claimable_downtime_minutes:.2f}",
                "excluded_downtime_minutes": f"{row.excluded_downtime_minutes:.2f}",
                "incident_count": row.incident_count,
                "estimated_credit_usd": f"{row.estimated_credit_usd:.2f}",
                "estimated_service_days": row.estimated_service_days,
                "approved_credit_usd": f"{row.approved_credit_usd:.2f}",
            }
        )
    return buf.getvalue()


def prune_and_rollup_raw_metrics(
    storage: SqliteStorageEngine,
    now_utc: datetime | None = None,
    raw_retention_days: int = 90,
) -> dict[str, int]:
    """Roll up raw `probe_metrics` older than `raw_retention_days` while keeping 7-year evidence bundles."""
    anchor = now_utc or datetime.now(UTC)
    cutoff = anchor - timedelta(days=raw_retention_days)
    return storage.rollup_and_prune_raw_metrics_before(cutoff)
