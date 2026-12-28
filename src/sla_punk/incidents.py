# SPDX-License-Identifier: AGPL-3.0-or-later
"""Incident Flapping Deduplication, Business-Day Deadlines & Credit Claim Calculator."""

from __future__ import annotations

import calendar
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum

from sla_punk.schema import (
    ClaimDeadlineAnchor,
    ClockStartsOn,
    CreditRules,
    CreditUnit,
    MonitoredServiceContract,
    SlaTierMode,
)


class ClaimStatus(StrEnum):
    DETECTED = "detected"
    TICKET_OPENED = "ticket_opened"
    RFO_RECEIVED = "rfo_received"
    CREDIT_CLAIMED = "credit_claimed"
    INVOICE_VERIFIED = "invoice_verified"
    CREDIT_APPROVED = "credit_approved"
    CLOSED_EXCLUDED = "closed_excluded"


@dataclass(slots=True)
class IncidentRecord:
    incident_id: str
    service_id: str
    started_at_utc: datetime
    last_failure_utc: datetime
    resolved_at_utc: datetime | None = None
    status: ClaimStatus = ClaimStatus.DETECTED
    carrier_ticket_number: str | None = None

    @property
    def downtime_minutes(self) -> float:
        end = self.resolved_at_utc or self.last_failure_utc
        return max(0.0, (end - self.started_at_utc).total_seconds() / 60.0)


@dataclass(slots=True)
class _ServiceFlapState:
    consecutive_failures: int = 0
    consecutive_healthy: int = 0
    first_unrecovered_failure_utc: datetime | None = None
    active_incident: IncidentRecord | None = None
    recently_resolved_incident: IncidentRecord | None = None


class IncidentTracker:
    """Deduplicates flapping circuits into a single Incident until N consecutive healthy probes pass."""

    def __init__(
        self,
        breach_consecutive_failures: int = 3,
        recovery_consecutive_healthy: int = 3,
        merge_flapping_window_sec: int = 900,
    ) -> None:
        self.breach_consecutive_failures = breach_consecutive_failures
        self.recovery_consecutive_healthy = recovery_consecutive_healthy
        self.merge_flapping_window_sec = merge_flapping_window_sec
        self._states: dict[str, _ServiceFlapState] = {}
        self._seq = 0

    def observe(self, service_id: str, probe_succeeded: bool, timestamp_utc: datetime) -> IncidentRecord | None:
        st = self._states.setdefault(service_id, _ServiceFlapState())

        if not probe_succeeded:
            st.consecutive_healthy = 0
            st.consecutive_failures += 1
            if st.first_unrecovered_failure_utc is None:
                st.first_unrecovered_failure_utc = timestamp_utc

            # Re-open recently resolved incident if circuit flaps again inside merge window
            if (
                st.active_incident is None
                and st.recently_resolved_incident is not None
                and st.recently_resolved_incident.resolved_at_utc is not None
                and (timestamp_utc - st.recently_resolved_incident.resolved_at_utc).total_seconds()
                <= self.merge_flapping_window_sec
            ):
                st.active_incident = st.recently_resolved_incident
                st.active_incident.resolved_at_utc = None

            if st.active_incident is not None:
                st.active_incident.last_failure_utc = timestamp_utc
                return st.active_incident

            if st.consecutive_failures >= self.breach_consecutive_failures:
                self._seq += 1
                inc = IncidentRecord(
                    incident_id=f"INC-{self._seq:05d}",
                    service_id=service_id,
                    started_at_utc=st.first_unrecovered_failure_utc,
                    last_failure_utc=timestamp_utc,
                )
                st.active_incident = inc
                return inc
            return None

        # Probe succeeded
        st.consecutive_failures = 0
        if st.active_incident is None:
            st.first_unrecovered_failure_utc = None
            return None

        st.consecutive_healthy += 1
        if st.consecutive_healthy >= self.recovery_consecutive_healthy:
            inc = st.active_incident
            inc.resolved_at_utc = timestamp_utc
            st.recently_resolved_incident = inc
            st.active_incident = None
            st.first_unrecovered_failure_utc = None
            st.consecutive_healthy = 0
            return inc

        return st.active_incident


@dataclass(frozen=True, slots=True)
class CreditEstimate:
    eligible: bool
    matched_credit_value: float
    credit_amount: float
    credit_unit: str  # Currency code (e.g., "USD") or "service_days"
    requires_immediate_ticket_to_start_clock: bool


def estimate_service_credit(
    claimable_downtime_min: float,
    monthly_uptime_pct: float,
    contract: MonitoredServiceContract,
    single_incident_minutes: float | None = None,
) -> CreditEstimate:
    """Compute owed credit in currency (`pct_mrc` * MRC, capped) or `service_days`."""
    ticket_clock = contract.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
    unit_label = (
        "service_days"
        if contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS
        else contract.billing.currency
    )

    if (
        contract.sla_tier_mode in (SlaTierMode.BEST_EFFORT, SlaTierMode.UMBRELLA_TEMPLATE)
        or not contract.credit_rules.credit_tiers
    ):
        return CreditEstimate(
            eligible=False,
            matched_credit_value=0.0,
            credit_amount=0.0,
            credit_unit=unit_label,
            requires_immediate_ticket_to_start_clock=False,
        )

    min_cont = contract.sla_targets.min_continuous_outage_minutes
    checked_minutes = single_incident_minutes if single_incident_minutes is not None else claimable_downtime_min
    if min_cont is not None and checked_minutes < min_cont:
        return CreditEstimate(
            eligible=False,
            matched_credit_value=0.0,
            credit_amount=0.0,
            credit_unit=unit_label,
            requires_immediate_ticket_to_start_clock=ticket_clock,
        )

    best_tier_value = 0.0
    for tier in contract.credit_rules.credit_tiers:
        matched = False
        if tier.downtime_min is not None:
            within_min = claimable_downtime_min >= tier.downtime_min
            within_max = tier.downtime_max is None or claimable_downtime_min <= tier.downtime_max
            matched = within_min and within_max
        elif tier.uptime_below_pct is not None:
            matched = monthly_uptime_pct < tier.uptime_below_pct

        if matched and tier.credit_value > best_tier_value:
            best_tier_value = tier.credit_value

    if best_tier_value <= 0.0:
        return CreditEstimate(
            eligible=False,
            matched_credit_value=0.0,
            credit_amount=0.0,
            credit_unit=unit_label,
            requires_immediate_ticket_to_start_clock=ticket_clock,
        )

    if contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS:
        return CreditEstimate(
            eligible=True,
            matched_credit_value=best_tier_value,
            credit_amount=best_tier_value,
            credit_unit="service_days",
            requires_immediate_ticket_to_start_clock=ticket_clock,
        )

    capped_pct = min(best_tier_value, contract.credit_rules.monthly_credit_cap_pct)
    mrc = contract.billing.monthly_recurring_charge or 0.0
    dollar_amount = round(mrc * (capped_pct / 100.0), 2)
    return CreditEstimate(
        eligible=True,
        matched_credit_value=capped_pct,
        credit_amount=dollar_amount,
        credit_unit=contract.billing.currency,
        requires_immediate_ticket_to_start_clock=ticket_clock,
    )


def _is_us_federal_fixed_holiday(day: date) -> bool:
    fixed = {(1, 1), (6, 19), (7, 4), (11, 11), (12, 25)}
    return (day.month, day.day) in fixed


def _add_business_days(start_utc: datetime, business_days: int) -> datetime:
    cursor = start_utc
    added = 0
    while added < business_days:
        cursor += timedelta(days=1)
        if cursor.weekday() < 5 and not _is_us_federal_fixed_holiday(cursor.date()):
            added += 1
    return cursor


def compute_claim_deadlines(
    incident_end_utc: datetime,
    credit_rules: CreditRules,
) -> dict[str, datetime | None]:
    """Compute `ticket_open_deadline`, `initial_notice_deadline` (business days), and `final_claim_deadline`."""
    ticket_deadline = (
        incident_end_utc + timedelta(hours=credit_rules.ticket_open_deadline_hours)
        if credit_rules.ticket_open_deadline_hours is not None
        else None
    )
    notice_deadline = (
        _add_business_days(incident_end_utc, credit_rules.initial_notice_business_days)
        if credit_rules.initial_notice_business_days is not None
        else None
    )
    if credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH:
        if incident_end_utc.month == 12:
            next_year, next_month = incident_end_utc.year + 1, 1
        else:
            next_year, next_month = incident_end_utc.year, incident_end_utc.month + 1
        last_day = calendar.monthrange(next_year, next_month)[1]
        claim_deadline: datetime | None = datetime(next_year, next_month, last_day, 23, 59, 59, tzinfo=UTC)
    elif credit_rules.claim_window_days is not None:
        claim_deadline = incident_end_utc + timedelta(days=credit_rules.claim_window_days)
    else:
        claim_deadline = None
    return {
        "ticket_open_deadline": ticket_deadline,
        "initial_notice_deadline": notice_deadline,
        "final_claim_deadline": claim_deadline,
    }
