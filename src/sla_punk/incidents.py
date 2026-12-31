# SPDX-License-Identifier: AGPL-3.0-or-later
"""Incident Flapping Deduplication, Business-Day Deadlines & Credit Claim Calculator."""

from __future__ import annotations

import calendar
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Any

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

    all_mins = sorted(
        {
            t.downtime_min
            for t in contract.credit_rules.credit_tiers
            if t.downtime_min is not None
        }
    )
    best_tier_value = 0.0
    for tier in contract.credit_rules.credit_tiers:
        matched = False
        if tier.downtime_min is not None:
            within_min = claimable_downtime_min >= tier.downtime_min
            if tier.downtime_max is None:
                within_max = True
            else:
                # Bridge <=1.0-minute integer transcription gaps (e.g. `1..240` followed by `241..480`)
                higher_mins = [m for m in all_mins if m > tier.downtime_max]
                if higher_mins and (higher_mins[0] - tier.downtime_max) <= 1.0:
                    within_max = claimable_downtime_min < higher_mins[0]
                else:
                    within_max = claimable_downtime_min <= tier.downtime_max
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


_WORKDAY_NAME_TO_IDX = {"MON": 0, "TUE": 1, "WED": 2, "THU": 3, "FRI": 4, "SAT": 5, "SUN": 6}


def _nth_weekday_of_month(year: int, month: int, weekday: int, nth: int) -> date:
    first = date(year, month, 1)
    offset = (weekday - first.weekday()) % 7
    return first + timedelta(days=offset + (nth - 1) * 7)


def _last_weekday_of_month(year: int, month: int, weekday: int) -> date:
    last_day = calendar.monthrange(year, month)[1]
    last = date(year, month, last_day)
    offset = (last.weekday() - weekday) % 7
    return last - timedelta(days=offset)


def _is_us_federal_holiday(day: date) -> bool:
    fixed_dates = ((1, 1), (6, 19), (7, 4), (11, 11), (12, 25))
    for m, d in fixed_dates:
        actual = date(day.year, m, d)
        observed = actual
        if actual.weekday() == 5:
            observed = actual - timedelta(days=1)
        elif actual.weekday() == 6:
            observed = actual + timedelta(days=1)
        if day in (actual, observed):
            return True
    # Check New Year's Day observed on Dec 31 of preceding year when Jan 1 falls on Saturday
    next_jan1 = date(day.year + 1, 1, 1)
    if next_jan1.weekday() == 5 and day == date(day.year, 12, 31):
        return True

    floating = {
        _nth_weekday_of_month(day.year, 1, 0, 3),   # Martin Luther King Jr. Day (3rd Mon Jan)
        _nth_weekday_of_month(day.year, 2, 0, 3),   # Washington's Birthday (3rd Mon Feb)
        _last_weekday_of_month(day.year, 5, 0),     # Memorial Day (Last Mon May)
        _nth_weekday_of_month(day.year, 9, 0, 1),   # Labor Day (1st Mon Sep)
        _nth_weekday_of_month(day.year, 10, 0, 2),  # Columbus / Indigenous Peoples' Day (2nd Mon Oct)
        _nth_weekday_of_month(day.year, 11, 3, 4),  # Thanksgiving Day (4th Thu Nov)
    }
    return day in floating


def _add_business_days(
    start_utc: datetime,
    business_days: int,
    workdays: list[str] | None = None,
    country_holidays: str = "US",
) -> datetime:
    allowed_weekdays = (
        {_WORKDAY_NAME_TO_IDX[w.strip().upper()] for w in workdays if w.strip().upper() in _WORKDAY_NAME_TO_IDX}
        if workdays
        else {0, 1, 2, 3, 4}
    ) or {0, 1, 2, 3, 4}
    check_us = country_holidays.strip().upper() == "US"
    cursor = start_utc
    added = 0
    while added < business_days:
        cursor += timedelta(days=1)
        if cursor.weekday() in allowed_weekdays and not (check_us and _is_us_federal_holiday(cursor.date())):
            added += 1
    return cursor


def compute_claim_deadlines(
    incident_end_utc: datetime,
    credit_rules: CreditRules,
    workdays: list[str] | None = None,
    country_holidays: str = "US",
) -> dict[str, datetime | None]:
    """Compute `ticket_open_deadline`, `initial_notice_deadline` (business days), and `final_claim_deadline`."""
    ticket_deadline = (
        incident_end_utc + timedelta(hours=credit_rules.ticket_open_deadline_hours)
        if credit_rules.ticket_open_deadline_hours is not None
        else None
    )
    notice_deadline = (
        _add_business_days(
            incident_end_utc,
            credit_rules.initial_notice_business_days,
            workdays=workdays,
            country_holidays=country_holidays,
        )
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


@dataclass(frozen=True, slots=True)
class MttrBreachStatus:
    breached: bool
    mttr_target_hours: float | None
    actual_hours: float
    exceeded_by_hours: float


def evaluate_mttr_breach(
    incident: IncidentRecord,
    contract: MonitoredServiceContract,
) -> MttrBreachStatus:
    """Evaluate whether an outage exceeded the carrier's Mean Time To Repair (`mttr_hours`) guarantee."""
    actual_hours = round(incident.downtime_minutes / 60.0, 4)
    target_h = contract.sla_targets.mttr_hours
    if target_h is None or actual_hours <= target_h:
        return MttrBreachStatus(
            breached=False,
            mttr_target_hours=target_h,
            actual_hours=actual_hours,
            exceeded_by_hours=0.0,
        )
    return MttrBreachStatus(
        breached=True,
        mttr_target_hours=target_h,
        actual_hours=actual_hours,
        exceeded_by_hours=round(actual_hours - target_h, 4),
    )


@dataclass(frozen=True, slots=True)
class ChronicOutageEvaluation:
    eligible_for_etf_free_termination: bool
    qualifying_incident_ids: tuple[str, ...]
    cumulative_downtime_hours: float
    trigger_reasons: tuple[str, ...]


def evaluate_chronic_outage_exit_eligibility(
    contract: MonitoredServiceContract,
    service_incidents: list[dict[str, Any]],
    anchor_utc: datetime | None = None,
) -> ChronicOutageEvaluation:
    """Evaluate whether rolling outages trigger a Chronic Outage penalty-free ETF contract termination."""
    rule = contract.credit_rules.chronic_outage_rule
    if rule is None:
        return ChronicOutageEvaluation(False, (), 0.0, ())

    now_anchor = anchor_utc or datetime.now(UTC)
    window_start = now_anchor - timedelta(days=rule.rolling_window_days)
    min_cont = contract.sla_targets.min_continuous_outage_minutes or 0.0

    qualifying_ids: list[str] = []
    total_min = 0.0
    max_single_hours = 0.0

    for row in service_incidents:
        if row.get("service_identifier") != contract.service_identifier:
            continue
        if row.get("status") == ClaimStatus.CLOSED_EXCLUDED.value:
            continue
        started = datetime.fromisoformat(str(row["started_at_utc"]))
        end_dt = datetime.fromisoformat(str(row.get("resolved_at_utc") or row["last_failure_utc"]))
        if end_dt < window_start or started > now_anchor:
            continue
        dur_min = max(0.0, (end_dt - started).total_seconds() / 60.0)
        if dur_min < min_cont:
            continue
        qualifying_ids.append(str(row["incident_id"]))
        total_min += dur_min
        max_single_hours = max(max_single_hours, dur_min / 60.0)

    cum_hours = round(total_min / 60.0, 4)
    reasons: list[str] = []
    if rule.max_qualifying_incidents is not None and len(qualifying_ids) >= rule.max_qualifying_incidents:
        reasons.append(
            f"{len(qualifying_ids)} qualifying outages within {rule.rolling_window_days}d "
            f"(trigger: >= {rule.max_qualifying_incidents})."
        )
    if (
        rule.cumulative_downtime_hours_trigger is not None
        and cum_hours >= rule.cumulative_downtime_hours_trigger
    ):
        reasons.append(
            f"{cum_hours:.2f}h cumulative downtime within {rule.rolling_window_days}d "
            f"(trigger: >= {rule.cumulative_downtime_hours_trigger:g}h)."
        )
    if (
        rule.single_outage_hours_trigger is not None
        and max_single_hours >= rule.single_outage_hours_trigger
    ):
        reasons.append(
            f"Single outage lasted {max_single_hours:.2f}h "
            f"(trigger: >= {rule.single_outage_hours_trigger:g}h)."
        )

    return ChronicOutageEvaluation(
        eligible_for_etf_free_termination=len(reasons) > 0,
        qualifying_incident_ids=tuple(qualifying_ids),
        cumulative_downtime_hours=cum_hours,
        trigger_reasons=tuple(reasons),
    )
