"""Donor eligibility rules for CodeRed."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Iterable, List, Optional, Sequence

DONATION_INTERVAL_DAYS = 56
MIN_DONOR_AGE = 18
MAX_DONOR_AGE = 65

BLOCKING_CONDITIONS = {
    "hiv": "HIV/AIDS",
    "hepatitis": "Hepatitis",
    "bleedingdisorder": "Bleeding disorder",
    "bleeding disorder": "Bleeding disorder",
}

DEFERRAL_CONDITIONS = {
    "cancer": "Cancer history",
    "heartdisease": "Heart disease",
    "heart disease": "Heart disease",
    "diabetes": "Diabetes",
    "highbp": "High blood pressure",
    "high blood pressure": "High blood pressure",
    "anemia": "Anemia",
}

NONE_VALUES = {"", "none", "no", "n/a", "na"}


@dataclass
class EligibilityResult:
    eligible: bool
    status: str
    message: str
    days_until_eligible: int = 0
    next_eligible_date: Optional[date] = None
    reasons: List[str] = field(default_factory=list)
    health_flags: List[str] = field(default_factory=list)


def _normalize_token(value: str) -> str:
    return " ".join(str(value or "").strip().lower().split())


def normalize_health_conditions(conditions: Optional[Sequence[str]]) -> List[str]:
    if not conditions:
        return []
    cleaned: List[str] = []
    for item in conditions:
        token = _normalize_token(item)
        if token and token not in NONE_VALUES:
            cleaned.append(token)
    return cleaned


def _condition_label(token: str, mapping: dict) -> str:
    if token in mapping:
        return mapping[token]
    compact = token.replace(" ", "")
    if compact in mapping:
        return mapping[compact]
    return token.replace("_", " ").title()


def _classify_conditions(conditions: Iterable[str]):
    blocking: List[str] = []
    deferral: List[str] = []
    custom: List[str] = []

    known = set(BLOCKING_CONDITIONS) | set(DEFERRAL_CONDITIONS)
    known_compact = {k.replace(" ", "") for k in known}

    for token in conditions:
        compact = token.replace(" ", "")
        if token in BLOCKING_CONDITIONS or compact in {k.replace(" ", "") for k in BLOCKING_CONDITIONS}:
            blocking.append(_condition_label(token, BLOCKING_CONDITIONS))
            continue
        if token in DEFERRAL_CONDITIONS or compact in {k.replace(" ", "") for k in DEFERRAL_CONDITIONS}:
            deferral.append(_condition_label(token, DEFERRAL_CONDITIONS))
            continue
        if token not in known and compact not in known_compact:
            custom.append(token.replace("_", " ").title())
        else:
            deferral.append(_condition_label(token, DEFERRAL_CONDITIONS))

    if custom:
        deferral.extend(custom)

    return blocking, deferral


def calculate_age(date_of_birth: Optional[date], on_date: Optional[date] = None) -> Optional[int]:
    if not date_of_birth:
        return None
    today = on_date or date.today()
    age = today.year - date_of_birth.year
    if (today.month, today.day) < (date_of_birth.month, date_of_birth.day):
        age -= 1
    return age


def donation_interval_status(last_donation_date: Optional[date], on_date: Optional[date] = None):
    today = on_date or date.today()
    if not last_donation_date:
        return True, 0, None

    days_since = (today - last_donation_date).days
    if days_since >= DONATION_INTERVAL_DAYS:
        return True, 0, None

    days_until = DONATION_INTERVAL_DAYS - days_since
    return False, days_until, today + timedelta(days=days_until)


def evaluate_donor_eligibility(
    *,
    date_of_birth: Optional[date],
    health_conditions: Optional[Sequence[str]],
    last_donation_date: Optional[date],
    on_date: Optional[date] = None,
) -> EligibilityResult:
    today = on_date or date.today()
    conditions = normalize_health_conditions(health_conditions)
    blocking, deferral = _classify_conditions(conditions)

    age = calculate_age(date_of_birth, today)
    if age is None:
        return EligibilityResult(
            eligible=False,
            status="profile_incomplete",
            message="Add your date of birth in Edit Profile to check eligibility",
            reasons=["Date of birth is required for eligibility"],
        )

    if age is not None and age < MIN_DONOR_AGE:
        return EligibilityResult(
            eligible=False,
            status="age_ineligible",
            message="Not eligible — minimum age is 18",
            reasons=[f"Current age is {age} years"],
        )

    if age is not None and age > MAX_DONOR_AGE:
        return EligibilityResult(
            eligible=False,
            status="age_ineligible",
            message="Not eligible — maximum age is 65",
            reasons=[f"Current age is {age} years"],
        )

    if blocking:
        reason_text = ", ".join(blocking)
        return EligibilityResult(
            eligible=False,
            status="health_hold",
            message=f"Not eligible — {reason_text}",
            reasons=blocking,
            health_flags=blocking,
        )

    interval_ok, days_until, next_date = donation_interval_status(last_donation_date, today)
    if not interval_ok:
        day_label = "day" if days_until == 1 else "days"
        return EligibilityResult(
            eligible=False,
            status="waiting_period",
            message=f"Eligible in {days_until} {day_label}",
            days_until_eligible=days_until,
            next_eligible_date=next_date,
            reasons=[f"Wait at least {DONATION_INTERVAL_DAYS} days between whole-blood donations"],
            health_flags=deferral,
        )

    if deferral:
        reason_text = ", ".join(deferral)
        return EligibilityResult(
            eligible=False,
            status="medical_review",
            message="Medical clearance required before donating",
            reasons=deferral,
            health_flags=deferral,
        )

    return EligibilityResult(
        eligible=True,
        status="eligible",
        message="You are eligible to donate",
        reasons=[],
    )
