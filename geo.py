from __future__ import annotations

from datetime import datetime, timedelta
from math import asin, cos, radians, sin, sqrt
from typing import Iterable, List, Optional, Tuple

# Donors must share GPS within this window to appear in proximity search.
LIVE_LOCATION_MAX_AGE = timedelta(hours=12)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two points on Earth (km)."""
    r = 6371.0
    dlat = radians(lat2 - lat1)
    dlon = radians(lon2 - lon1)
    a = sin(dlat / 2) ** 2 + cos(radians(lat1)) * cos(radians(lat2)) * sin(dlon / 2) ** 2
    return r * 2 * asin(sqrt(a))


def _as_utc_naive(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.replace(tzinfo=None)
    return value


def has_live_location(
    donor,
    max_age: timedelta = LIVE_LOCATION_MAX_AGE,
    now: Optional[datetime] = None,
) -> bool:
    """True when the donor shared GPS within the freshness window."""
    updated = getattr(donor, "location_updated_at", None)
    if updated is None:
        return False
    now = _as_utc_naive(now or datetime.utcnow())
    updated = _as_utc_naive(updated)
    return (now - updated) <= max_age


def donors_within_radius(
    donors: Iterable,
    lat: float,
    lng: float,
    radius_km: float,
    *,
    live_only: bool = True,
    max_age: timedelta = LIVE_LOCATION_MAX_AGE,
) -> List[Tuple[object, float]]:
    """Return (donor, distance_km) pairs sorted by distance."""
    results: List[Tuple[object, float]] = []
    for donor in donors:
        if live_only and not has_live_location(donor, max_age=max_age):
            continue

        dlat = getattr(donor, "latitude", None)
        dlon = getattr(donor, "longitude", None)
        if dlat is None or dlon is None:
            continue
        try:
            dist = haversine_km(lat, lng, float(dlat), float(dlon))
        except (TypeError, ValueError):
            continue
        if dist <= radius_km:
            results.append((donor, dist))
    results.sort(key=lambda item: item[1])
    return results
