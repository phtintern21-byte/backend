from __future__ import annotations
from typing import Iterable, List, Optional


def filter_users(
    users: Iterable,
    blood_type: Optional[str] = None,
    gender: Optional[str] = None,
    active_only: bool = True,
) -> List:
    """
    In-memory filtering for nearby users list.

    - blood_type: exact match if provided
    - gender: exact match if provided
    - active_only: assume upstream query enforced recent activity; kept for API parity

    Returns a de-duplicated list by user.id preserving order.
    """
    seen_ids = set()
    filtered: List = []
    for u in users:
        # Deduplicate by id
        uid = getattr(u, 'id', None)
        if uid in seen_ids:
            continue

        if blood_type and getattr(u, 'blood_type', None) != blood_type:
            continue
        if gender and getattr(u, 'gender', None) != gender:
            continue

        # active_only is enforced by the DB layer; we don't re-check here

        filtered.append(u)
        if uid is not None:
            seen_ids.add(uid)
    return filtered

