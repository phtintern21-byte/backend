"""User role constants and helpers."""

ROLE_DONOR = "donor"
ROLE_ADMIN = "admin"
ROLE_MANAGER = "manager"
ROLE_BLOOD_BANK = "blood_bank"

ALL_ROLES = (ROLE_DONOR, ROLE_ADMIN, ROLE_MANAGER, ROLE_BLOOD_BANK)


def resolve_user_role(user) -> str:
    """Return canonical role, falling back to legacy boolean flags."""
    role = getattr(user, "role", None)
    if role in ALL_ROLES:
        return role
    if user.is_admin:
        return ROLE_ADMIN
    if user.is_manager:
        return ROLE_MANAGER
    if getattr(user, "is_blood_bank", False):
        return ROLE_BLOOD_BANK
    return ROLE_DONOR


def set_user_role(user, role: str) -> None:
    """Set role and keep legacy boolean flags in sync."""
    if role not in ALL_ROLES:
        raise ValueError(f"Invalid role: {role}")
    user.role = role
    user.is_admin = role == ROLE_ADMIN
    user.is_manager = role == ROLE_MANAGER
    user.is_blood_bank = role == ROLE_BLOOD_BANK


def user_has_role(user, role: str) -> bool:
    return resolve_user_role(user) == role


def is_donor_user(user) -> bool:
    return resolve_user_role(user) == ROLE_DONOR
