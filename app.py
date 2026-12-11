import os, sys
_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from uuid import uuid4
import math
import requests
from datetime import datetime, timedelta, date, timezone
from configuration import get_db, engine, Base, SessionLocal
from passlib.context import CryptContext
from models import (
    User, BloodUnit, Request as RequestModel, LoginActivity,
    BloodDrive, BloodBank, BloodDriveCollaboration, Donation,
    OutreachCampaign, OutreachRecipient, OutreachOptOut,
)
from roles import (
    ROLE_DONOR, ROLE_ADMIN, ROLE_MANAGER, ROLE_BLOOD_BANK, ALL_ROLES,
    resolve_user_role, set_user_role, user_has_role,
)
from schemas import (
    LoginRequest, RegisterRequest, UserResponse, AdminStats, BloodUnitResponse,
    RequestResponse, AdminDonorResponse, DonorSearchResult, UpdateProfileRequest,
    BloodRequestCreate, BloodRequestUpdate, ManagerStats, BloodDriveCreate,
    BloodDriveResponse, BloodDriveUpdate, BloodBankRegisterRequest,
    BloodBankUpdateRequest, BloodBankInventoryItem,
    BloodBankStatusUpdate, NearbyUsersRequest, LocationUpdateRequest,
    BloodDriveCollaborationCreate, BloodDriveCollaborationUpdate,
    AdminUserUpdateRequest, AdminUserRoleUpdate,
    DonationCreate, AdminDonationCreate, DonationUpdate, DonationResponse,
    DonationSummaryResponse, EligibilityResponse,
    OutreachCampaignCreate, OutreachOptOutCreate,
    ForgotPasswordRequest, VerifyResetCodeRequest, ResetPasswordRequest,
)
from geo import donors_within_radius, has_live_location, haversine_km
from eligibility import evaluate_donor_eligibility, DONATION_INTERVAL_DAYS
from search import filter_users
import atexit
from configuration import check_ending_drives, send_drive_acceptance_email, send_outreach_email
from urllib.parse import quote_plus
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import func, or_
from flask import Flask, Blueprint, request, jsonify, send_from_directory, g, make_response, redirect
from functools import wraps
from pydantic import ValidationError
import sys
import os
import psutil
import time
import threading

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    Base.metadata.create_all(bind=engine)
except Exception as exc:
    print(f"[codered] Database init warning: {exc}", file=sys.stderr)

_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
_FRONTEND_CANDIDATES = (
    os.path.join(_BACKEND_DIR, "frontend"),
    os.path.abspath(os.path.join(_BACKEND_DIR, "..", "frontend")),
)
FRONTEND_DIR = next(
    (path for path in _FRONTEND_CANDIDATES if os.path.isdir(path)),
    _FRONTEND_CANDIDATES[0],
)

app = Flask(__name__, static_folder=None)
app.url_map.strict_slashes = False
api_bp = Blueprint("api", __name__)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

from session_manager import session_store, SessionStore

# Map TokentoID and TokenStorage to session_store for backward compatibility
TokentoID = session_store
TokenStorage = session_store

def _is_https_request():
    """Detect HTTPS both directly and behind reverse proxies (cPanel/Nginx/Cloudflare)."""
    if request.is_secure or (request.scheme or "").lower() == "https":
        return True
    forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    if forwarded_proto == "https":
        return True
    if request.headers.get("X-Forwarded-Ssl", "").strip().lower() == "on":
        return True
    if request.headers.get("X-Url-Scheme", "").strip().lower() == "https":
        return True
    return False


def _extract_session_token():
    """Extract session token from cookies or Authorization header."""
    for key in ("token", "session_token"):
        val = request.cookies.get(key)
        if val and val.strip():
            return val.strip()
    auth = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    if auth:
        return auth
    return None


def _session_unauthorized_response(reason="missing"):
    """Return 401 with structured JSON and delete cookies if expired."""
    is_expired = reason == "expired"
    resp = make_response(jsonify({
        "detail": "Session expired" if is_expired else "Not authenticated",
        "code": "SESSION_EXPIRED" if is_expired else "UNAUTHORIZED",
        "authenticated": False,
    }), 401)
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    if is_expired:
        cookie_secure = _is_https_request()
        resp.delete_cookie("token", path="/", httponly=True, samesite="Lax", secure=cookie_secure)
        resp.delete_cookie("token", path="/")
        resp.delete_cookie("session_token", path="/", httponly=True, samesite="Lax", secure=cookie_secure)
        resp.delete_cookie("session_token", path="/")
    return resp

_process = psutil.Process(os.getpid())
_process.cpu_percent()  # prime for non-blocking cpu_percent() reads

_network_tracker = {"bytes": 0, "time": None, "lock": threading.Lock()}


# ── Flask helpers ──────────────────────────────────────────────────────

def get_db_session():
    if "db" not in g:
        g.db = SessionLocal()
    return g.db


@app.teardown_appcontext
def teardown_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def error_response(detail, status_code=400):
    return jsonify({"detail": detail}), status_code


def with_db(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        db = get_db_session()
        return f(db=db, *args, **kwargs)
    return wrapper


def parse_body(model_class):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            try:
                data = model_class.model_validate(request.get_json(silent=True) or {})
            except ValidationError as e:
                msg = e.errors()[0].get("msg", "Invalid request")
                return error_response(str(msg), 422)
            return f(*args, data=data, **kwargs)
        return wrapper
    return decorator


def require_user(f):
    @wraps(f)
    @with_db
    def wrapper(*args, db, **kwargs):
        token = _extract_session_token()
        is_valid, reason, session = session_store.validate_session(token)
        if not is_valid or not session:
            return _session_unauthorized_response(reason)
        user = db.get(User, session.user_id) if hasattr(db, "get") else db.query(User).get(session.user_id)
        if not user:
            session_store.destroy_session(token)
            return error_response("User not found", 404)
        return f(user=user, db=db, *args, **kwargs)
    return wrapper


def _serialize_user(user):
    role = resolve_user_role(user)
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "phone_number": user.phone_number,
        "blood_type": user.blood_type,
        "date_of_birth": user.date_of_birth.isoformat() if user.date_of_birth else None,
        "gender": user.gender,
        "address": user.address,
        "city": user.city,
        "state": user.state,
        "postal_code": user.postal_code,
        "health_conditions": user.health_conditions or [],
        "role": role,
        "is_admin": role == ROLE_ADMIN,
        "is_manager": role == ROLE_MANAGER,
        "is_blood_bank": role == ROLE_BLOOD_BANK,
        "last_donated": user.last_donated.isoformat() if user.last_donated else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "latitude": float(user.latitude) if user.latitude is not None else None,
        "longitude": float(user.longitude) if user.longitude is not None else None,
        "location_updated_at": user.location_updated_at.isoformat() if user.location_updated_at else None,
    }


def _donor_users_query(db):
    return db.query(User).filter(
        User.role == ROLE_DONOR,
        User.is_admin == False,
        User.is_manager == False,
        User.is_blood_bank == False,
    )


def _get_requesting_admin(db):
    token = _extract_session_token()
    is_valid, _, session = session_store.validate_session(token)
    if not is_valid or not session:
        return None
    user = db.query(User).get(session.user_id)
    if not user or not user_has_role(user, ROLE_ADMIN):
        return None
    return user


def _admin_user_json(user):
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "phone_number": user.phone_number,
        "blood_type": user.blood_type,
        "role": resolve_user_role(user),
        "city": user.city,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def _invalidate_user_tokens(user_id):
    session_store.destroy_user_sessions(user_id)


def _count_admins(db):
    return db.query(User).filter(User.role == ROLE_ADMIN).count()


DONATION_INTERVAL_DAYS = DONATION_INTERVAL_DAYS
DONATION_STATUSES = {"scheduled", "completed", "cancelled", "pending_verification"}


def _eligibility_for_user(user, last_donation_date=None):
    last_date = last_donation_date
    if last_date is None and user.last_donated:
        last_date = user.last_donated
    return evaluate_donor_eligibility(
        date_of_birth=user.date_of_birth,
        health_conditions=user.health_conditions or [],
        last_donation_date=last_date,
    )


def _eligibility_payload(user, last_donation_date=None):
    result = _eligibility_for_user(user, last_donation_date)
    return EligibilityResponse(
        eligible=result.eligible,
        status=result.status,
        message=result.message,
        days_until_eligible=result.days_until_eligible,
        next_eligible_date=result.next_eligible_date,
        reasons=result.reasons,
        health_flags=result.health_flags,
        last_donation_date=last_donation_date or user.last_donated,
        donation_interval_days=DONATION_INTERVAL_DAYS,
    )


def _latest_completed_donation_date(db, user_id):
    return db.query(func.max(Donation.donation_date)).filter(
        Donation.user_id == user_id,
        Donation.status == "completed",
    ).scalar()


def _sync_user_last_donated(db, user_id):
    latest = _latest_completed_donation_date(db, user_id)
    user = db.query(User).get(user_id)
    if user:
        user.last_donated = latest


def _serialize_donation(donation, donor_name=None):
    payload = DonationResponse.model_validate(donation).model_dump(mode="json")
    if donor_name:
        payload["donor_name"] = donor_name
    is_completed = (donation.status == "completed")
    payload["is_verified"] = is_completed
    d_year = donation.donation_date.year if donation.donation_date else datetime.utcnow().year
    if is_completed:
        payload["certificate_id"] = f"CR-CERT-{d_year}-{donation.id:05d}"
        if not payload.get("verified_by"):
            payload["verified_by"] = "Dr. S. Sharma (Medical Officer)"
    else:
        payload["certificate_id"] = None
    return payload


def _donation_summary_for_user(db, user):
    user_id = user.id
    completed = db.query(Donation).filter(
        Donation.user_id == user_id,
        Donation.status == "completed",
    )
    total_completed = completed.count()
    total_units = db.query(func.coalesce(func.sum(Donation.units_donated), 0)).filter(
        Donation.user_id == user_id,
        Donation.status == "completed",
    ).scalar() or 0
    last_date = _latest_completed_donation_date(db, user_id) or user.last_donated
    upcoming = db.query(Donation).filter(
        Donation.user_id == user_id,
        Donation.status == "scheduled",
        Donation.donation_date >= date.today(),
    ).count()
    pending = db.query(Donation).filter(
        Donation.user_id == user_id,
        Donation.status == "pending_verification",
    ).count()
    eligibility = _eligibility_for_user(user, last_date)
    return DonationSummaryResponse(
        total_donations=total_completed,
        completed_donations=total_completed,
        upcoming_donations=upcoming,
        pending_verifications=pending,
        last_donation_date=last_date,
        total_units_donated=int(total_units),
        eligible=eligibility.eligible,
        days_until_eligible=eligibility.days_until_eligible,
        eligibility_status=eligibility.status,
        eligibility_message=eligibility.message,
        eligibility_reasons=eligibility.reasons,
        next_eligible_date=eligibility.next_eligible_date,
        health_flags=eligibility.health_flags,
    )


def _donation_counts_for_donors(db, donor_ids):
    if not donor_ids:
        return {}, {}
    completed_rows = db.query(
        Donation.user_id,
        func.count(Donation.id),
    ).filter(
        Donation.user_id.in_(donor_ids),
        Donation.status == "completed",
    ).group_by(Donation.user_id).all()
    upcoming_rows = db.query(
        Donation.user_id,
        func.count(Donation.id),
    ).filter(
        Donation.user_id.in_(donor_ids),
        Donation.status == "scheduled",
        Donation.donation_date >= date.today(),
    ).group_by(Donation.user_id).all()
    completed_map = {uid: count for uid, count in completed_rows}
    upcoming_map = {uid: count for uid, count in upcoming_rows}
    return completed_map, upcoming_map


def require_admin(f):
    @wraps(f)
    @with_db
    def wrapper(*args, db, **kwargs):
        token = _extract_session_token()
        is_valid, reason, session = session_store.validate_session(token)
        if not is_valid or not session:
            return _session_unauthorized_response(reason)
        user = db.get(User, session.user_id) if hasattr(db, "get") else db.query(User).get(session.user_id)
        if not user or not user_has_role(user, ROLE_ADMIN):
            return error_response("Admins only", 403)
        return f(db=db, *args, **kwargs)
    return wrapper


def require_admin_or_manager(f):
    @wraps(f)
    @with_db
    def wrapper(*args, db, **kwargs):
        token = _extract_session_token()
        is_valid, reason, session = session_store.validate_session(token)
        if not is_valid or not session:
            return _session_unauthorized_response(reason)
        user = db.get(User, session.user_id) if hasattr(db, "get") else db.query(User).get(session.user_id)
        if not user or (not user_has_role(user, ROLE_ADMIN) and not user_has_role(user, ROLE_MANAGER)):
            return error_response("Admins or managers only", 403)
        return f(db=db, *args, **kwargs)
    return wrapper


def require_blood_bank(f):
    @wraps(f)
    @with_db
    def wrapper(*args, db, **kwargs):
        token = _extract_session_token()
        is_valid, reason, session = session_store.validate_session(token)
        if not is_valid or not session:
            return _session_unauthorized_response(reason)
        user = db.get(User, session.user_id) if hasattr(db, "get") else db.query(User).get(session.user_id)
        if not user or not user_has_role(user, ROLE_BLOOD_BANK):
            return error_response("Blood bank account required", 403)
        bank = db.query(BloodBank).filter(BloodBank.user_id == user.id).first()
        if not bank:
            return error_response("Blood bank profile not found", 404)
        return f(user=user, bank=bank, db=db, *args, **kwargs)
    return wrapper


def _blood_bank_json(bank, user=None):
    data = {
        "id": bank.id,
        "user_id": bank.user_id,
        "facility_name": bank.facility_name,
        "license_number": bank.license_number,
        "contact_person": bank.contact_person,
        "phone": bank.phone,
        "email": user.email if user else None,
        "address": bank.address,
        "city": bank.city,
        "state": bank.state,
        "postal_code": bank.postal_code,
        "operating_hours": bank.operating_hours,
        "description": bank.description,
        "status": bank.status,
        "created_at": bank.created_at.isoformat() if bank.created_at else None,
    }
    return data


BLOOD_TYPES = ["A+", "A-", "B+", "B-", "O+", "O-", "AB+", "AB-"]
DEFAULT_MIN_THRESHOLD = 10


def _compute_need_level(units_available, min_threshold):
    threshold = max(min_threshold or DEFAULT_MIN_THRESHOLD, 1)
    shortage = max(0, threshold - (units_available or 0))
    if units_available == 0:
        return "critical", shortage
    ratio = units_available / threshold
    if ratio < 0.2:
        return "critical", shortage
    if ratio < 0.5:
        return "high", shortage
    if ratio < 1.0:
        return "moderate", shortage
    return "adequate", 0


def _inventory_item_json(item, pending_demand=0):
    units = item.units_available or 0
    threshold = item.min_threshold if item.min_threshold is not None else DEFAULT_MIN_THRESHOLD
    need_level, shortage = _compute_need_level(units, threshold)
    providing = units if (item.status or "available") == "available" else 0
    return {
        "id": item.id,
        "blood_type": item.blood_type,
        "units_available": units,
        "units_providing": providing,
        "min_threshold": threshold,
        "shortage": shortage,
        "need_level": need_level,
        "pending_requests_demand": pending_demand,
        "expiry_date": item.expiry_date.isoformat() if item.expiry_date else None,
        "status": item.status,
        "last_updated": item.last_updated.isoformat() if item.last_updated else None,
    }


def _pending_request_demand(db):
    rows = (
        db.query(RequestModel.blood_type, func.sum(RequestModel.units_required))
        .filter(RequestModel.status.in_(["pending", "approved", "in_progress"]))
        .group_by(RequestModel.blood_type)
        .all()
    )
    return {blood_type: int(total or 0) for blood_type, total in rows}


def _build_blood_type_overview(db, bank):
    inventory = {
        item.blood_type: item
        for item in db.query(BloodUnit).filter(BloodUnit.blood_bank_id == bank.id).all()
    }
    demand = _pending_request_demand(db)
    overview = []
    for blood_type in BLOOD_TYPES:
        item = inventory.get(blood_type)
        if item:
            overview.append(_inventory_item_json(item, demand.get(blood_type, 0)))
        else:
            threshold = DEFAULT_MIN_THRESHOLD
            need_level, shortage = _compute_need_level(0, threshold)
            overview.append({
                "id": None,
                "blood_type": blood_type,
                "units_available": 0,
                "units_providing": 0,
                "min_threshold": threshold,
                "shortage": shortage,
                "need_level": need_level,
                "pending_requests_demand": demand.get(blood_type, 0),
                "expiry_date": None,
                "status": "available",
                "last_updated": None,
            })
    return overview


def _collaboration_json(collab, drive=None):
    data = {
        "id": collab.id,
        "blood_drive_id": collab.blood_drive_id,
        "blood_bank_id": collab.blood_bank_id,
        "role": collab.role,
        "blood_types": collab.blood_types or [],
        "units_committed": collab.units_committed or 0,
        "status": collab.status,
        "notes": collab.notes,
        "created_at": collab.created_at.isoformat() if collab.created_at else None,
    }
    if drive:
        data["drive"] = BloodDriveResponse.model_validate(drive).model_dump(mode="json")
    return data


def _int_arg(name, default, min_val=None, max_val=None):
    raw = request.args.get(name, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    if min_val is not None:
        value = max(min_val, value)
    if max_val is not None:
        value = min(max_val, value)
    return value


def _float_arg(name, default, min_val=None, max_val=None):
    raw = request.args.get(name, default)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = default
    if min_val is not None:
        value = max(min_val, value)
    if max_val is not None:
        value = min(max_val, value)
    return value


def _optional_float_arg(name):
    raw = request.args.get(name)
    if raw is None or raw == "":
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _donor_search_payload(donor, distance_km=None):
    data = DonorSearchResult.model_validate(donor).model_dump(mode="json")
    if distance_km is not None:
        data["distance_km"] = round(distance_km, 2)

    is_live = has_live_location(donor)
    data["is_live_location"] = is_live

    city = (donor.city or "").strip()
    state = (donor.state or "").strip()
    address = (donor.address or "").strip()
    postal = (donor.postal_code or "").strip()

    # Determine area and clean city/state
    area = address
    if area and city and area.lower() == city.lower():
        area = ""

    # Build clean location parts from available registered fields without duplicating city/state
    loc_parts = []
    if area:
        loc_parts.append(area)
    if city and not any(city.lower() in p.lower() for p in loc_parts):
        loc_parts.append(city)
    if state and not any(state.lower() in p.lower() for p in loc_parts):
        loc_parts.append(state)
    if postal and not any(postal in p for p in loc_parts):
        loc_parts.append(postal)

    formatted_location = ", ".join(loc_parts) if loc_parts else None
    has_coords = donor.latitude is not None and donor.longitude is not None

    if is_live:
        data["location_type"] = "live"
        if not formatted_location and has_coords:
            formatted_location = f"Live Coordinates ({float(donor.latitude):.3f}, {float(donor.longitude):.3f})"
    elif formatted_location or has_coords:
        data["location_type"] = "registered"
        if not formatted_location and has_coords:
            formatted_location = f"Saved Coordinates ({float(donor.latitude):.3f}, {float(donor.longitude):.3f})"
    else:
        data["location_type"] = "unavailable"

    data["location"] = formatted_location or None
    data["area"] = area or None
    data["city"] = city or None
    data["state"] = state or None
    data["postal_code"] = postal or None

    return data


# ── helpers ────────────────────────────────────────────────────────────

def _build_full_address(address, city, state, postal_code):
    parts = [p for p in [address, city, state, postal_code] if p]
    return ", ".join(parts)


def _geocode_google(address):
    if not address:
        return None, None
    api_key = os.getenv("GOOGLE_MAPS_API_KEY", "")
    if api_key:
        try:
            resp = requests.get(
                "https://maps.googleapis.com/maps/api/geocode/json",
                params={"address": address, "key": api_key},
                timeout=10,
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("status") == "OK":
                loc = (data.get("results") or [{}])[0].get("geometry", {}).get("location") or {}
                lat = loc.get("lat")
                lng = loc.get("lng")
                if lat is not None and lng is not None:
                    return float(lat), float(lng)
        except Exception:
            pass

    # Fallback to OpenStreetMap Nominatim geocoding when Google key is unset or unavailable
    try:
        resp = requests.get(
            "https://nominatim.openstreetmap.org/search",
            params={"format": "json", "limit": 1, "q": address},
            headers={"User-Agent": "CodeRedApp/1.0"},
            timeout=8,
        )
        resp.raise_for_status()
        items = resp.json()
        if isinstance(items, list) and items:
            lat = items[0].get("lat")
            lng = items[0].get("lon")
            if lat is not None and lng is not None:
                return float(lat), float(lng)
    except Exception:
        pass
    return None, None


# ── System Monitoring Functions ───────────────────────────────────────────

def _get_network_metrics():
    """Return cumulative network I/O (MB) and current throughput (MB/s) via psutil."""
    with _network_tracker["lock"]:
        try:
            counters = psutil.net_io_counters()
            if counters is None:
                return 0.0, 0.0

            total_bytes = counters.bytes_sent + counters.bytes_recv
            now = time.monotonic()
            speed_mb = 0.0

            if _network_tracker["time"] is not None:
                elapsed = now - _network_tracker["time"]
                if elapsed > 0:
                    delta_bytes = total_bytes - _network_tracker["bytes"]
                    speed_mb = max(0.0, (delta_bytes / elapsed) / (1024 * 1024))

            _network_tracker["bytes"] = total_bytes
            _network_tracker["time"] = now
            return round(total_bytes / (1024 * 1024), 2), round(speed_mb, 2)
        except (psutil.Error, AttributeError, OSError):
            return 0.0, 0.0


def get_system_metrics():
    try:
        cpu_count = psutil.cpu_count() or 1

        cpu_percent = _process.cpu_percent()
        if cpu_percent == 0.0:
            cpu_percent = _process.cpu_percent(interval=0.1)

        memory_info = _process.memory_info()
        ram_used_mb = memory_info.rss / (1024 * 1024)
        ram_percent = _process.memory_percent()

        system_memory = psutil.virtual_memory()
        ram_total_mb = system_memory.total / (1024 * 1024)

        network_mb_total, network_speed_mb = _get_network_metrics()

        return {
            "cpu_percent": round(cpu_percent, 2),
            "cpu_usage_cores": round(cpu_percent / 100 * cpu_count, 2),
            "cpu_total_cores": cpu_count,
            "ram_percent": round(ram_percent, 2),
            "ram_mb": round(ram_used_mb, 2),
            "ram_total_mb": round(ram_total_mb, 2),
            "network_mb": network_mb_total,
            "network_speed_mb": network_speed_mb,
            "timestamp": datetime.utcnow().isoformat(),
        }
    except Exception as e:
        print(f"Error getting CodeRed project metrics: {e}")
        return {
            "cpu_percent": 0,
            "cpu_usage_cores": 0,
            "cpu_total_cores": 1,
            "ram_percent": 0,
            "ram_mb": 0,
            "ram_total_mb": 0,
            "network_mb": 0,
            "network_speed_mb": 0,
            "timestamp": datetime.utcnow().isoformat(),
        }


# ── API routes ─────────────────────────────────────────────────────────

@api_bp.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "codered-api"})


@api_bp.route("/register", methods=["POST"])
@with_db
@parse_body(RegisterRequest)
def register(db, data):
    if db.query(User).filter(User.email == data.email).first():
        return error_response("Email already registered", 400)

    if len(data.password) < 8:
        return error_response("Password must be at least 8 characters", 400)

    new_user = User(
        full_name=data.full_name,
        email=data.email,
        phone_number=data.phone_number,
        password_hash=pwd_context.hash(data.password),
        blood_type=data.blood_type,
        address=data.address,
        city=data.city,
        state=data.state,
        postal_code=data.postal_code,
        date_of_birth=data.date_of_birth,
        gender=data.gender,
        health_conditions=data.health_conditions or [],
        created_at=datetime.utcnow(),
    )
    set_user_role(new_user, ROLE_DONOR)

    try:
        if data.latitude is not None and data.longitude is not None:
            new_user.latitude = str(float(data.latitude))
            new_user.longitude = str(float(data.longitude))
            new_user.location_updated_at = datetime.utcnow()
        else:
            full_addr = _build_full_address(data.address, data.city, data.state, data.postal_code)
            lat, lng = _geocode_google(full_addr)
            if lat is not None and lng is not None:
                new_user.latitude = str(lat)
                new_user.longitude = str(lng)
    except Exception:
        pass

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    # Immediately send welcome email to newly registered donor
    try:
        from email_service import trigger_welcome_email
        trigger_welcome_email(new_user, db)
    except Exception as email_err:
        print(f"[Register] Welcome email notice: {email_err}")

    return jsonify({"message": "Registration successful", "user_id": new_user.id})


@api_bp.route("/login", methods=["POST"])
@with_db
@parse_body(LoginRequest)
def login(db, data):
    user = db.query(User).filter(User.email == data.email).first()
    client_ip = request.remote_addr

    if not user:
        try:
            db.add(LoginActivity(
                user_id=None,
                login_time=datetime.utcnow(),
                ip_address=client_ip,
                status="failed",
                location=None,
            ))
            db.commit()
        except Exception:
            db.rollback()
        return error_response("Invalid Credentials", 400)

    if not pwd_context.verify(data.password, user.password_hash):
        try:
            db.add(LoginActivity(
                user_id=user.id,
                login_time=datetime.utcnow(),
                ip_address=client_ip,
                status="failed",
                location=None,
            ))
            db.commit()
        except Exception:
            db.rollback()
        return error_response("Invalid Credentials", 400)

    role = resolve_user_role(user)
    user_agent = request.headers.get("User-Agent")
    session = session_store.create_session(
        user_id=user.id,
        role=role,
        email=user.email,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    new_token = session.session_id

    try:
        db.add(LoginActivity(
            user_id=user.id,
            login_time=datetime.now(timezone.utc),
            ip_address=client_ip,
            status="success",
            location=None,
        ))
        db.commit()
    except Exception:
        db.rollback()

    # Automatically send login security notification to the user's registered email on EVERY login
    def _dispatch_login_email(u_id, ip, ua):
        try:
            from configuration import SessionLocal
            from email_service import trigger_login_notification_email
            async_db = SessionLocal()
            try:
                target_user = async_db.get(User, u_id) if hasattr(async_db, "get") else async_db.query(User).get(u_id)
                if target_user:
                    ok, msg = trigger_login_notification_email(target_user, async_db, client_ip=ip, user_agent=ua)
                    print(f"[Login] Login notification email to {target_user.email}: {ok} ({msg})")
            finally:
                async_db.close()
        except Exception as email_err:
            print(f"[Login] Notice - login notification email: {email_err}")

    threading.Thread(target=_dispatch_login_email, args=(user.id, client_ip, user_agent), daemon=True).start()

    body = _serialize_user(user)
    body["token"] = new_token
    body["session_token"] = new_token
    body["session_expires_in"] = session_store.idle_timeout
    resp = make_response(jsonify(body))
    cookie_secure = _is_https_request()
    resp.set_cookie(
        "token",
        new_token,
        httponly=True,
        samesite="Lax",
        secure=cookie_secure,
        max_age=session_store.max_lifetime,
        path="/",
    )
    resp.set_cookie(
        "session_token",
        new_token,
        httponly=True,
        samesite="Lax",
        secure=cookie_secure,
        max_age=session_store.max_lifetime,
        path="/",
    )
    return resp


# Persistent file storage for active password reset verification codes
RESET_TOKENS_FILE = os.path.join(os.path.dirname(__file__), "reset_tokens.json")
PasswordResetTokens = {}

def _load_tokens_dict():
    try:
        if os.path.exists(RESET_TOKENS_FILE) and os.path.getsize(RESET_TOKENS_FILE) > 0:
            with open(RESET_TOKENS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}

def _get_reset_token(email: str):
    clean = email.strip().lower()
    if clean in PasswordResetTokens:
        return PasswordResetTokens[clean]
    try:
        data = _load_tokens_dict()
        if clean in data:
            item = data[clean]
            record = {
                "otp": item["otp"],
                "expires_at": datetime.fromisoformat(item["expires_at"]),
                "attempts": item.get("attempts", 0)
            }
            PasswordResetTokens[clean] = record
            return record
    except Exception:
        pass
    return None

def _save_reset_token(email: str, otp: str, expires_at: datetime, attempts: int = 0):
    clean = email.strip().lower()
    record = {"otp": otp, "expires_at": expires_at, "attempts": attempts}
    PasswordResetTokens[clean] = record
    try:
        existing = _load_tokens_dict()
        existing[clean] = {"otp": otp, "expires_at": expires_at.isoformat(), "attempts": attempts}
        with open(RESET_TOKENS_FILE, "w", encoding="utf-8") as f:
            json.dump(existing, f)
    except Exception as e:
        print(f"[ResetTokens] Save error: {e}")

def _remove_reset_token(email: str):
    clean = email.strip().lower()
    PasswordResetTokens.pop(clean, None)
    try:
        existing = _load_tokens_dict()
        if clean in existing:
            existing.pop(clean, None)
            with open(RESET_TOKENS_FILE, "w", encoding="utf-8") as f:
                json.dump(existing, f)
    except Exception as e:
        print(f"[ResetTokens] Remove error: {e}")


@api_bp.route("/forgot-password", methods=["POST"])
@app.route("/api/forgot-password", methods=["POST"])
@app.route("/api/auth/forgot-password", methods=["POST"])
@with_db
@parse_body(ForgotPasswordRequest)
def forgot_password(db, data):
    clean_email = data.email.strip().lower()
    user = db.query(User).filter(func.lower(User.email) == clean_email).first()
    if not user:
        return error_response("No account found with this email address. Please check your spelling.", 404)

    import secrets
    otp = f"{secrets.randbelow(900000) + 100000:06d}"
    expires_at = datetime.utcnow() + timedelta(minutes=15)
    _save_reset_token(clean_email, otp, expires_at, 0)

    try:
        from email_service import trigger_password_reset_email
        trigger_password_reset_email(user, otp, db)
    except Exception as e:
        print(f"[ForgotPassword] Email dispatch error: {e}")

    return jsonify({
        "message": f"Verification code sent to {clean_email}",
        "email": clean_email
    })


@api_bp.route("/reset-token-debug", methods=["GET"])
@app.route("/api/reset-token-debug", methods=["GET"])
def get_reset_token_debug():
    if request.remote_addr not in ("127.0.0.1", "::1", "localhost"):
        return error_response("Forbidden", 403)
    email = (request.args.get("email") or "").strip().lower()
    rec = _get_reset_token(email)
    if not rec:
        return error_response("Not found", 404)
    return jsonify({"email": email, "otp": rec["otp"]})


@api_bp.route("/verify-reset-code", methods=["POST"])
@app.route("/api/verify-reset-code", methods=["POST"])
@app.route("/api/auth/verify-reset-code", methods=["POST"])
@parse_body(VerifyResetCodeRequest)
def verify_reset_code(data):
    clean_email = data.email.strip().lower()
    record = _get_reset_token(clean_email)
    if not record:
        return error_response("No active password reset request found for this email. Please request a new code.", 400)

    if datetime.utcnow() > record["expires_at"]:
        _remove_reset_token(clean_email)
        return error_response("Verification code has expired. Please request a new code.", 400)

    if record.get("attempts", 0) >= 5:
        _remove_reset_token(clean_email)
        return error_response("Too many incorrect attempts. Please request a new code.", 429)

    if record["otp"] != data.otp.strip():
        _save_reset_token(clean_email, record["otp"], record["expires_at"], record.get("attempts", 0) + 1)
        return error_response("Invalid verification code. Please check your email and try again.", 400)

    return jsonify({"message": "Verification code is valid", "verified": True})


@api_bp.route("/reset-password", methods=["POST"])
@app.route("/api/reset-password", methods=["POST"])
@app.route("/api/auth/reset-password", methods=["POST"])
@with_db
@parse_body(ResetPasswordRequest)
def reset_password(db, data):
    clean_email = data.email.strip().lower()
    record = _get_reset_token(clean_email)
    if not record:
        return error_response("No active password reset request found. Please request a new code.", 400)

    if datetime.utcnow() > record["expires_at"]:
        _remove_reset_token(clean_email)
        return error_response("Verification code has expired. Please request a new code.", 400)

    if record["otp"] != data.otp.strip():
        _save_reset_token(clean_email, record["otp"], record["expires_at"], record.get("attempts", 0) + 1)
        return error_response("Invalid verification code.", 400)

    if len(data.new_password) < 8:
        return error_response("Password must be at least 8 characters long", 400)

    user = db.query(User).filter(func.lower(User.email) == clean_email).first()
    if not user:
        return error_response("User account not found", 404)

    user.password_hash = pwd_context.hash(data.new_password)
    db.commit()

    # Clear used token
    _remove_reset_token(clean_email)

    # Invalidate existing sessions for this user
    to_remove = [t for t, uid in TokentoID.items() if uid == user.id]
    for t in to_remove:
        TokentoID.pop(t, None)
        while t in TokenStorage:
            try:
                TokenStorage.remove(t)
            except ValueError:
                break

    try:
        from email_service import trigger_password_reset_success_email
        trigger_password_reset_success_email(user, db)
    except Exception as e:
        print(f"[ResetPassword] Confirmation email notice: {e}")

    return jsonify({"message": "Password has been successfully reset! You can now log in."})


@api_bp.route("/me", methods=["GET"])
@with_db
def get_me(db):
    token = _extract_session_token()
    is_valid, reason, session = session_store.validate_session(token)
    if not is_valid or not session:
        return _session_unauthorized_response(reason)

    user = db.query(User).filter(User.id == session.user_id).first()
    if not user:
        session_store.destroy_session(token)
        resp = make_response(jsonify({"detail": "User not found", "authenticated": False}), 401)
        resp.delete_cookie("token", path="/")
        resp.delete_cookie("session_token", path="/")
        return resp

    user_data = _serialize_user(user)
    user_data["authenticated"] = True
    user_data["session_expires_in"] = session_store.idle_timeout
    resp = make_response(jsonify(user_data))
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp


@api_bp.route("/me/eligibility", methods=["GET"])
@require_user
def get_my_eligibility(user, db):
    last_date = _latest_completed_donation_date(db, user.id) or user.last_donated
    payload = _eligibility_payload(user, last_date)
    return jsonify(payload.model_dump(mode="json"))


@api_bp.route("/me/location", methods=["PATCH"])
@require_user
def update_my_location(user, db):
    try:
        payload = LocationUpdateRequest.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    if payload.active is False:
        try:
            user.location_updated_at = None
            db.add(user)
            db.commit()
            db.refresh(user)
            return jsonify({
                "message": "Live location sharing paused",
                "active": False,
                "latitude": float(user.latitude) if user.latitude is not None else None,
                "longitude": float(user.longitude) if user.longitude is not None else None,
                "location_updated_at": None,
            })
        except Exception as e:
            db.rollback()
            return error_response(str(e), 400)

    if payload.latitude is None or payload.longitude is None:
        return error_response("Latitude and longitude are required", 422)

    if not (
        math.isfinite(payload.latitude)
        and math.isfinite(payload.longitude)
        and -90 <= payload.latitude <= 90
        and -180 <= payload.longitude <= 180
    ):
        return error_response("Invalid coordinates", 422)

    try:
        user.latitude = round(float(payload.latitude), 6)
        user.longitude = round(float(payload.longitude), 6)
        user.location_updated_at = datetime.utcnow()
        db.add(user)
        db.commit()
        db.refresh(user)
        return jsonify({
            "message": "Location updated",
            "active": True,
            "latitude": float(user.latitude),
            "longitude": float(user.longitude),
            "location_updated_at": user.location_updated_at.isoformat() if user.location_updated_at else None,
        })
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/me", methods=["PATCH"])
@with_db
def update_me(db):
    token = _extract_session_token()
    is_valid, reason, session = session_store.validate_session(token)
    if not is_valid or not session:
        return _session_unauthorized_response(reason)

    try:
        payload = UpdateProfileRequest.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    user = db.query(User).get(session.user_id)
    if not user:
        return error_response("User not found", 404)

    editable_fields = [
        "full_name", "phone_number", "address", "city", "state",
        "postal_code", "gender", "date_of_birth", "health_conditions",
    ]

    try:
        addr_changed = any(
            getattr(payload, f) is not None
            for f in ("address", "city", "state", "postal_code")
        )
        for field in editable_fields:
            value = getattr(payload, field)
            if value is not None:
                setattr(user, field, value)
        if addr_changed:
            full_addr = _build_full_address(user.address, user.city, user.state, user.postal_code)
            g_lat, g_lng = _geocode_google(full_addr)
            if g_lat is not None and g_lng is not None:
                user.latitude = round(float(g_lat), 6)
                user.longitude = round(float(g_lng), 6)
        db.add(user)
        db.commit()
        db.refresh(user)
        return jsonify(_serialize_user(user))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/logout", methods=["GET", "POST"])
@app.route("/logout", methods=["GET", "POST"])
@app.route("/api/logout", methods=["GET", "POST"])
@with_db
def logout(db=None):
    token = _extract_session_token()
    if token:
        session_store.destroy_session(token)

    resp = make_response(jsonify({"message": "Logged out successfully", "authenticated": False}))
    # Ensure immediate cache invalidation and browser history eviction
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    resp.headers["Clear-Site-Data"] = '"cache"'

    cookie_secure = _is_https_request()
    # Multi-scope cookie deletion matching set_cookie attributes
    resp.delete_cookie("token", path="/", httponly=True, samesite="Lax", secure=cookie_secure)
    resp.delete_cookie("token", path="/")
    resp.delete_cookie("token")
    resp.delete_cookie("session_token", path="/", httponly=True, samesite="Lax", secure=cookie_secure)
    resp.delete_cookie("session_token", path="/")
    resp.delete_cookie("session_token")
    resp.set_cookie("token", "", expires=0, max_age=0, path="/", httponly=True, samesite="Lax", secure=cookie_secure)
    resp.set_cookie("session_token", "", expires=0, max_age=0, path="/")
    return resp


@api_bp.route("/admin/stats", methods=["GET"])
@require_admin
def admin_stats(db):
    total_donors = _donor_users_query(db).count()
    active_donors = _donor_users_query(db).filter(User.last_donated.isnot(None)).count()

    total_units = db.query(func.sum(BloodUnit.units_available)).scalar() or 0
    expired_units = db.query(BloodUnit).filter(BloodUnit.status == "expired").count()
    pending_tests = db.query(BloodUnit).filter(BloodUnit.status == "pending_test").count()

    total_drives = db.query(BloodDrive).count()
    upcoming_drives = db.query(BloodDrive).filter(BloodDrive.status == "upcoming").count()
    active_drives = db.query(BloodDrive).filter(BloodDrive.status == "active").count()
    completed_drives = db.query(BloodDrive).filter(BloodDrive.status == "completed").count()
    cancelled_drives = db.query(BloodDrive).filter(BloodDrive.status == "cancelled").count()

    total_req = db.query(RequestModel).count()
    pending_req = db.query(RequestModel).filter(RequestModel.status == "pending").count()
    completed_req = db.query(RequestModel).filter(RequestModel.status == "completed").count()
    cancelled_req = db.query(RequestModel).filter(RequestModel.status == "cancelled").count()

    upcoming_donations = db.query(Donation).filter(
        Donation.status == "scheduled",
        Donation.donation_date >= date.today(),
    ).count()
    pending_verifications = db.query(Donation).filter(
        Donation.status == "pending_verification",
    ).count()

    return jsonify(AdminStats(
        total_donors=total_donors,
        active_donors=active_donors,
        total_blood_units=total_units,
        expired_units=expired_units,
        pending_tests=pending_tests,
        total_requests=total_drives,
        pending_requests=upcoming_drives,
        completed_requests=completed_drives,
        cancelled_requests=cancelled_drives,
        active_drives=active_drives,
        total_blood_requests=total_req,
        pending_blood_requests=pending_req,
        completed_blood_requests=completed_req,
        cancelled_blood_requests=cancelled_req,
        upcoming_donations=upcoming_donations,
        pending_verifications=pending_verifications,
    ).model_dump())


@api_bp.route("/admin/donors", methods=["GET"])
@require_admin
def admin_donors(db):
    try:
        users = _donor_users_query(db).all()
        donor_ids = [u.id for u in users]
        completed_map, upcoming_map = _donation_counts_for_donors(db, donor_ids)
        payload = []
        for user in users:
            item = AdminDonorResponse.model_validate(user).model_dump(mode="json")
            item["total_donations"] = completed_map.get(user.id, 0)
            item["upcoming_donations"] = upcoming_map.get(user.id, 0)
            payload.append(item)
        return jsonify(payload)
    except Exception as e:
        print(f"Error in admin_donors with ORM query: {e}")
        try:
            from sqlalchemy import text
            result = db.execute(text("""
                SELECT id, full_name, email, phone_number, blood_type,
                       address, city, state, postal_code, date_of_birth,
                       gender, last_donated,
                       COALESCE(health_conditions, '[]') as health_conditions,
                       is_admin, is_manager, latitude, longitude, created_at
                FROM users
                WHERE is_admin = 0
            """))

            users = []
            for row in result:
                user = User()
                user.id = row.id
                user.full_name = row.full_name
                user.email = row.email
                user.phone_number = row.phone_number
                user.blood_type = row.blood_type
                user.address = row.address
                user.city = row.city
                user.state = row.state
                user.postal_code = row.postal_code
                user.date_of_birth = row.date_of_birth
                user.gender = row.gender
                user.last_donated = row.last_donated
                user.is_admin = bool(row.is_admin)
                user.is_manager = bool(row.is_manager)
                user.latitude = row.latitude
                user.longitude = row.longitude
                user.created_at = row.created_at
                try:
                    import json
                    if row.health_conditions and row.health_conditions != "[]":
                        user.health_conditions = json.loads(row.health_conditions)
                    else:
                        user.health_conditions = []
                except Exception:
                    user.health_conditions = []
                users.append(user)

            return jsonify([AdminDonorResponse.model_validate(u).model_dump(mode="json") for u in users])
        except Exception as e2:
            print(f"Error in admin_donors with raw SQL: {e2}")
            return jsonify([])


@api_bp.route("/admin/blood-units", methods=["GET"])
@require_admin
def admin_blood_units(db):
    items = db.query(BloodUnit).all()
    return jsonify([BloodUnitResponse.model_validate(i).model_dump(mode="json") for i in items])


@api_bp.route("/admin/requests", methods=["GET"])
@require_admin
def admin_requests(db):
    items = db.query(RequestModel).order_by(RequestModel.requested_date.desc()).all()
    return jsonify([RequestResponse.model_validate(i).model_dump(mode="json") for i in items])


@api_bp.route("/admin/login-activity", methods=["GET"])
@require_admin
def admin_login_activity(db):
    try:
        items = db.query(LoginActivity).order_by(LoginActivity.login_time.desc()).all()
        return jsonify([
            {
                "id": item.id,
                "user_id": item.user_id,
                "login_time": item.login_time.isoformat() if getattr(item, "login_time", None) else None,
                "ip_address": item.ip_address,
                "status": item.status,
                "location": getattr(item, "location", None),
            }
            for item in items
        ])
    except Exception as e:
        return error_response(str(e), 500)


@api_bp.route("/blood-requests", methods=["GET"])
@require_user
def list_blood_requests(user, db):
    items = (
        db.query(RequestModel)
        .filter(RequestModel.user_id == user.id)
        .order_by(RequestModel.requested_date.desc())
        .all()
    )
    return jsonify([RequestResponse.model_validate(i).model_dump(mode="json") for i in items])


@api_bp.route("/blood-requests", methods=["POST"])
@require_user
def create_blood_request(user, db):
    try:
        payload = BloodRequestCreate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    try:
        item = RequestModel(
            user_id=user.id,
            patient_name=payload.patient_name,
            blood_type=payload.blood_type,
            units_required=payload.units_required,
            hospital_name=payload.hospital_name,
            hospital_address=payload.hospital_address,
            contact_person=payload.contact_person,
            contact_number=payload.contact_number,
            urgency=payload.urgency or "normal",
            notes=payload.notes,
            requested_date=payload.requested_date,
            status="pending",
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        db.add(item)
        db.commit()
        db.refresh(item)

        # If urgent blood request, automatically notify eligible, opted-in donors
        if item.urgency == "urgent":
            try:
                from email_service import trigger_urgent_request_notifications
                trigger_urgent_request_notifications(item, db)
            except Exception as urgent_err:
                print(f"[BloodRequest] Urgent notification notice: {urgent_err}")

        return jsonify(RequestResponse.model_validate(item).model_dump(mode="json"))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/blood-requests/<int:request_id>", methods=["PUT"])
@require_admin
def update_blood_request(request_id, db):
    try:
        payload = BloodRequestUpdate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    item = db.query(RequestModel).get(request_id)
    if not item:
        return error_response("Request not found", 404)

    try:
        if payload.blood_type is not None:
            item.blood_type = payload.blood_type
        if payload.units_required is not None:
            item.units_required = payload.units_required
        if payload.requested_date is not None:
            item.requested_date = payload.requested_date
        if payload.status is not None:
            item.status = payload.status
        item.updated_at = datetime.utcnow()
        db.add(item)
        db.commit()
        db.refresh(item)

        # If urgent blood request, automatically notify eligible, opted-in donors
        if item.urgency == "urgent":
            try:
                from email_service import trigger_urgent_request_notifications
                trigger_urgent_request_notifications(item, db)
            except Exception as urgent_err:
                print(f"[BloodRequest] Urgent notification notice: {urgent_err}")

        return jsonify(RequestResponse.model_validate(item).model_dump(mode="json"))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/blood-requests/<int:request_id>", methods=["DELETE"])
@require_admin
def delete_blood_request(request_id, db):
    item = db.query(RequestModel).get(request_id)
    if not item:
        return error_response("Request not found", 404)
    try:
        db.delete(item)
        db.commit()
        return jsonify({"message": "Deleted"})
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/donors/<int:donor_id>/request-info", methods=["POST"])
@with_db
def request_donor_info(donor_id, db):
    token = request.cookies.get("token")
    if not token or token not in TokentoID:
        return error_response("Not authenticated", 401)

    requester_id = TokentoID[token]
    requester = db.query(User).filter(User.id == requester_id).first()
    if not requester:
        return error_response("Requester not found", 404)

    donor = db.query(User).filter(User.id == donor_id).first()
    if not donor:
        return error_response("Donor not found", 404)

    if requester.id == donor.id:
        return error_response("You cannot request your own information", 400)

    try:
        from configuration import send_donor_info_email
        email_sent = send_donor_info_email(requester, donor)
        if not email_sent:
            return error_response("Failed to send donor information email", 500)
        return jsonify({"message": "Donor information has been sent to your email"})
    except Exception as e:
        print(f"Error sending donor info email: {e}")
        return error_response("An error occurred while processing your request", 500)


@api_bp.route("/inventory", methods=["GET"])
@require_admin
def get_inventory(db):
    items = db.query(BloodUnit).order_by(BloodUnit.last_updated.desc()).all()
    return jsonify([
        {
            "id": item.id,
            "blood_type": item.blood_type,
            "units_available": item.units_available,
            "expiry_date": item.expiry_date.isoformat() if item.expiry_date else None,
            "status": item.status,
            "last_updated": item.last_updated.isoformat() if item.last_updated else None,
            "blood_bank_id": item.blood_bank_id,
        }
        for item in items
    ])


# ── Blood Bank registration & portal ───────────────────────────────────

@api_bp.route("/blood-banks/register", methods=["POST"])
@with_db
@parse_body(BloodBankRegisterRequest)
def register_blood_bank(db, data):
    if db.query(User).filter(User.email == data.email).first():
        return error_response("Email already registered", 400)

    if len(data.password) < 8:
        return error_response("Password must be at least 8 characters", 400)

    user = User(
        full_name=data.contact_person,
        email=data.email,
        phone_number=data.phone,
        password_hash=pwd_context.hash(data.password),
        blood_type="N/A",
        address=data.address,
        city=data.city,
        state=data.state,
        postal_code=data.postal_code,
        date_of_birth=date(1990, 1, 1),
        gender="N/A",
        health_conditions=[],
        created_at=datetime.utcnow(),
    )
    set_user_role(user, ROLE_BLOOD_BANK)

    try:
        if data.latitude is not None and data.longitude is not None:
            user.latitude = str(float(data.latitude))
            user.longitude = str(float(data.longitude))
        else:
            full_addr = _build_full_address(data.address, data.city, data.state, data.postal_code)
            lat, lng = _geocode_google(full_addr)
            if lat is not None and lng is not None:
                user.latitude = str(lat)
                user.longitude = str(lng)
    except Exception:
        pass

    db.add(user)
    db.flush()

    bank = BloodBank(
        user_id=user.id,
        facility_name=data.facility_name.strip(),
        license_number=(data.license_number or "").strip() or None,
        contact_person=data.contact_person.strip(),
        phone=data.phone.strip(),
        address=data.address.strip(),
        city=data.city.strip(),
        state=data.state.strip(),
        postal_code=(data.postal_code or "").strip() or None,
        operating_hours=(data.operating_hours or "").strip() or None,
        description=(data.description or "").strip() or None,
        latitude=user.latitude,
        longitude=user.longitude,
        status="pending",
    )
    db.add(bank)
    db.commit()
    db.refresh(user)
    db.refresh(bank)

    return jsonify({
        "message": "Blood bank registration submitted. Awaiting admin approval.",
        "blood_bank": _blood_bank_json(bank, user),
    }), 201


@api_bp.route("/blood-banks", methods=["GET"])
@with_db
def list_blood_banks(db):
    """Public list of approved blood banks."""
    banks = (
        db.query(BloodBank, User)
        .join(User, User.id == BloodBank.user_id)
        .filter(BloodBank.status == "approved")
        .order_by(BloodBank.facility_name.asc())
        .all()
    )
    return jsonify([_blood_bank_json(bank, user) for bank, user in banks])


@api_bp.route("/blood-banks/me", methods=["GET"])
@require_blood_bank
def get_my_blood_bank(user, bank, db):
    return jsonify(_blood_bank_json(bank, user))


@api_bp.route("/blood-banks/me", methods=["PUT"])
@require_blood_bank
def update_my_blood_bank(user, bank, db):
    try:
        payload = BloodBankUpdateRequest.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    if payload.facility_name is not None:
        bank.facility_name = payload.facility_name.strip()
    if payload.license_number is not None:
        bank.license_number = payload.license_number.strip() or None
    if payload.contact_person is not None:
        bank.contact_person = payload.contact_person.strip()
        user.full_name = bank.contact_person
    if payload.phone is not None:
        bank.phone = payload.phone.strip()
        user.phone_number = bank.phone
    if payload.address is not None:
        bank.address = payload.address.strip()
        user.address = bank.address
    if payload.city is not None:
        bank.city = payload.city.strip()
        user.city = bank.city
    if payload.state is not None:
        bank.state = payload.state.strip()
        user.state = bank.state
    if payload.postal_code is not None:
        bank.postal_code = payload.postal_code.strip() or None
        user.postal_code = bank.postal_code
    if payload.operating_hours is not None:
        bank.operating_hours = payload.operating_hours.strip() or None
    if payload.description is not None:
        bank.description = payload.description.strip() or None

    db.add(bank)
    db.add(user)
    db.commit()
    db.refresh(bank)
    return jsonify(_blood_bank_json(bank, user))


@api_bp.route("/blood-banks/me/inventory", methods=["GET"])
@require_blood_bank
def get_my_blood_bank_inventory(user, bank, db):
    return jsonify(_build_blood_type_overview(db, bank))


@api_bp.route("/blood-banks/me/dashboard", methods=["GET"])
@require_blood_bank
def get_blood_bank_dashboard(user, bank, db):
    overview = _build_blood_type_overview(db, bank)
    total_units = sum(i["units_available"] for i in overview)
    providing_units = sum(i["units_providing"] for i in overview)
    critical_needs = sum(1 for i in overview if i["need_level"] == "critical")
    high_needs = sum(1 for i in overview if i["need_level"] == "high")

    collabs = (
        db.query(BloodDriveCollaboration, BloodDrive)
        .join(BloodDrive, BloodDrive.id == BloodDriveCollaboration.blood_drive_id)
        .filter(BloodDriveCollaboration.blood_bank_id == bank.id)
        .order_by(BloodDrive.start_date.desc())
        .all()
    )
    active_collabs = [c for c, d in collabs if d.status == "active"]
    upcoming_collabs = [c for c, d in collabs if d.status == "upcoming"]

    joined_drive_ids = {c.blood_drive_id for c, _ in collabs}
    available_drives = (
        db.query(BloodDrive)
        .filter(BloodDrive.status.in_(["upcoming", "active"]))
        .order_by(BloodDrive.start_date.asc())
        .all()
    )
    open_drives = [
        BloodDriveResponse.model_validate(d).model_dump(mode="json")
        for d in available_drives
        if d.id not in joined_drive_ids
    ]

    provisions = [
        {
            "blood_type": i["blood_type"],
            "units_providing": i["units_providing"],
            "status": i["status"],
            "expiry_date": i["expiry_date"],
        }
        for i in overview
        if i["units_providing"] > 0
    ]

    drive_commitments = [
        {
            "blood_types": c.blood_types or [],
            "units_committed": c.units_committed or 0,
            "role": c.role,
            "drive_name": d.location,
            "drive_status": d.status,
            "start_date": d.start_date.isoformat() if d.start_date else None,
        }
        for c, d in collabs
        if c.status in ("confirmed", "active") and d.status in ("upcoming", "active")
    ]

    return jsonify({
        "facility": _blood_bank_json(bank, user),
        "summary": {
            "total_units": total_units,
            "providing_units": providing_units,
            "types_tracked": len([i for i in overview if i["units_available"] > 0]),
            "critical_needs": critical_needs,
            "high_needs": high_needs,
            "active_drive_collaborations": len(active_collabs),
            "upcoming_drive_collaborations": len(upcoming_collabs),
        },
        "blood_types": overview,
        "provisions": provisions,
        "drive_commitments": drive_commitments,
        "collaborations": [_collaboration_json(c, d) for c, d in collabs],
        "open_drives": open_drives,
    })


@api_bp.route("/blood-banks/me/drives", methods=["GET"])
@require_blood_bank
def get_blood_bank_drives(user, bank, db):
    collabs = (
        db.query(BloodDriveCollaboration, BloodDrive)
        .join(BloodDrive, BloodDrive.id == BloodDriveCollaboration.blood_drive_id)
        .filter(BloodDriveCollaboration.blood_bank_id == bank.id)
        .order_by(BloodDrive.start_date.desc())
        .all()
    )
    joined_ids = {c.blood_drive_id for c, _ in collabs}
    open_query = db.query(BloodDrive).filter(BloodDrive.status.in_(["upcoming", "active"]))
    if joined_ids:
        open_query = open_query.filter(~BloodDrive.id.in_(joined_ids))
    open_drives = open_query.order_by(BloodDrive.start_date.asc()).all()
    return jsonify({
        "collaborations": [_collaboration_json(c, d) for c, d in collabs],
        "open_drives": [
            BloodDriveResponse.model_validate(d).model_dump(mode="json")
            for d in open_drives
        ],
    })


@api_bp.route("/blood-banks/me/drives/<int:drive_id>/collaborate", methods=["POST"])
@require_blood_bank
def collaborate_on_drive(user, bank, db, drive_id):
    if bank.status != "approved":
        return error_response("Drive collaboration requires admin approval", 403)

    drive = db.query(BloodDrive).get(drive_id)
    if not drive:
        return error_response("Drive not found", 404)
    if drive.status not in ("upcoming", "active"):
        return error_response("This drive is no longer open for collaboration", 400)

    existing = (
        db.query(BloodDriveCollaboration)
        .filter(
            BloodDriveCollaboration.blood_drive_id == drive_id,
            BloodDriveCollaboration.blood_bank_id == bank.id,
        )
        .first()
    )
    if existing:
        return error_response("You are already collaborating on this drive", 409)

    try:
        data = BloodDriveCollaborationCreate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    collab = BloodDriveCollaboration(
        blood_drive_id=drive_id,
        blood_bank_id=bank.id,
        role=data.role or "collection_point",
        blood_types=data.blood_types or [],
        units_committed=max(0, data.units_committed or 0),
        status="confirmed",
        notes=data.notes,
    )
    db.add(collab)
    db.commit()
    db.refresh(collab)
    return jsonify(_collaboration_json(collab, drive)), 201


@api_bp.route("/blood-banks/me/collaborations/<int:collab_id>", methods=["PUT"])
@require_blood_bank
def update_drive_collaboration(user, bank, db, collab_id):
    if bank.status != "approved":
        return error_response("Collaboration updates require admin approval", 403)

    collab = (
        db.query(BloodDriveCollaboration)
        .filter(
            BloodDriveCollaboration.id == collab_id,
            BloodDriveCollaboration.blood_bank_id == bank.id,
        )
        .first()
    )
    if not collab:
        return error_response("Collaboration not found", 404)

    try:
        data = BloodDriveCollaborationUpdate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    if data.role is not None:
        collab.role = data.role
    if data.blood_types is not None:
        collab.blood_types = data.blood_types
    if data.units_committed is not None:
        collab.units_committed = max(0, data.units_committed)
    if data.status is not None:
        collab.status = data.status
    if data.notes is not None:
        collab.notes = data.notes

    db.commit()
    db.refresh(collab)
    drive = db.query(BloodDrive).get(collab.blood_drive_id)
    return jsonify(_collaboration_json(collab, drive))


@api_bp.route("/blood-banks/me/collaborations/<int:collab_id>", methods=["DELETE"])
@require_blood_bank
def delete_drive_collaboration(user, bank, db, collab_id):
    if bank.status != "approved":
        return error_response("Collaboration updates require admin approval", 403)

    collab = (
        db.query(BloodDriveCollaboration)
        .filter(
            BloodDriveCollaboration.id == collab_id,
            BloodDriveCollaboration.blood_bank_id == bank.id,
        )
        .first()
    )
    if not collab:
        return error_response("Collaboration not found", 404)

    db.delete(collab)
    db.commit()
    return jsonify({"message": "Collaboration removed successfully"})


@api_bp.route("/blood-banks/me/inventory", methods=["POST"])
@require_blood_bank
def upsert_blood_bank_inventory(user, bank, db):
    if bank.status != "approved":
        return error_response("Inventory updates require admin approval", 403)

    try:
        data = BloodBankInventoryItem.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    item = (
        db.query(BloodUnit)
        .filter(BloodUnit.blood_bank_id == bank.id, BloodUnit.blood_type == data.blood_type)
        .first()
    )
    threshold = data.min_threshold if data.min_threshold is not None else DEFAULT_MIN_THRESHOLD
    if item:
        item.units_available = data.units_available
        item.expiry_date = data.expiry_date
        item.status = data.status or "available"
        item.min_threshold = max(1, threshold)
        item.last_updated = datetime.utcnow()
    else:
        item = BloodUnit(
            blood_type=data.blood_type,
            units_available=data.units_available,
            expiry_date=data.expiry_date,
            status=data.status or "available",
            blood_bank_id=bank.id,
            min_threshold=max(1, threshold),
            last_updated=datetime.utcnow(),
        )
        db.add(item)

    db.commit()
    db.refresh(item)
    demand = _pending_request_demand(db)
    return jsonify(_inventory_item_json(item, demand.get(data.blood_type, 0)))


@api_bp.route("/admin/blood-banks", methods=["GET"])
@require_admin
def admin_list_blood_banks(db):
    rows = (
        db.query(BloodBank, User)
        .join(User, User.id == BloodBank.user_id)
        .order_by(BloodBank.created_at.desc())
        .all()
    )
    return jsonify([_blood_bank_json(bank, user) for bank, user in rows])


@api_bp.route("/admin/blood-banks/<int:bank_id>/status", methods=["PUT"])
@require_admin
def admin_update_blood_bank_status(db, bank_id):
    try:
        data = BloodBankStatusUpdate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    allowed = {"pending", "approved", "rejected", "suspended"}
    if data.status not in allowed:
        return error_response("Invalid status", 400)

    bank = db.query(BloodBank).filter(BloodBank.id == bank_id).first()
    if not bank:
        return error_response("Blood bank not found", 404)

    bank.status = data.status
    db.add(bank)
    db.commit()
    user = db.query(User).filter(User.id == bank.user_id).first()
    return jsonify(_blood_bank_json(bank, user))


@api_bp.route("/requests", methods=["GET"])
@require_admin
def recent_requests(db):
    limit = _int_arg("limit", 5, min_val=1, max_val=100)
    items = (
        db.query(RequestModel)
        .order_by(RequestModel.created_at.desc())
        .limit(limit)
        .all()
    )
    results = []
    for r in items:
        results.append({
            "id": r.id,
            "blood_type": r.blood_type,
            "units_required": r.units_required,
            "status": r.status,
            "created_at": r.created_at.isoformat() if getattr(r, "created_at", None) else None,
            "hospital_name": getattr(r, "hospital_name", None),
            "urgency": getattr(r, "urgency", None),
        })
    return jsonify(results)


@api_bp.route("/admin/security-stats", methods=["GET"])
@require_admin
def get_security_stats(db):
    try:
        total_users = db.query(User).count()
        total_login_attempts = db.query(LoginActivity).count()
        failed_logins_24h = db.query(LoginActivity).filter(
            LoginActivity.status == "failed",
            LoginActivity.login_time >= datetime.utcnow() - timedelta(hours=24),
        ).count()

        thirty_days_ago = datetime.utcnow() - timedelta(days=30)
        active_users = db.query(LoginActivity.user_id).filter(
            LoginActivity.status == "success",
            LoginActivity.login_time >= thirty_days_ago,
        ).distinct().count()

        recent_security_alerts = db.query(LoginActivity).filter(
            LoginActivity.status == "failed",
            LoginActivity.login_time >= datetime.utcnow() - timedelta(days=7),
        ).count()

        system_integrity = 100
        if total_login_attempts > 0:
            failure_rate = (failed_logins_24h / total_login_attempts) * 100
            system_integrity = max(0, min(100, 100 - failure_rate))

        return jsonify({
            "total_users": total_users,
            "active_users": active_users,
            "total_login_attempts": total_login_attempts,
            "failed_logins_24h": failed_logins_24h,
            "recent_security_alerts": recent_security_alerts,
            "system_integrity": round(system_integrity, 2),
        })
    except Exception as e:
        print(f"Error in get_security_stats: {str(e)}")
        return error_response(str(e), 500)


@api_bp.route("/admin/recent-security-events", methods=["GET"])
@require_admin
def get_recent_security_events(db):
    try:
        limit = _int_arg("limit", 10, min_val=1, max_val=100)
        events = (
            db.query(LoginActivity)
            .order_by(LoginActivity.login_time.desc())
            .limit(limit)
            .all()
        )
        return jsonify([
            {
                "id": event.id,
                "user_id": event.user_id,
                "login_time": event.login_time.isoformat(),
                "ip_address": event.ip_address,
                "status": event.status,
                "location": event.location,
            }
            for event in events
        ])
    except Exception as e:
        return error_response(str(e), 500)


@api_bp.route("/admin/users", methods=["GET"])
@require_admin
def admin_list_users(db):
    role_filter = request.args.get("role")
    query = db.query(User).order_by(User.created_at.desc())
    if role_filter and role_filter in ALL_ROLES:
        query = query.filter(User.role == role_filter)
    users = query.all()
    return jsonify([_admin_user_json(user) for user in users])


@api_bp.route("/admin/users/<int:user_id>", methods=["GET"])
@require_admin
def admin_get_user(db, user_id):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return error_response("User not found", 404)
    return jsonify(_serialize_user(user))


@api_bp.route("/admin/users/<int:user_id>", methods=["PUT"])
@require_admin
def admin_update_user(db, user_id):
    try:
        data = AdminUserUpdateRequest.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    actor = _get_requesting_admin(db)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return error_response("User not found", 404)

    if data.role is not None:
        if data.role not in ALL_ROLES:
            return error_response("Invalid role", 400)
        if actor and actor.id == user.id and data.role != ROLE_ADMIN:
            return error_response("You cannot remove your own admin role", 400)
        if resolve_user_role(user) == ROLE_ADMIN and data.role != ROLE_ADMIN and _count_admins(db) <= 1:
            return error_response("Cannot remove the last admin account", 400)
        set_user_role(user, data.role)

    if data.full_name is not None:
        user.full_name = data.full_name.strip()
    if data.phone_number is not None:
        user.phone_number = data.phone_number.strip()

    db.add(user)
    db.commit()
    db.refresh(user)
    return jsonify(_admin_user_json(user))


@api_bp.route("/admin/users/<int:user_id>/role", methods=["PUT"])
@require_admin
def admin_update_user_role(db, user_id):
    try:
        data = AdminUserRoleUpdate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    if data.role not in ALL_ROLES:
        return error_response("Invalid role", 400)

    actor = _get_requesting_admin(db)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return error_response("User not found", 404)

    if actor and actor.id == user.id and data.role != ROLE_ADMIN:
        return error_response("You cannot remove your own admin role", 400)
    if resolve_user_role(user) == ROLE_ADMIN and data.role != ROLE_ADMIN and _count_admins(db) <= 1:
        return error_response("Cannot remove the last admin account", 400)

    set_user_role(user, data.role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return jsonify(_admin_user_json(user))


@api_bp.route("/admin/users/<int:user_id>", methods=["DELETE"])
@require_admin
def admin_delete_user(db, user_id):
    actor = _get_requesting_admin(db)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return error_response("User not found", 404)

    if actor and actor.id == user.id:
        return error_response("You cannot delete your own account", 400)
    if resolve_user_role(user) == ROLE_ADMIN and _count_admins(db) <= 1:
        return error_response("Cannot delete the last admin account", 400)

    linked_bank = db.query(BloodBank).filter(BloodBank.user_id == user.id).first()
    if linked_bank:
        return error_response(
            "Cannot delete a user linked to a blood bank. Update or suspend the blood bank first.",
            400,
        )

    _invalidate_user_tokens(user.id)
    db.delete(user)
    db.commit()
    return jsonify({"message": "User deleted successfully"})


@api_bp.route("/admin/system-metrics", methods=["GET"])
def get_system_metrics_endpoint():
    try:
        current_metrics = get_system_metrics()
        return jsonify({"current": current_metrics})
    except Exception as e:
        print(f"API error: {e}")
        return error_response(str(e), 500)


@api_bp.route("/manager/stats", methods=["GET"])
@require_admin_or_manager
def get_manager_stats(db):
    total_users = _donor_users_query(db).count()
    total_blood_units = db.query(func.sum(BloodUnit.units_available)).scalar() or 0
    total_requests = db.query(func.count(RequestModel.id)).scalar()

    return jsonify(ManagerStats(
        total_users=total_users,
        total_blood_units=total_blood_units,
        total_requests=total_requests,
    ).model_dump())


# ── Manager Email Management & Delivery Endpoints ─────────────────────────

@api_bp.route("/manager/email-settings", methods=["GET"])
@require_admin_or_manager
def get_manager_email_settings(db):
    from email_service import get_or_create_email_settings, FROM_EMAIL
    from models import SystemEmailLog, OutreachOptOut
    cfg = get_or_create_email_settings(db)
    total_sent = db.query(SystemEmailLog).filter(SystemEmailLog.status == "sent").count()
    total_failed = db.query(SystemEmailLog).filter(SystemEmailLog.status == "failed").count()
    total_optouts = db.query(OutreachOptOut).count()

    return jsonify({
        "reminder_interval_days": cfg.reminder_interval_days,
        "reminders_enabled": cfg.reminders_enabled,
        "welcome_enabled": cfg.welcome_enabled,
        "camp_invitations_enabled": cfg.camp_invitations_enabled,
        "urgent_alerts_enabled": cfg.urgent_alerts_enabled,
        "last_reminder_run": cfg.last_reminder_run.isoformat() if cfg.last_reminder_run else None,
        "smtp_sender": FROM_EMAIL,
        "total_sent": total_sent,
        "total_failed": total_failed,
        "total_optouts": total_optouts
    })


@api_bp.route("/manager/email-settings", methods=["PUT"])
@require_admin_or_manager
def update_manager_email_settings(db):
    from email_service import get_or_create_email_settings
    cfg = get_or_create_email_settings(db)
    body = request.get_json(silent=True) or {}

    if "reminder_interval_days" in body:
        try:
            days = int(body["reminder_interval_days"])
            if days in (30, 60, 90, 120, 180):
                cfg.reminder_interval_days = days
        except (ValueError, TypeError):
            pass

    if "reminders_enabled" in body:
        cfg.reminders_enabled = bool(body["reminders_enabled"])
    if "welcome_enabled" in body:
        cfg.welcome_enabled = bool(body["welcome_enabled"])
    if "camp_invitations_enabled" in body:
        cfg.camp_invitations_enabled = bool(body["camp_invitations_enabled"])
    if "urgent_alerts_enabled" in body:
        cfg.urgent_alerts_enabled = bool(body["urgent_alerts_enabled"])

    db.add(cfg)
    db.commit()
    db.refresh(cfg)
    return jsonify({
        "message": "Email settings saved successfully",
        "reminder_interval_days": cfg.reminder_interval_days,
        "reminders_enabled": cfg.reminders_enabled,
        "welcome_enabled": cfg.welcome_enabled,
        "camp_invitations_enabled": cfg.camp_invitations_enabled,
        "urgent_alerts_enabled": cfg.urgent_alerts_enabled,
    })


@api_bp.route("/manager/email-history", methods=["GET"])
@require_admin_or_manager
def get_manager_email_history(db):
    from models import SystemEmailLog
    limit = _int_arg("limit", 50, min_val=1, max_val=200)
    email_type = request.args.get("email_type")
    status = request.args.get("status")

    q = db.query(SystemEmailLog)
    if email_type:
        q = q.filter(SystemEmailLog.email_type == email_type)
    if status:
        q = q.filter(SystemEmailLog.status == status)

    logs = q.order_by(SystemEmailLog.sent_at.desc()).limit(limit).all()
    results = []
    for l in logs:
        results.append({
            "id": l.id,
            "recipient_email": l.recipient_email,
            "recipient_name": l.recipient_name,
            "email_type": l.email_type,
            "subject": l.subject,
            "status": l.status,
            "error_message": l.error_message,
            "sent_at": l.sent_at.isoformat() if l.sent_at else None,
        })
    return jsonify(results)


@api_bp.route("/manager/email-reminders/run", methods=["POST"])
@require_admin_or_manager
def run_manager_email_reminders(db):
    from email_service import trigger_donation_reminders
    result = trigger_donation_reminders(db, force=True)
    return jsonify(result)


@api_bp.route("/manager/email-test", methods=["POST"])
@require_admin_or_manager
def send_manager_test_email(db):
    from email_service import send_gmail_message, get_email_template_preview
    body = request.get_json(silent=True) or {}
    to_email = body.get("to_email", "").strip()
    email_type = body.get("email_type", "welcome")
    sample_name = body.get("sample_name", "Valued Lifesaver")

    if not to_email:
        return error_response("Recipient email is required for test send", 400)

    preview = get_email_template_preview(email_type, sample_name)
    success, msg = send_gmail_message(
        to_email=to_email,
        subject=f"[TEST] {preview['subject']}",
        html_content=preview["html"],
        email_type=f"test_{email_type}",
        recipient_name=sample_name,
        db=db,
        ignore_opt_out=True
    )

    if success:
        return jsonify({"message": f"Test email successfully delivered to {to_email} via Gmail", "status": "sent"})
    else:
        return error_response(f"Gmail delivery failed: {msg}", 500)


@api_bp.route("/admin/send-donor-reminder", methods=["POST"])
@require_admin_or_manager
def admin_send_donor_reminder(db):
    data = request.get_json(silent=True) or {}
    donor_id = data.get("donor_id")
    donor_email = (data.get("donor_email") or "").strip().lower()
    custom_subject = (data.get("subject") or "").strip()
    custom_message = (data.get("message") or "").strip()

    donor = None
    if donor_id:
        try:
            donor = db.query(User).get(int(donor_id))
        except (ValueError, TypeError):
            pass
    if not donor and donor_email:
        from sqlalchemy import func
        donor = db.query(User).filter(func.lower(User.email) == donor_email).first()

    if not donor:
        return error_response("Donor not found in registered database", 404)

    target_email = (donor.email or "").strip().lower()
    if not target_email or "@" not in target_email:
        return error_response("Selected donor does not have a valid registered email address", 400)

    donor_name = donor.full_name or "Valued Lifesaver"
    blood_type = donor.blood_type or "Compatible"

    # Default ready-made subject if none provided
    subject = custom_subject or f"Blood Donation Reminder ❤️ Save Lives with CodeRed, {donor_name}"

    # Build HTML body from custom_message
    if custom_message:
        escaped_lines = []
        for p in custom_message.split("\n\n"):
            p_clean = p.strip().replace("\n", "<br>")
            if p_clean:
                escaped_lines.append(f"<p style='margin: 12px 0; line-height: 1.6; font-size: 15px; color: #1e293b;'>{p_clean}</p>")
        formatted_body = "".join(escaped_lines)
    else:
        formatted_body = f"""
        <p style="margin-top: 0; font-size: 15px; color: #1e293b; line-height: 1.6;">Dear <strong>{donor_name}</strong>,</p>
        <p style="margin: 12px 0; line-height: 1.6; font-size: 15px; color: #1e293b;">We hope you are in good health. This is a friendly reminder from the <strong>CodeRed</strong> lifesaver community that your voluntary blood donation (Blood Group: <strong style="color: #b3263a;">{blood_type}</strong>) can save up to three lives today.</p>
        <p style="margin: 12px 0; line-height: 1.6; font-size: 15px; color: #1e293b;">Patients undergoing emergency surgeries, trauma care, and ongoing treatments rely on compassionate donors like you. If you are eligible and feeling well, please consider scheduling your next blood donation at a nearby blood bank or community drive.</p>
        <p style="margin: 12px 0; line-height: 1.6; font-size: 15px; color: #1e293b;">Every drop counts, and you have the power to be someone's hero.</p>
        <p style="margin-top: 20px; font-size: 14.5px; color: #475569; line-height: 1.6;">With heartfelt gratitude,<br><strong style="color: #0f172a;">CodeRed Lifesaver Network</strong><br>24/7 Helpline: 1800-123-RED (733)</p>
        """

    badge_html = f"""
    <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background: linear-gradient(135deg, #fff5f7 0%, #fff1f2 100%); border: 1.5px dashed #f43f5e; border-radius: 12px; margin: 18px 0; padding: 14px;">
      <tr>
        <td>
          <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
            <tr>
              <td style="padding: 3px 0; font-size: 13px; color: #64748b; width: 120px;"><strong>Donor Name:</strong></td>
              <td style="padding: 3px 0; font-size: 13.5px; font-weight: 700; color: #0f172a;">{donor_name}</td>
            </tr>
            <tr>
              <td style="padding: 3px 0; font-size: 13px; color: #64748b;"><strong>Blood Group:</strong></td>
              <td style="padding: 3px 0; font-size: 14px; font-weight: 800; color: #b3263a;">{blood_type}</td>
            </tr>
            <tr>
              <td style="padding: 3px 0; font-size: 13px; color: #64748b;"><strong>Registered Email:</strong></td>
              <td style="padding: 3px 0; font-size: 13px; color: #334155;">{target_email}</td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
    """

    from email_service import _build_email_shell, send_gmail_message, APP_BASE_URL
    html_content = _build_email_shell(
        preheader=f"Blood Donation Reminder for {donor_name} ({blood_type}) - You have the power to save lives.",
        eyebrow="Donor Reminder",
        heading="A Friendly Blood Donation Reminder ❤️",
        body_content=formatted_body + badge_html,
        cta_text="View Donation Opportunities",
        cta_url=f"{APP_BASE_URL}/dashboard.html",
        footer_note="Thank you for supporting voluntary blood donation across our community network.",
        opt_out_email=target_email
    )

    success, msg = send_gmail_message(
        to_email=target_email,
        subject=subject,
        html_content=html_content,
        email_type="donor_reminder",
        recipient_name=donor_name,
        db=db,
        ignore_opt_out=False
    )

    if success:
        return jsonify({
            "status": "sent",
            "message": f"Blood donation reminder successfully delivered to {target_email} via Gmail",
            "recipient": target_email,
            "donor_name": donor_name
        })
    else:
        return error_response(f"Gmail delivery failed: {msg}", 500)


@api_bp.route("/manager/email-templates/preview", methods=["GET"])
def preview_manager_email_template():
    from email_service import get_email_template_preview
    t_type = request.args.get("template_type", "welcome")
    s_name = request.args.get("sample_name", "Rahul Sharma")
    preview = get_email_template_preview(t_type, s_name)
    return jsonify(preview)


@api_bp.route("/donor/email-status", methods=["GET"])
@require_user
def donor_email_status(user, db):
    email = (user.email or "").strip().lower()
    from models import OutreachOptOut, SystemEmailLog
    from email_service import get_or_create_email_settings
    from sqlalchemy import func
    opt_out = db.query(OutreachOptOut).filter(func.lower(OutreachOptOut.email) == email).first()
    recent_logs = db.query(SystemEmailLog).filter(
        func.lower(SystemEmailLog.recipient_email) == email
    ).order_by(SystemEmailLog.sent_at.desc()).limit(5).all()
    
    cfg = get_or_create_email_settings(db)
    return jsonify({
        "email": email,
        "is_opted_out": bool(opt_out),
        "reminder_interval_days": cfg.reminder_interval_days,
        "reminders_enabled": cfg.reminders_enabled,
        "recent_emails": [{
            "id": log.id,
            "type": log.email_type,
            "subject": log.subject,
            "status": log.status,
            "sent_at": log.sent_at.isoformat() if log.sent_at else None
        } for log in recent_logs]
    })


@api_bp.route("/donor/email-toggle-optout", methods=["POST"])
@require_user
def donor_email_toggle_optout(user, db):
    email = (user.email or "").strip().lower()
    if not email:
        return error_response("No email registered for your account", 400)
    from models import OutreachOptOut
    from sqlalchemy import func
    opt_out = db.query(OutreachOptOut).filter(func.lower(OutreachOptOut.email) == email).first()
    if opt_out:
        db.delete(opt_out)
        db.commit()
        return jsonify({"is_opted_out": False, "message": "You are now opted in to receive friendly CodeRed donation reminders."})
    else:
        new_opt = OutreachOptOut(email=email, opt_out_type="all_non_essential", reason="Donor opted out via dashboard")
        db.add(new_opt)
        db.commit()
        return jsonify({"is_opted_out": True, "message": "You have opted out of routine donation reminders."})


@api_bp.route("/donor/email-send-test", methods=["POST"])
@require_user
def donor_email_send_test(user, db):
    email = (user.email or "").strip().lower()
    if not email:
        return error_response("No email registered on your account", 400)
    from email_service import send_gmail_message, get_email_template_preview
    preview = get_email_template_preview("reminder", sample_name=user.name or "Valued Lifesaver")
    success, msg = send_gmail_message(
        to_email=email,
        subject=f"[TEST] {preview['subject']}",
        html_content=preview["html"],
        email_type="test_reminder",
        recipient_name=user.name or "Valued Lifesaver",
        db=db,
        ignore_opt_out=True
    )
    if success:
        return jsonify({"status": "sent", "message": f"Test reminder email successfully delivered to {email}!"})
    else:
        return error_response(f"Gmail delivery error: {msg}", 500)


@api_bp.route("/drives", methods=["POST"])
@with_db
def create_drive(db):
    try:
        drive = BloodDriveCreate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    new_drive = BloodDrive(**drive.model_dump())
    db.add(new_drive)
    db.commit()
    db.refresh(new_drive)

    # Automatically notify opted-in donors about new blood donation drive
    try:
        from email_service import trigger_camp_invitations
        trigger_camp_invitations(new_drive, db)
    except Exception as drive_email_err:
        print(f"[Drive] Camp invitation notice: {drive_email_err}")

    return jsonify(BloodDriveResponse.model_validate(new_drive).model_dump(mode="json"))


@api_bp.route("/drives", methods=["GET"])
@with_db
def get_drives(db):
    try:
        BloodDrive.__table__.create(bind=engine, checkfirst=True)
    except Exception:
        pass
    drives = db.query(BloodDrive).order_by(BloodDrive.start_date.desc()).all()
    return jsonify([BloodDriveResponse.model_validate(d).model_dump(mode="json") for d in drives])


@api_bp.route("/nearby-users", methods=["POST"])
@require_user
def nearby_users(user, db):
    try:
        payload = NearbyUsersRequest.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    radius_km = payload.radius_km if payload.radius_km is not None else 3
    radius_km = max(0.01, min(50, float(radius_km)))

    donors = filter_users(
        _donor_users_query(db).all(),
        blood_type=payload.blood_type,
        gender=payload.gender,
        active_only=bool(payload.active_only),
    )
    nearby = donors_within_radius(donors, payload.lat, payload.lon, radius_km)

    return jsonify({
        "nearby": [_donor_search_payload(d, dist) for d, dist in nearby],
        "center": {"lat": payload.lat, "lon": payload.lon},
        "radius_km": radius_km,
    })


@api_bp.route("/donors/search", methods=["GET"])
@require_user
def donors_search(user, db):
    blood_type = request.args.get("blood_type") or None
    city = request.args.get("city") or None
    hospital = request.args.get("hospital") or None
    radius_km = _float_arg("radius_km", 3, min_val=0.01, max_val=50)

    q = _donor_users_query(db)
    if blood_type:
        q = q.filter(User.blood_type == blood_type)
    if city:
        city_clean = city.strip()
        city_lower = city_clean.lower()
        CITY_VARIANTS = {
            "bangalore": ["bangalore", "bengaluru", "banglore"],
            "bengaluru": ["bangalore", "bengaluru", "banglore"],
            "banglore": ["bangalore", "bengaluru", "banglore"],
            "mumbai": ["mumbai", "bombay"],
            "bombay": ["mumbai", "bombay"],
            "delhi": ["delhi", "new delhi", "ncr"],
            "new delhi": ["delhi", "new delhi", "ncr"],
            "kolkata": ["kolkata", "calcutta"],
            "calcutta": ["kolkata", "calcutta"],
            "chennai": ["chennai", "madras"],
            "madras": ["chennai", "madras"],
        }
        variants = CITY_VARIANTS.get(city_lower, [city_clean])
        city_conditions = []
        for v in variants:
            v_term = f"%{v}%"
            city_conditions.append(User.city.ilike(v_term))
            city_conditions.append(User.state.ilike(v_term))
            city_conditions.append(User.address.ilike(v_term))
        q = q.filter(or_(*city_conditions))
    if hospital:
        hosp_term = f"%{hospital.strip()}%"
        q = q.filter(
            (User.address.ilike(hosp_term)) |
            (User.city.ilike(hosp_term))
        )
    donors = q.all()

    # Prefer live GPS coords from the client; fall back to stored profile coords.
    client_lat = _optional_float_arg("lat")
    client_lng = _optional_float_arg("lng")
    has_client_coords = (
        client_lat is not None
        and client_lng is not None
        and math.isfinite(client_lat)
        and math.isfinite(client_lng)
        and -90 <= client_lat <= 90
        and -180 <= client_lng <= 180
    )
    if has_client_coords:
        lat, lng = client_lat, client_lng
    else:
        lat = float(user.latitude) if user.latitude is not None else None
        lng = float(user.longitude) if user.longitude is not None else None

    strict_radius = has_client_coords and not city and not hospital

    results = []
    for d in donors:
        dist = None
        if lat is not None and lng is not None:
            dlat = float(d.latitude) if d.latitude is not None else None
            dlon = float(d.longitude) if d.longitude is not None else None
            if dlat is not None and dlon is not None:
                try:
                    dist = haversine_km(lat, lng, dlat, dlon)
                except (TypeError, ValueError):
                    dist = None

        if strict_radius and (dist is None or dist > radius_km):
            continue

        payload = _donor_search_payload(d, dist)
        results.append((payload, dist))

    def sort_key(item):
        p, dist = item
        is_live = p.get("is_live_location", False)
        has_dist = dist is not None
        has_loc = p.get("location_type") != "unavailable"

        if is_live and has_dist and dist <= radius_km:
            cat = 0
        elif has_dist and dist <= radius_km:
            cat = 1
        elif is_live:
            cat = 2
        elif has_dist:
            cat = 3
        elif has_loc:
            cat = 4
        else:
            cat = 5

        dist_val = dist if dist is not None else 999999
        return (cat, dist_val, -(p.get("id") or 0))

    results.sort(key=sort_key)
    return jsonify([p for p, _ in results])


# ── Donations ──────────────────────────────────────────────────────────

@api_bp.route("/donations/my", methods=["GET"])
@require_user
def my_donations(user, db):
    status = request.args.get("status")
    q = db.query(Donation).filter(Donation.user_id == user.id)
    if status:
        q = q.filter(Donation.status == status)
    items = q.order_by(Donation.donation_date.desc(), Donation.id.desc()).all()
    return jsonify([_serialize_donation(item) for item in items])


@api_bp.route("/donations/summary", methods=["GET"])
@require_user
def donation_summary(user, db):
    summary = _donation_summary_for_user(db, user)
    return jsonify(summary.model_dump(mode="json"))


@api_bp.route("/upcoming-donations", methods=["GET"])
@require_user
def upcoming_donations(user, db):
    items = db.query(Donation).filter(
        Donation.user_id == user.id,
        Donation.status == "scheduled",
        Donation.donation_date >= date.today(),
    ).order_by(Donation.donation_date.asc()).all()
    return jsonify([_serialize_donation(item) for item in items])


@api_bp.route("/donations/<int:donation_id>/certificate", methods=["GET"])
@require_user
def get_donation_certificate(donation_id, user, db):
    donation = db.query(Donation).get(donation_id)
    if not donation:
        return error_response("Donation record not found", 404)

    is_staff = user_has_role(user, ROLE_ADMIN) or user_has_role(user, ROLE_MANAGER)
    if donation.user_id != user.id and not is_staff:
        return error_response("Access denied", 403)

    # Available for all completed donations
    if donation.status != "completed":
        return error_response("Certificate is only available for completed donations", 403)

    donor = db.query(User).get(donation.user_id)
    donor_name = donor.full_name if donor else (donation.notes or "Valued Blood Donor")
    d_year = donation.donation_date.year if donation.donation_date else datetime.utcnow().year
    cert_id = f"CR-CERT-{d_year}-{donation.id:05d}"
    verified_by = donation.verified_by or "Dr. S. Sharma (Medical Officer)"

    return jsonify({
        "success": True,
        "certificate_id": cert_id,
        "donation_id": donation.id,
        "donor_name": donor_name,
        "blood_type": donation.blood_type or (donor.blood_type if donor else "—"),
        "units_donated": donation.units_donated or 1,
        "donation_date": donation.donation_date.strftime("%Y-%m-%d") if donation.donation_date else None,
        "formatted_date": donation.donation_date.strftime("%B %d, %Y") if donation.donation_date else "—",
        "location": donation.location or "CodeRed Blood Center",
        "verified_by": verified_by,
        "organization": "CodeRed Lifesaver Network",
        "status": "completed",
        "issued_at": datetime.utcnow().isoformat()
    })


@api_bp.route("/donations", methods=["POST"])
@require_user
@parse_body(DonationCreate)
def create_donation(user, db, data):
    status = (data.status or "completed").lower()
    if status not in DONATION_STATUSES:
        return error_response("Invalid donation status", 422)

    if status == "scheduled" and data.donation_date < date.today():
        return error_response("Scheduled donations must be on or after today", 422)

    is_staff = user_has_role(user, ROLE_ADMIN) or user_has_role(user, ROLE_MANAGER)
    if not is_staff and status == "completed":
        status = "pending_verification"

    donation = Donation(
        user_id=user.id,
        blood_type=data.blood_type,
        units_donated=data.units_donated,
        donation_date=data.donation_date,
        location=data.location,
        notes=data.notes,
        status=status,
        verified_by=user.full_name if is_staff and status == "completed" else None,
        blood_drive_id=data.blood_drive_id,
        recorded_by_id=user.id,
    )
    try:
        db.add(donation)
        if status == "completed":
            _sync_user_last_donated(db, user.id)
        db.commit()
        db.refresh(donation)
        return jsonify(_serialize_donation(donation)), 201
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/donations/<int:donation_id>", methods=["PUT"])
@require_user
def update_donation(donation_id, user, db):
    try:
        payload = DonationUpdate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    donation = db.query(Donation).get(donation_id)
    if not donation:
        return error_response("Donation not found", 404)

    is_admin = user_has_role(user, ROLE_ADMIN)
    if donation.user_id != user.id and not is_admin:
        return error_response("Not allowed to update this donation", 403)

    if payload.status and payload.status not in DONATION_STATUSES:
        return error_response("Invalid donation status", 422)

    try:
        if payload.blood_type is not None:
            donation.blood_type = payload.blood_type
        if payload.units_donated is not None:
            donation.units_donated = payload.units_donated
        if payload.donation_date is not None:
            donation.donation_date = payload.donation_date
        if payload.location is not None:
            donation.location = payload.location
        if payload.notes is not None:
            donation.notes = payload.notes
        if payload.blood_drive_id is not None:
            donation.blood_drive_id = payload.blood_drive_id
        if payload.status is not None:
            donation.status = payload.status
        if payload.verified_by is not None:
            donation.verified_by = payload.verified_by
        elif is_admin and payload.status == "completed":
            donation.verified_by = user.full_name

        if donation.status == "completed":
            _sync_user_last_donated(db, donation.user_id)
        db.commit()
        db.refresh(donation)
        return jsonify(_serialize_donation(donation))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/donations/<int:donation_id>", methods=["DELETE"])
@require_user
def delete_donation(donation_id, user, db):
    donation = db.query(Donation).get(donation_id)
    if not donation:
        return error_response("Donation not found", 404)

    is_admin = user_has_role(user, ROLE_ADMIN)
    if donation.user_id != user.id and not is_admin:
        return error_response("Not allowed to delete this donation", 403)

    if not is_admin and donation.status not in {"scheduled", "pending_verification"}:
        return error_response("Only scheduled or pending donations can be deleted", 403)

    user_id = donation.user_id
    try:
        db.delete(donation)
        _sync_user_last_donated(db, user_id)
        db.commit()
        return jsonify({"message": "Donation deleted"})
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/admin/donations", methods=["GET"])
@require_admin
def admin_list_donations(db):
    status = request.args.get("status")
    user_id = request.args.get("user_id", type=int)
    q = db.query(Donation, User.full_name).join(User, User.id == Donation.user_id)
    if status:
        q = q.filter(Donation.status == status)
    if user_id:
        q = q.filter(Donation.user_id == user_id)
    rows = q.order_by(Donation.donation_date.desc(), Donation.id.desc()).all()
    return jsonify([_serialize_donation(donation, donor_name=name) for donation, name in rows])


@api_bp.route("/admin/donations", methods=["POST"])
@require_admin
@parse_body(AdminDonationCreate)
def admin_create_donation(db, data):
    donor = db.query(User).get(data.user_id)
    if not donor:
        return error_response("Donor not found", 404)

    status = (data.status or "completed").lower()
    if status not in DONATION_STATUSES:
        return error_response("Invalid donation status", 422)

    admin = _get_requesting_admin(db)
    donation = Donation(
        user_id=data.user_id,
        blood_type=data.blood_type,
        units_donated=data.units_donated,
        donation_date=data.donation_date,
        location=data.location,
        notes=data.notes,
        status=status,
        verified_by=data.verified_by or (admin.full_name if admin else "Admin"),
        blood_drive_id=data.blood_drive_id,
        recorded_by_id=admin.id if admin else None,
    )
    try:
        db.add(donation)
        if status == "completed":
            _sync_user_last_donated(db, data.user_id)
        db.commit()
        db.refresh(donation)
        return jsonify(_serialize_donation(donation, donor_name=donor.full_name)), 201
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/admin/donations/<int:donation_id>/verify", methods=["PUT"])
@require_admin
def verify_donation(donation_id, db):
    donation = db.query(Donation).get(donation_id)
    if not donation:
        return error_response("Donation not found", 404)
    if donation.status != "pending_verification":
        return error_response("Only pending donations can be verified", 400)

    admin = _get_requesting_admin(db)
    try:
        donation.status = "completed"
        donation.verified_by = admin.full_name if admin else "Admin"
        _sync_user_last_donated(db, donation.user_id)
        db.commit()
        db.refresh(donation)
        donor = db.query(User).get(donation.user_id)
        return jsonify(_serialize_donation(
            donation,
            donor_name=donor.full_name if donor else None,
        ))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/admin/donors/<int:donor_id>/donations", methods=["GET"])
@require_admin
def admin_donor_donations(donor_id, db):
    donor = db.query(User).get(donor_id)
    if not donor:
        return error_response("Donor not found", 404)
    items = db.query(Donation).filter(
        Donation.user_id == donor_id,
    ).order_by(Donation.donation_date.desc(), Donation.id.desc()).all()
    return jsonify([_serialize_donation(item, donor_name=donor.full_name) for item in items])


@api_bp.route("/drives/<int:drive_id>", methods=["PUT"])
@with_db
def update_drive(drive_id, db):
    try:
        payload = BloodDriveUpdate.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    item = db.query(BloodDrive).get(drive_id)
    if not item:
        return error_response("Drive not found", 404)

    try:
        if payload.manager_name is not None:
            item.manager_name = payload.manager_name
        if payload.initiator_name is not None:
            item.initiator_name = payload.initiator_name
        if payload.initiator_email is not None:
            item.initiator_email = payload.initiator_email
        if payload.location is not None:
            item.location = payload.location
        if payload.start_date is not None:
            item.start_date = payload.start_date
        if payload.end_date is not None:
            item.end_date = payload.end_date
        if payload.blood_units_collected is not None:
            item.blood_units_collected = payload.blood_units_collected
        if payload.team_size is not None:
            item.team_size = payload.team_size
        if payload.coordinators is not None:
            item.coordinators = payload.coordinators
        status_before = item.status
        if payload.status is not None:
            item.status = payload.status

        db.add(item)
        db.commit()
        db.refresh(item)

        try:
            if (status_before != "active") and (item.status == "active"):
                base_origin = request.host_url.rstrip("/")
                send_drive_acceptance_email(item, base_origin)
        except Exception:
            pass

        return jsonify(BloodDriveResponse.model_validate(item).model_dump(mode="json"))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


# ── Outreach & Reminders Helpers and Endpoints ─────────────────────────

import re

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")


def _parse_contacts_text(text: str):
    """Parses newline/comma/semicolon delimited contacts into name/email pairs."""
    if not text:
        return []
    lines = re.split(r"[\r\n;,]+", text)
    results = []
    seen = set()
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        email_match = EMAIL_REGEX.search(raw)
        if not email_match:
            continue
        email = email_match.group(0).strip().lower()
        if email in seen:
            continue
        seen.add(email)
        name = raw.replace(email_match.group(0), "").replace("<", "").replace(">", "").strip(" ,:-")
        results.append({
            "name": name if name else None,
            "email": email,
        })
    return results


def _get_eligible_outreach_recipients(db, target_audience, filter_blood_type=None, filter_location=None, unregistered_contacts=None):
    """
    Computes eligible vs skipped recipients honoring:
    1. Active opt-outs from OutreachOptOut table
    2. 24-hour de-duplication from OutreachRecipient table
    3. Existing user exclusions for invitation campaigns
    """
    opted_out_emails = set(
        e[0].strip().lower()
        for e in db.query(OutreachOptOut.email).all()
        if e[0]
    )

    since_24h = datetime.utcnow() - timedelta(hours=24)
    recent_sent_emails = set(
        r[0].strip().lower()
        for r in db.query(OutreachRecipient.recipient_email).filter(
            OutreachRecipient.status == "sent",
            OutreachRecipient.sent_at >= since_24h,
        ).all()
        if r[0]
    )

    eligible = []
    skipped = []

    if target_audience == "unregistered_invites":
        parsed = _parse_contacts_text(unregistered_contacts or "")
        registered_emails = set(
            u[0].strip().lower()
            for u in db.query(User.email).all()
            if u[0]
        )
        for contact in parsed:
            em = contact["email"].lower()
            if em in opted_out_emails:
                skipped.append({"email": em, "name": contact["name"], "reason": "Opted out from outreach"})
            elif em in registered_emails:
                skipped.append({"email": em, "name": contact["name"], "reason": "Already registered donor"})
            elif em in recent_sent_emails:
                skipped.append({"email": em, "name": contact["name"], "reason": "Recently messaged within 24h"})
            else:
                eligible.append({
                    "email": em,
                    "name": contact["name"] or "Potential Donor",
                    "recipient_type": "invitation",
                    "blood_type": None,
                })
    else:  # registered_donors
        query = db.query(User).filter(User.role == ROLE_DONOR)
        if filter_blood_type and filter_blood_type.lower() != "all":
            query = query.filter(User.blood_type == filter_blood_type)
        if filter_location and filter_location.lower() != "all" and filter_location.strip():
            loc = filter_location.strip().lower()
            query = query.filter(
                (func.lower(User.city) == loc) | (func.lower(User.state) == loc)
            )
        donors = query.all()
        for donor in donors:
            em = donor.email.strip().lower()
            if em in opted_out_emails:
                skipped.append({"email": em, "name": donor.full_name, "reason": "Opted out from outreach"})
            elif em in recent_sent_emails:
                skipped.append({"email": em, "name": donor.full_name, "reason": "Recently messaged within 24h"})
            else:
                eligible.append({
                    "email": em,
                    "name": donor.full_name,
                    "recipient_type": "registered",
                    "blood_type": donor.blood_type,
                })

    return eligible, skipped


def _dispatch_campaign(campaign_id, db, base_origin=None):
    """Dispatches pending recipients for an outreach campaign via send_outreach_email."""
    campaign = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
    if not campaign:
        return False
    if campaign.status in ("sent", "processing", "cancelled"):
        return False

    campaign.status = "processing"
    db.commit()

    recipients = db.query(OutreachRecipient).filter(
        OutreachRecipient.campaign_id == campaign.id,
        OutreachRecipient.status == "pending"
    ).all()

    opted_out_emails = set(
        e[0].strip().lower()
        for e in db.query(OutreachOptOut.email).all()
        if e[0]
    )

    success_count = 0
    failed_count = 0
    origin = (base_origin or "http://localhost:8000").rstrip("/")

    for rec in recipients:
        em = rec.recipient_email.strip().lower()
        if em in opted_out_emails:
            rec.status = "skipped_opt_out"
            rec.error_message = "Recipient opted out prior to delivery"
            continue

        try:
            ok = send_outreach_email(
                to_email=rec.recipient_email,
                recipient_name=rec.recipient_name,
                subject=campaign.subject,
                message_body=campaign.message_body,
                campaign_type=campaign.campaign_type,
                action_url=campaign.action_url,
                base_origin=origin,
            )
            if ok:
                rec.status = "sent"
                rec.sent_at = datetime.utcnow()
                success_count += 1
            else:
                rec.status = "failed"
                rec.error_message = "Failed to deliver via SMTP"
                failed_count += 1
        except Exception as ex:
            rec.status = "failed"
            rec.error_message = str(ex)
            failed_count += 1

    campaign.successful_sends = (campaign.successful_sends or 0) + success_count
    campaign.failed_sends = (campaign.failed_sends or 0) + failed_count
    campaign.status = "sent"
    campaign.sent_at = datetime.utcnow()
    db.commit()
    return True


def _process_due_outreach_campaigns(db):
    """Scheduler task executing scheduled campaigns once their execution timestamp is reached."""
    try:
        now = datetime.utcnow()
        due_campaigns = db.query(OutreachCampaign).filter(
            OutreachCampaign.status == "scheduled",
            OutreachCampaign.scheduled_at <= now,
        ).all()
        for camp in due_campaigns:
            _dispatch_campaign(camp.id, db)
    except Exception as e:
        print(f"Error processing due outreach campaigns: {e}")


def _outreach_campaign_json(camp):
    return {
        "id": camp.id,
        "title": camp.title,
        "campaign_type": camp.campaign_type,
        "target_audience": camp.target_audience,
        "filter_blood_type": camp.filter_blood_type or "all",
        "filter_location": camp.filter_location or "all",
        "subject": camp.subject,
        "message_body": camp.message_body,
        "action_url": camp.action_url,
        "scheduled_at": camp.scheduled_at.isoformat() if camp.scheduled_at else None,
        "sent_at": camp.sent_at.isoformat() if camp.sent_at else None,
        "status": camp.status,
        "total_recipients": camp.total_recipients,
        "successful_sends": camp.successful_sends,
        "failed_sends": camp.failed_sends,
        "created_by_id": camp.created_by_id,
        "created_at": camp.created_at.isoformat() if camp.created_at else None,
    }


def _outreach_recipient_json(rec):
    return {
        "id": rec.id,
        "campaign_id": rec.campaign_id,
        "recipient_email": rec.recipient_email,
        "recipient_name": rec.recipient_name,
        "recipient_type": rec.recipient_type,
        "blood_type": rec.blood_type,
        "status": rec.status,
        "sent_at": rec.sent_at.isoformat() if rec.sent_at else None,
        "error_message": rec.error_message,
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
    }


def _outreach_opt_out_json(item):
    return {
        "id": item.id,
        "email": item.email,
        "opt_out_type": item.opt_out_type,
        "reason": item.reason,
        "opted_out_at": item.opted_out_at.isoformat() if item.opted_out_at else None,
    }


@api_bp.route("/admin/outreach/stats", methods=["GET"])
@require_admin_or_manager
def admin_outreach_stats(db):
    total_campaigns = db.query(OutreachCampaign).count()
    sent_campaigns = db.query(OutreachCampaign).filter(OutreachCampaign.status == "sent").count()
    scheduled_campaigns = db.query(OutreachCampaign).filter(OutreachCampaign.status == "scheduled").count()
    total_sent = db.query(func.coalesce(func.sum(OutreachCampaign.successful_sends), 0)).scalar() or 0
    total_opt_outs = db.query(OutreachOptOut).count()
    return jsonify({
        "total_campaigns": total_campaigns,
        "sent_campaigns": sent_campaigns,
        "scheduled_campaigns": scheduled_campaigns,
        "total_messages_sent": int(total_sent),
        "total_opt_outs": total_opt_outs,
    })


@api_bp.route("/admin/outreach/preview", methods=["POST"])
@require_admin_or_manager
def admin_outreach_preview(db):
    try:
        data = request.get_json(silent=True) or {}
        target_audience = data.get("target_audience", "registered_donors")
        filter_blood_type = data.get("filter_blood_type", "all")
        filter_location = data.get("filter_location", "all")
        unregistered_contacts = data.get("unregistered_contacts", "")

        eligible, skipped = _get_eligible_outreach_recipients(
            db,
            target_audience=target_audience,
            filter_blood_type=filter_blood_type,
            filter_location=filter_location,
            unregistered_contacts=unregistered_contacts,
        )

        return jsonify({
            "eligible_count": len(eligible),
            "skipped_count": len(skipped),
            "sample_recipients": eligible[:5],
            "skipped_breakdown": skipped[:10],
        })
    except Exception as e:
        return error_response(str(e), 500)


@api_bp.route("/admin/outreach/campaigns", methods=["GET"])
@require_admin_or_manager
def admin_outreach_list_campaigns(db):
    campaigns = db.query(OutreachCampaign).order_by(OutreachCampaign.created_at.desc()).all()
    return jsonify([_outreach_campaign_json(c) for c in campaigns])


@api_bp.route("/admin/outreach/campaigns", methods=["POST"])
@require_admin_or_manager
def admin_outreach_create_campaign(db):
    try:
        raw_data = request.get_json(silent=True) or {}
        payload = OutreachCampaignCreate(**raw_data)

        token = request.cookies.get("token")
        actor_id = TokentoID.get(token)

        eligible, skipped = _get_eligible_outreach_recipients(
            db,
            target_audience=payload.target_audience,
            filter_blood_type=payload.filter_blood_type,
            filter_location=payload.filter_location,
            unregistered_contacts=payload.unregistered_contacts,
        )

        if not eligible and not payload.scheduled_at:
            return error_response(
                "No eligible recipients found. Recipients may have opted out, been messaged within the last 24h, or do not match filters.",
                400
            )

        campaign = OutreachCampaign(
            title=payload.title,
            campaign_type=payload.campaign_type,
            target_audience=payload.target_audience,
            filter_blood_type=payload.filter_blood_type,
            filter_location=payload.filter_location,
            subject=payload.subject,
            message_body=payload.message_body,
            action_url=payload.action_url,
            status="draft",
            total_recipients=len(eligible),
            successful_sends=0,
            failed_sends=0,
            created_by_id=actor_id,
        )
        db.add(campaign)
        db.commit()
        db.refresh(campaign)

        for item in eligible:
            rec = OutreachRecipient(
                campaign_id=campaign.id,
                recipient_email=item["email"],
                recipient_name=item["name"],
                recipient_type=item["recipient_type"],
                blood_type=item["blood_type"],
                status="pending",
            )
            db.add(rec)
        db.commit()

        # Handle scheduled vs immediate send
        is_scheduled = False
        if payload.scheduled_at:
            try:
                clean_iso = payload.scheduled_at.replace("Z", "")
                dt = datetime.fromisoformat(clean_iso)
                if dt > datetime.utcnow():
                    campaign.status = "scheduled"
                    campaign.scheduled_at = dt
                    db.commit()
                    is_scheduled = True
            except Exception as ex:
                print(f"Invalid scheduled_at datetime: {ex}")

        if not is_scheduled:
            base_origin = request.host_url.rstrip("/")
            _dispatch_campaign(campaign.id, db, base_origin=base_origin)
            db.refresh(campaign)

        return jsonify(_outreach_campaign_json(campaign)), 201
    except ValidationError as ve:
        return error_response(str(ve), 422)
    except Exception as e:
        db.rollback()
        return error_response(str(e), 500)


@api_bp.route("/admin/outreach/campaigns/<int:campaign_id>", methods=["GET"])
@require_admin_or_manager
def admin_outreach_get_campaign(db, campaign_id):
    camp = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
    if not camp:
        return error_response("Campaign not found", 404)
    recipients = db.query(OutreachRecipient).filter(OutreachRecipient.campaign_id == camp.id).order_by(OutreachRecipient.id.asc()).all()
    result = _outreach_campaign_json(camp)
    result["recipients"] = [_outreach_recipient_json(r) for r in recipients]
    return jsonify(result)


@api_bp.route("/admin/outreach/campaigns/<int:campaign_id>/send-now", methods=["POST"])
@require_admin_or_manager
def admin_outreach_send_now(db, campaign_id):
    camp = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
    if not camp:
        return error_response("Campaign not found", 404)
    if camp.status == "sent":
        return error_response("Campaign has already been sent", 400)
    base_origin = request.host_url.rstrip("/")
    _dispatch_campaign(camp.id, db, base_origin=base_origin)
    db.refresh(camp)
    return jsonify(_outreach_campaign_json(camp))


@api_bp.route("/admin/outreach/campaigns/<int:campaign_id>", methods=["DELETE"])
@require_admin_or_manager
def admin_outreach_delete_campaign(db, campaign_id):
    camp = db.query(OutreachCampaign).filter(OutreachCampaign.id == campaign_id).first()
    if not camp:
        return error_response("Campaign not found", 404)
    db.query(OutreachRecipient).filter(OutreachRecipient.campaign_id == camp.id).delete()
    db.delete(camp)
    db.commit()
    return jsonify({"message": f"Campaign #{campaign_id} deleted successfully"})


@api_bp.route("/admin/outreach/opt-outs", methods=["GET"])
@require_admin_or_manager
def admin_outreach_list_opt_outs(db):
    items = db.query(OutreachOptOut).order_by(OutreachOptOut.opted_out_at.desc()).all()
    return jsonify([_outreach_opt_out_json(item) for item in items])


@api_bp.route("/admin/outreach/opt-outs/<int:opt_out_id>", methods=["DELETE"])
@require_admin_or_manager
def admin_outreach_delete_opt_out(db, opt_out_id):
    item = db.query(OutreachOptOut).filter(OutreachOptOut.id == opt_out_id).first()
    if not item:
        return error_response("Opt-out record not found", 404)
    db.delete(item)
    db.commit()
    return jsonify({"message": f"Opt-out for {item.email} removed successfully"})


@api_bp.route("/outreach/opt-out", methods=["GET", "POST"])
@api_bp.route("/unsubscribe", methods=["GET", "POST"])
@with_db
def outreach_opt_out(db):
    def _send_unsubscribe_sms(target_email: str) -> tuple[bool, str]:
        try:
            user_rec = db.query(User).filter(func.lower(User.email) == target_email).first()
            if user_rec and user_rec.phone_number:
                from sms_service import send_sms
                return send_sms(
                    user_rec.phone_number,
                    "You have successfully unsubscribed from CodeRed emails.",
                )
            return False, "No registered mobile number found for user"
        except Exception as sms_err:
            print(f"[Unsubscribe] SMS dispatch warning: {sms_err}")
            return False, str(sms_err)

    if request.method == "GET":
        email = request.args.get("email", "").strip().lower()
        token = request.args.get("token", "").strip()
        if email and "@" in email:
            from email_service import verify_unsubscribe_token
            if token and not verify_unsubscribe_token(email, token):
                html_err = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Invalid Unsubscribe Link - CodeRed</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0b1120; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }
        .card { background: #1e293b; border-radius: 12px; padding: 40px 32px; max-width: 480px; text-align: center; box-shadow: 0 10px 25px rgba(0,0,0,0.5); border: 1px solid #334155; }
        .icon { display: inline-flex; align-items: center; justify-content: center; width: 64px; height: 64px; border-radius: 50%; background: #450a0a; color: #f87171; font-size: 32px; margin-bottom: 20px; }
        h1 { margin: 0 0 12px; font-size: 22px; color: #f87171; }
        p { color: #94a3b8; font-size: 15px; line-height: 1.6; margin-bottom: 24px; }
        .btn { display: inline-block; background: #b3263a; color: #fff; text-decoration: none; padding: 10px 24px; border-radius: 8px; font-weight: 600; font-size: 14px; }
    </style>
</head>
<body>
    <div class="card">
        <div class="icon">✕</div>
        <h1>Invalid Verification Link</h1>
        <p>This unsubscribe link is invalid or expired. To update your notification preferences safely, please visit your account dashboard or contact CodeRed support.</p>
        <a href="/index.html" class="btn">Return to CodeRed</a>
    </div>
</body>
</html>"""
                return make_response(html_err, 400, {"Content-Type": "text/html"})

            existing = db.query(OutreachOptOut).filter(func.lower(OutreachOptOut.email) == email).first()
            newly_unsubscribed = existing is None
            if newly_unsubscribed:
                opt_out = OutreachOptOut(
                    email=email,
                    opt_out_type="all_non_essential",
                    reason="Registration email unsubscribe link",
                )
                db.add(opt_out)
                db.commit()
                # Send confirmation SMS only after database unsubscribe succeeds
                _send_unsubscribe_sms(email)

            from html import escape as _html_escape
            safe_email_html = _html_escape(email)
            html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Unsubscribed - CodeRed</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0b1120; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
        .card {{ background: #1e293b; border-radius: 12px; padding: 40px 32px; max-width: 480px; text-align: center; box-shadow: 0 10px 25px rgba(0,0,0,0.5); border: 1px solid #334155; }}
        .icon {{ display: inline-flex; align-items: center; justify-content: center; width: 64px; height: 64px; border-radius: 50%; background: #064e3b; color: #34d399; font-size: 32px; margin-bottom: 20px; }}
        h1 {{ margin: 0 0 12px; font-size: 22px; color: #f1f5f9; }}
        p {{ color: #94a3b8; font-size: 14.5px; line-height: 1.6; margin-bottom: 20px; }}
        .email-tag {{ display: inline-block; background: #0f172a; padding: 6px 14px; border-radius: 6px; font-weight: 600; color: #38bdf8; margin-bottom: 20px; font-size: 14px; word-break: break-all; }}
        .notice {{ background: #0f172a; border-left: 3px solid #10b981; padding: 12px 14px; text-align: left; font-size: 13px; color: #cbd5e1; border-radius: 4px; margin-bottom: 24px; line-height: 1.5; }}
        .btn {{ display: inline-block; background: #b3263a; color: #fff; text-decoration: none; padding: 10px 24px; border-radius: 8px; font-weight: 600; font-size: 14px; transition: background 0.2s; }}
        .btn:hover {{ background: #991b1b; }}
    </style>
</head>
<body>
    <div class="card">
        <div class="icon">✓</div>
        <h1>You have successfully unsubscribed from CodeRed emails.</h1>
        <div class="email-tag">{safe_email_html}</div>
        <p>Your email subscription status has been updated. You will no longer receive promotional or optional CodeRed emails.</p>
        <div class="notice">
            <strong>Security &amp; Account Access Protected:</strong> Essential account, security, and important service-related emails (such as login alerts and password reset codes) remain active to keep your account safe.
        </div>
        <a href="/index.html" class="btn">Return to CodeRed</a>
    </div>
</body>
</html>"""
            return make_response(html, 200, {"Content-Type": "text/html"})
        return jsonify({"message": "Please provide an email to unsubscribe."}), 400

    try:
        data = request.get_json(silent=True) or {}
        email = (
            data.get("email")
            or request.form.get("email")
            or request.args.get("email")
            or ""
        ).strip().lower()
        token = (
            data.get("token")
            or request.form.get("token")
            or request.args.get("token")
            or ""
        ).strip()
        reason = data.get("reason") or request.form.get("reason") or "User requested opt-out"
        if not email or "@" not in email:
            return error_response("Valid email is required", 400)
        if token:
            from email_service import verify_unsubscribe_token
            if not verify_unsubscribe_token(email, token):
                return error_response("Invalid unsubscribe token", 400)
        existing = db.query(OutreachOptOut).filter(func.lower(OutreachOptOut.email) == email).first()
        sms_sent = False
        sms_status = "Already unsubscribed"
        if not existing:
            opt = OutreachOptOut(email=email, opt_out_type="all_non_essential", reason=reason)
            db.add(opt)
            db.commit()
            sms_sent, sms_status = _send_unsubscribe_sms(email)
        return jsonify({
            "message": "You have successfully unsubscribed from CodeRed emails.",
            "email": email,
            "sms_sent": sms_sent,
            "sms_status": sms_status,
        })
    except Exception as e:
        db.rollback()
        return error_response(str(e), 500)


# ── Register blueprint and serve frontend ──────────────────────────────

app.register_blueprint(api_bp, url_prefix="/api")


# ── Protected pages configuration ──────────────────────────────────────
PROTECTED_PAGES = {
    # Donor Dashboard & Private Account Pages (Only donors)
    "dashboard.html": {"roles": (ROLE_DONOR,), "type": "donor"},
    # Admin / Management Dashboards & Private Management Pages (Only admin / manager)
    "admindashboard.html": {"roles": (ROLE_ADMIN, ROLE_MANAGER), "type": "admin"},
    "managerdashboard.html": {"roles": (ROLE_MANAGER, ROLE_ADMIN), "type": "manager"},
    "bloodbankdashboard.html": {"roles": (ROLE_BLOOD_BANK, ROLE_ADMIN), "type": "blood_bank"},
    "donormanagement.html": {"roles": (ROLE_ADMIN, ROLE_MANAGER), "type": "admin"},
    "security.html": {"roles": (ROLE_ADMIN, ROLE_MANAGER), "type": "admin"},
    "bloodbank.html": {"roles": (ROLE_ADMIN, ROLE_MANAGER, ROLE_BLOOD_BANK), "type": "admin"},
    "requests.html": {"roles": (ROLE_ADMIN, ROLE_MANAGER), "type": "admin"},
}


@app.route("/favicon.ico")
def serve_favicon():
    favicon_path = os.path.join(FRONTEND_DIR, "images", "favicon.ico")
    if os.path.isfile(favicon_path):
        return send_from_directory(os.path.join(FRONTEND_DIR, "images"), "favicon.ico", mimetype="image/x-icon")
    return ("", 204)


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path):
    # Never serve frontend HTML for missing API routes.
    if path == "api" or path.startswith("api/"):
        return error_response("API endpoint not found", 404)

    if not path:
        path = "index.html"

    # Normalize path for checking
    clean_path = path.lstrip("/").lower()
    if clean_path in ("unsubscribe", "unsubscribe.html"):
        query_string = request.query_string.decode("utf-8")
        return redirect(f"/api/outreach/opt-out?{query_string}" if query_string else "/api/outreach/opt-out")

    html_target = clean_path if clean_path.endswith(".html") else f"{clean_path}.html"

    # 1. Protected Pages Check (Server-side Session & Role Enforcement)
    if html_target in PROTECTED_PAGES:
        page_config = PROTECTED_PAGES[html_target]
        token = _extract_session_token()
        is_valid, reason, session = session_store.validate_session(token)

        if not is_valid or not session:
            # Unauthenticated or session expired -> redirect to login
            redirect_url = f"/login.html?redirect={quote_plus(html_target)}"
            if reason == "expired":
                redirect_url += "&expired=1"
            resp = redirect(redirect_url, code=302)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
            resp.headers["Expires"] = "0"
            if reason == "expired":
                resp.delete_cookie("token", path="/")
                resp.delete_cookie("session_token", path="/")
            return resp

        # Role-based access control
        if session.role not in page_config["roles"]:
            if session.role in (ROLE_ADMIN, ROLE_MANAGER):
                dest = "/adminDashboard.html"
            elif session.role == ROLE_BLOOD_BANK:
                dest = "/bloodBankDashboard.html"
            else:
                dest = "/dashboard.html"
            if dest.lstrip("/").lower() != html_target:
                resp = redirect(dest, code=302)
                resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
                resp.headers["Pragma"] = "no-cache"
                resp.headers["Expires"] = "0"
                return resp

    # 2. Redirect logged-in user away from login.html or register.html if they already have an active session
    if html_target in ("login.html", "register.html"):
        logged_out = request.args.get("logged_out")
        expired = request.args.get("expired")
        if not logged_out and not expired:
            token = _extract_session_token()
            is_valid, _, session = session_store.validate_session(token, touch=False)
            if is_valid and session:
                redirect_target = request.args.get("redirect")
                if redirect_target and redirect_target.lower() in PROTECTED_PAGES:
                    target_cfg = PROTECTED_PAGES[redirect_target.lower()]
                    if session.role in target_cfg["roles"]:
                        return redirect(f"/{redirect_target}", code=302)
                if session.role in (ROLE_ADMIN, ROLE_MANAGER):
                    return redirect("/adminDashboard.html", code=302)
                elif session.role == ROLE_BLOOD_BANK:
                    return redirect("/bloodBankDashboard.html", code=302)
                else:
                    return redirect("/dashboard.html", code=302)

    full_path = os.path.join(FRONTEND_DIR, path)
    if os.path.isfile(full_path):
        resp = send_from_directory(FRONTEND_DIR, path)
        if html_target in PROTECTED_PAGES:
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
            resp.headers["Expires"] = "0"
        return resp

    if not path.endswith(".html"):
        html_file = f"{path}.html"
        html_full = os.path.join(FRONTEND_DIR, html_file)
        if os.path.isfile(html_full):
            resp = send_from_directory(FRONTEND_DIR, html_file)
            if html_file.lower() in PROTECTED_PAGES:
                resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
                resp.headers["Pragma"] = "no-cache"
                resp.headers["Expires"] = "0"
            return resp

    return send_from_directory(FRONTEND_DIR, "index.html")


@app.after_request
def add_security_and_cache_headers(response):
    """Enforce strict no-cache on protected pages and APIs to prevent bfcache replay."""
    clean_path = request.path.lstrip("/").lower()
    html_target = clean_path if clean_path.endswith(".html") else f"{clean_path}.html"
    is_protected_html = html_target in PROTECTED_PAGES
    is_auth_html = html_target in ("login.html", "register.html")
    is_api = request.path.startswith("/api/")

    if is_protected_html or is_auth_html or is_api:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0, post-check=0, pre-check=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    elif clean_path.endswith((".js", ".css")):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


# ── Scheduler and monitoring ───────────────────────────────────────────

scheduler = BackgroundScheduler()
scheduler.add_job(lambda: session_store.cleanup_expired(), "interval", minutes=5)
scheduler.add_job(lambda: check_ending_drives(next(get_db())), "cron", hour=8)
scheduler.add_job(lambda: _process_due_outreach_campaigns(next(get_db())), "interval", minutes=1)


def _run_scheduled_donation_reminders():
    try:
        from email_service import trigger_donation_reminders
        db = next(get_db())
        try:
            trigger_donation_reminders(db, force=False)
        finally:
            db.close()
    except Exception as e:
        print(f"[Scheduler] Donation reminder error: {e}")

scheduler.add_job(_run_scheduled_donation_reminders, "cron", hour=9)
scheduler.start()

atexit.register(lambda: scheduler.shutdown())


class _PassengerApiPrefixMiddleware:
    """Restore /api prefix when cPanel/Phusion Passenger mounts the app at /api and strips it."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        script_name = environ.get("SCRIPT_NAME", "").rstrip("/")
        base_uri = (
            environ.get("PASSENGER_BASE_URI")
            or os.environ.get("PASSENGER_BASE_URI")
            or environ.get("HTTP_X_FORWARDED_PREFIX")
            or ""
        ).rstrip("/")
        path_info = environ.get("PATH_INFO", "")
        request_uri = environ.get("REQUEST_URI", "").split("?", 1)[0]

        if (script_name == "/api" or base_uri == "/api") and not path_info.startswith("/api"):
            environ["PATH_INFO"] = "/api" + (path_info if path_info.startswith("/") else "/" + path_info)
            environ["SCRIPT_NAME"] = ""
        elif request_uri.startswith("/api/") and not path_info.startswith("/api"):
            environ["PATH_INFO"] = "/api" + (path_info if path_info.startswith("/") else "/" + path_info)
        elif request_uri == "/api" and path_info in ("", "/"):
            environ["PATH_INFO"] = "/api"
        elif not path_info.startswith("/api") and (
            any(k.startswith("PASSENGER_") for k in os.environ)
            or "passenger" in environ.get("SERVER_SOFTWARE", "").lower()
            or "wsgi-loader" in (sys.argv[0] if sys.argv else "").lower()
            or "passenger" in (sys.argv[0] if sys.argv else "").lower()
            or environ.get("REQUEST_METHOD", "GET").upper() in ("POST", "PUT", "PATCH", "DELETE")
        ):
            clean = path_info.lstrip("/").lower()
            if clean and clean not in ("logout", "unsubscribe", "favicon.ico") and "." not in clean.rsplit("/", 1)[-1]:
                environ["PATH_INFO"] = "/api/" + path_info.lstrip("/")

        return self.wsgi_app(environ, start_response)


app.wsgi_app = _PassengerApiPrefixMiddleware(app.wsgi_app)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=False)

# cPanel / Passenger WSGI entrypoint
application = app
