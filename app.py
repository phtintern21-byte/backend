from uuid import uuid4
import requests
from datetime import datetime, timedelta, date
from db import get_db, engine, Base, SessionLocal
from passlib.context import CryptContext
from models import (
    User, BloodUnit, Request as RequestModel, LoginActivity,
    BloodDrive, BloodBank, BloodDriveCollaboration, Donation,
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
    BloodBankUpdateRequest, BloodBankResponse, BloodBankInventoryItem,
    BloodBankStatusUpdate, NearbyUsersRequest, LocationUpdateRequest,
    BloodDriveCollaborationCreate, BloodDriveCollaborationUpdate,
    BloodDriveCollaborationResponse, AdminUserUpdateRequest, AdminUserRoleUpdate,
    DonationCreate, AdminDonationCreate, DonationUpdate, DonationResponse,
    DonationSummaryResponse, EligibilityResponse,
)
from geo import donors_within_radius
from eligibility import evaluate_donor_eligibility, DONATION_INTERVAL_DAYS
from search import filter_users
import atexit
from email_service import check_ending_drives, send_drive_acceptance_email
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import func
from flask import Flask, Blueprint, request, jsonify, send_from_directory, g, make_response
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
api_bp = Blueprint("api", __name__)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

TokenStorage = []
TokentoID = {}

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
        token = request.cookies.get("token")
        if not token or token not in TokentoID:
            return error_response("Not authenticated", 401)
        user = db.query(User).get(TokentoID[token])
        if not user:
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
        "date_of_birth": user.date_of_birth,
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
    token = request.cookies.get("token")
    if not token or token not in TokentoID:
        return None
    user = db.query(User).get(TokentoID[token])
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
    tokens_to_remove = [token for token, uid in TokentoID.items() if uid == user_id]
    for token in tokens_to_remove:
        TokentoID.pop(token, None)
        if token in TokenStorage:
            TokenStorage.remove(token)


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
        token = request.cookies.get("token")
        if not token or token not in TokentoID:
            return error_response("Not authenticated", 401)
        user = db.query(User).get(TokentoID[token])
        if not user or not user_has_role(user, ROLE_ADMIN):
            return error_response("Admins only", 403)
        return f(db=db, *args, **kwargs)
    return wrapper


def require_blood_bank(f):
    @wraps(f)
    @with_db
    def wrapper(*args, db, **kwargs):
        token = request.cookies.get("token")
        if not token or token not in TokentoID:
            return error_response("Not authenticated", 401)
        user = db.query(User).get(TokentoID[token])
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
    return data


# ── helpers ────────────────────────────────────────────────────────────

def _build_full_address(address, city, state, postal_code):
    parts = [p for p in [address, city, state, postal_code] if p]
    return ", ".join(parts)


def _geocode_google(address):
    api_key = os.getenv("GOOGLE_MAPS_API_KEY", "")
    if not api_key or not address:
        return None, None
    try:
        resp = requests.get(
            "https://maps.googleapis.com/maps/api/geocode/json",
            params={"address": address, "key": api_key},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") != "OK":
            return None, None
        loc = (data.get("results") or [{}])[0].get("geometry", {}).get("location") or {}
        lat = loc.get("lat")
        lng = loc.get("lng")
        if lat is None or lng is None:
            return None, None
        return float(lat), float(lng)
    except Exception:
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

    new_token = str(uuid4())
    if new_token not in TokenStorage:
        TokenStorage.append(new_token)
        TokentoID[new_token] = user.id

    try:
        db.add(LoginActivity(
            user_id=user.id,
            login_time=datetime.utcnow(),
            ip_address=client_ip,
            status="success",
            location=None,
        ))
        db.commit()
    except Exception:
        db.rollback()

    body = _serialize_user(user)
    resp = make_response(jsonify(body))
    resp.set_cookie("token", new_token, httponly=True, samesite="Lax", secure=False, max_age=86400)
    return resp


@api_bp.route("/me", methods=["GET"])
@with_db
def get_me(db):
    token = request.cookies.get("token")
    if not token or token not in TokentoID:
        return error_response("Not authenticated", 401)

    user_id = TokentoID[token]
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return error_response("User not found", 404)

    return jsonify(_serialize_user(user))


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

    if not (-90 <= payload.latitude <= 90 and -180 <= payload.longitude <= 180):
        return error_response("Invalid coordinates", 422)

    try:
        user.latitude = str(round(payload.latitude, 6))
        user.longitude = str(round(payload.longitude, 6))
        user.location_updated_at = datetime.utcnow()
        db.add(user)
        db.commit()
        db.refresh(user)
        return jsonify({
            "message": "Location updated",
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
    token = request.cookies.get("token")
    if not token or token not in TokentoID:
        return error_response("Not authenticated", 401)

    try:
        payload = UpdateProfileRequest.model_validate(request.get_json(silent=True) or {})
    except ValidationError as e:
        msg = e.errors()[0].get("msg", "Invalid request")
        return error_response(str(msg), 422)

    user = db.query(User).get(TokentoID[token])
    if not user:
        return error_response("User not found", 404)

    editable_fields = [
        "full_name", "phone_number", "address", "city", "state",
        "postal_code", "gender", "health_conditions",
    ]

    try:
        for field in editable_fields:
            value = getattr(payload, field)
            if value is not None:
                setattr(user, field, value)
        db.add(user)
        db.commit()
        db.refresh(user)
        return jsonify(UserResponse.model_validate(user).model_dump(mode="json"))
    except Exception as e:
        db.rollback()
        return error_response(str(e), 400)


@api_bp.route("/logout", methods=["POST"])
@with_db
def logout(db):
    token = request.cookies.get("token")
    if token and token in TokenStorage:
        TokenStorage.remove(token)
        TokentoID.pop(token, None)

    resp = make_response(jsonify({"message": "Logged out successfully"}))
    resp.delete_cookie("token", samesite="Lax")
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
        from email_service import send_donor_info_email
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
@with_db
def get_manager_stats(db):
    total_users = _donor_users_query(db).count()
    total_blood_units = db.query(func.sum(BloodUnit.units_available)).scalar() or 0
    total_requests = db.query(func.count(RequestModel.id)).scalar()

    return jsonify(ManagerStats(
        total_users=total_users,
        total_blood_units=total_blood_units,
        total_requests=total_requests,
    ).model_dump())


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
        q = q.filter(User.city.ilike(f"%{city}%"))
    if hospital:
        q = q.filter(User.address.ilike(f"%{hospital}%"))
    donors = q.all()

    # Prefer live GPS coords from the client; fall back to stored profile coords.
    lat = _optional_float_arg("lat")
    lng = _optional_float_arg("lng")
    if lat is None or lng is None:
        lat = float(user.latitude) if user.latitude else None
        lng = float(user.longitude) if user.longitude else None

    if lat is not None and lng is not None:
        nearby = donors_within_radius(donors, lat, lng, radius_km)
        return jsonify([_donor_search_payload(d, dist) for d, dist in nearby])

    return jsonify([_donor_search_payload(d) for d in donors])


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


# ── Register blueprint and serve frontend ──────────────────────────────

app.register_blueprint(api_bp, url_prefix="/api")


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path):
    # Never serve frontend HTML for missing API routes.
    if path == "api" or path.startswith("api/"):
        return error_response("API endpoint not found", 404)

    if not path:
        path = "index.html"
    full_path = os.path.join(FRONTEND_DIR, path)
    if os.path.isfile(full_path):
        return send_from_directory(FRONTEND_DIR, path)
    if not path.endswith(".html"):
        html_file = f"{path}.html"
        html_full = os.path.join(FRONTEND_DIR, html_file)
        if os.path.isfile(html_full):
            return send_from_directory(FRONTEND_DIR, html_file)
    return send_from_directory(FRONTEND_DIR, "index.html")


# ── Scheduler and monitoring ───────────────────────────────────────────

scheduler = BackgroundScheduler()
scheduler.add_job(lambda: check_ending_drives(next(get_db())), "cron", hour=8)
scheduler.start()

atexit.register(lambda: scheduler.shutdown())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=False)

# cPanel / Passenger WSGI entrypoint
application = app
