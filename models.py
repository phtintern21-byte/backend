from sqlalchemy import Column, Integer, String, Boolean, Date, Text, TIMESTAMP, JSON, func, Numeric
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.types import TypeDecorator
import json
from db import Base


class SafeJSON(TypeDecorator):
    """A JSON type that handles invalid JSON gracefully by returning an empty list."""
    impl = JSON
    cache_ok = True

    def process_result_value(self, value, dialect):
        if value is None:
            return []
        if isinstance(value, str):
            try:
                return json.loads(value)
            except (json.JSONDecodeError, TypeError):
                return []
        return value


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)

    # User fields
    full_name = Column(String(255), nullable=False)
    email = Column(String(255), unique=True, nullable=False, index=True)
    phone_number = Column(String(20), nullable=False)
    password_hash = Column(String(255), nullable=False)
    blood_type = Column(String(5), nullable=False)
    address = Column(Text)
    city = Column(String(100))
    state = Column(String(100))
    postal_code = Column(String(20))
    date_of_birth = Column(Date, nullable=False)
    gender = Column(String(20))
    last_donated = Column(Date)
    health_conditions = Column(SafeJSON, default=list, nullable=False)  # Safe JSON type that handles invalid data gracefully
    role = Column(String(20), default="donor", nullable=False, index=True)
    is_admin = Column(Boolean, default=False)
    is_manager = Column(Boolean, default=False)
    is_blood_bank = Column(Boolean, default=False)
    latitude = Column(Numeric(9, 6), nullable=True)
    longitude = Column(Numeric(9, 6), nullable=True)
    location_updated_at = Column(TIMESTAMP, nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.current_timestamp())


class BloodUnit(Base):
    # Maps to the existing `blood_inventory` table defined in database.sql
    __tablename__ = "blood_inventory"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    blood_type = Column(String(5), nullable=False)
    units_available = Column(Integer, nullable=False, default=0)
    expiry_date = Column(Date, nullable=True)
    # available, reserved, transfused, expired, pending_test
    status = Column(String(50), default="available")
    blood_bank_id = Column(Integer, nullable=True, index=True)
    min_threshold = Column(Integer, nullable=False, default=10)
    last_updated = Column(TIMESTAMP)  # maps to existing column


class BloodBank(Base):
    __tablename__ = "blood_banks"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, unique=True, index=True)
    facility_name = Column(String(255), nullable=False)
    license_number = Column(String(100), nullable=True)
    contact_person = Column(String(255), nullable=False)
    phone = Column(String(20), nullable=False)
    address = Column(Text, nullable=False)
    city = Column(String(100), nullable=False)
    state = Column(String(100), nullable=False)
    postal_code = Column(String(20), nullable=True)
    operating_hours = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    latitude = Column(Numeric(9, 6), nullable=True)
    longitude = Column(Numeric(9, 6), nullable=True)
    # pending, approved, rejected, suspended
    status = Column(String(50), default="pending")
    created_at = Column(TIMESTAMP, server_default=func.current_timestamp())
    updated_at = Column(TIMESTAMP, server_default=func.current_timestamp(), onupdate=func.current_timestamp())


class Request(Base):
    # Maps to the existing `blood_requests` table defined in database.sql
    __tablename__ = "blood_requests"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, nullable=False)

    # Request fields
    patient_name = Column(Text, nullable=False)
    hospital_name = Column(Text, nullable=False)
    hospital_address = Column(Text, nullable=False)
    contact_person = Column(Text, nullable=False)
    contact_number = Column(Text, nullable=False)
    notes = Column(Text)
    blood_type = Column(String(5), nullable=False)
    units_required = Column(Integer, nullable=False)
    # low, normal, high, critical
    urgency = Column(String(20), default="normal")
    # pending, approved, rejected, in_progress, completed, cancelled
    status = Column(String(50), default="pending")
    requested_date = Column("required_date", Date, nullable=False)
    created_at = Column(TIMESTAMP)
    updated_at = Column(TIMESTAMP)


class BloodDrive(Base):
    __tablename__ = "blood_drives"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)

    # Blood Drive fields
    manager_name = Column(Text, nullable=False)
    initiator_name = Column(Text, nullable=False)
    initiator_email = Column(Text, nullable=True)
    location = Column(Text, nullable=False)
    start_date = Column(Date, nullable=False)
    end_date = Column(Date, nullable=False)
    blood_units_collected = Column(Integer, nullable=False, default=0)
    team_size = Column(Integer, nullable=False)
    coordinators = Column(SafeJSON)
    # upcoming, active, completed, cancelled
    status = Column(String(50), default="upcoming")
    created_at = Column(TIMESTAMP, default=func.now())


class BloodDriveCollaboration(Base):
    __tablename__ = "blood_drive_collaborations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    blood_drive_id = Column(Integer, nullable=False, index=True)
    blood_bank_id = Column(Integer, nullable=False, index=True)
    # collection_point, supply_partner, host
    role = Column(String(50), default="collection_point")
    blood_types = Column(SafeJSON, default=list, nullable=False)
    units_committed = Column(Integer, nullable=False, default=0)
    # invited, confirmed, active, completed, cancelled
    status = Column(String(50), default="confirmed")
    notes = Column(Text, nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.current_timestamp())


class Donation(Base):
    __tablename__ = "donations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    blood_type = Column(String(5), nullable=False)
    units_donated = Column(Integer, nullable=False, default=1)
    donation_date = Column(Date, nullable=False)
    location = Column(String(255), nullable=True)
    notes = Column(Text, nullable=True)
    # scheduled, completed, cancelled, pending_verification
    status = Column(String(50), default="completed", nullable=False)
    verified_by = Column(String(255), nullable=True)
    blood_drive_id = Column(Integer, nullable=True)
    recorded_by_id = Column(Integer, nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.current_timestamp())


class LoginActivity(Base):
    __tablename__ = "login_activity"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, nullable=False)
    login_time = Column(TIMESTAMP, nullable=False)
    ip_address = Column(String(45))
    status = Column(String(20))  # success / failed
    location = Column(String(100))
