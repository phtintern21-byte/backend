from sqlalchemy import Column, Integer, String, Boolean, Date, Text, TIMESTAMP, JSON, func, Numeric
from sqlalchemy.types import TypeDecorator
import json
from configuration import Base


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
    date_of_birth = Column(Date, nullable=True)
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


class OutreachCampaign(Base):
    """Stores outreach broadcasts, reminders, and registration invitations."""
    __tablename__ = "outreach_campaigns"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    title = Column(String(255), nullable=False)
    # urgent_requirement, camp_reminder, awareness, registration_invite, general_update
    campaign_type = Column(String(50), nullable=False, default="general_update")
    # registered_donors, unregistered_invites
    target_audience = Column(String(50), nullable=False, default="registered_donors")
    filter_blood_type = Column(String(10), nullable=True)
    filter_location = Column(String(100), nullable=True)
    subject = Column(String(255), nullable=False)
    message_body = Column(Text, nullable=False)
    action_url = Column(String(500), nullable=True)
    scheduled_at = Column(TIMESTAMP, nullable=True)
    sent_at = Column(TIMESTAMP, nullable=True)
    # draft, scheduled, processing, sent, cancelled
    status = Column(String(50), default="sent", nullable=False)
    total_recipients = Column(Integer, default=0, nullable=False)
    successful_sends = Column(Integer, default=0, nullable=False)
    failed_sends = Column(Integer, default=0, nullable=False)
    created_by_id = Column(Integer, nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.current_timestamp())


class OutreachRecipient(Base):
    """Delivery log for each outreach recipient with delivery status and de-duplication tracking."""
    __tablename__ = "outreach_recipients"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    campaign_id = Column(Integer, nullable=False, index=True)
    recipient_email = Column(String(255), nullable=False, index=True)
    recipient_name = Column(String(255), nullable=True)
    # registered, invitation
    recipient_type = Column(String(50), default="registered", nullable=False)
    blood_type = Column(String(10), nullable=True)
    # pending, sent, failed, skipped_opt_out, skipped_recent_duplicate
    status = Column(String(50), default="pending", nullable=False)
    sent_at = Column(TIMESTAMP, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.current_timestamp())


class OutreachOptOut(Base):
    """Tracks emails that have opted out from non-essential outreach messages."""
    __tablename__ = "outreach_opt_outs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    opt_out_type = Column(String(50), default="all_non_essential", nullable=False)
    reason = Column(Text, nullable=True)
    opted_out_at = Column(TIMESTAMP, server_default=func.current_timestamp())


class SystemEmailLog(Base):
    """Real audit log of every email sent through the official CodeRed Gmail integration."""
    __tablename__ = "system_email_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    recipient_email = Column(String(255), nullable=False, index=True)
    recipient_name = Column(String(255), nullable=True)
    # welcome, donation_reminder, camp_invitation, urgent_request, drive_acceptance, donor_info, test_email
    email_type = Column(String(50), nullable=False, index=True)
    subject = Column(String(255), nullable=False)
    # sent, failed, skipped_opt_out, skipped_duplicate
    status = Column(String(50), default="sent", nullable=False)
    error_message = Column(Text, nullable=True)
    sent_at = Column(TIMESTAMP, server_default=func.current_timestamp())
    metadata_json = Column(Text, nullable=True)


class EmailConfiguration(Base):
    """Manager-configurable email settings and reminder intervals."""
    __tablename__ = "email_configurations"

    id = Column(Integer, primary_key=True, default=1)
    reminder_interval_days = Column(Integer, default=90, nullable=False)  # 30, 60, 90, 120 days
    reminders_enabled = Column(Boolean, default=True, nullable=False)
    welcome_enabled = Column(Boolean, default=True, nullable=False)
    camp_invitations_enabled = Column(Boolean, default=True, nullable=False)
    urgent_alerts_enabled = Column(Boolean, default=True, nullable=False)
    last_reminder_run = Column(TIMESTAMP, nullable=True)
    updated_at = Column(TIMESTAMP, server_default=func.current_timestamp(), onupdate=func.current_timestamp())
