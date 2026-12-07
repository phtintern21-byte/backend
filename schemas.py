from pydantic import BaseModel, EmailStr
from typing import List, Optional
from datetime import date, datetime

class RegisterRequest(BaseModel):
    full_name: str
    email: EmailStr
    phone_number: str
    password: str
    blood_type: str
    date_of_birth: Optional[date] = None
    gender: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    postal_code: Optional[str] = None
    health_conditions: Optional[List[str]] = None
    is_admin: bool = False
    age: Optional[int] = None
    # Optional client-provided geo-coordinates
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    location_accuracy_m: Optional[float] = None

class LoginRequest(BaseModel):
    email: str
    password: str

class ForgotPasswordRequest(BaseModel):
    email: EmailStr

class VerifyResetCodeRequest(BaseModel):
    email: EmailStr
    otp: str

class ResetPasswordRequest(BaseModel):
    email: EmailStr
    otp: str
    new_password: str

class UserBase(BaseModel):
    email: EmailStr
    full_name: str

class UserCreate(UserBase):
    password: str

class UserResponse(UserBase):
    id: int
    phone_number: str
    blood_type: str
    date_of_birth: Optional[date] = None
    gender: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    postal_code: Optional[str] = None
    health_conditions: Optional[List[str]] = None
    role: str = "donor"
    is_admin: bool
    is_manager: bool = False
    is_blood_bank: bool = False
    last_donated: Optional[date] = None
    created_at: Optional[datetime] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    location_updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class UpdateProfileRequest(BaseModel):
    full_name: Optional[str] = None
    phone_number: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    postal_code: Optional[str] = None
    gender: Optional[str] = None
    date_of_birth: Optional[date] = None
    health_conditions: Optional[List[str]] = None

class BloodUnitResponse(BaseModel):
    id: int
    blood_type: str
    units_available: int
    expiry_date: Optional[date]
    status: str
    class Config:
        from_attributes = True

class RequestResponse(BaseModel):
    id: int
    patient_name: str
    blood_type: str
    units_required: int
    status: str
    requested_date: date
    urgency: Optional[str] = None
    created_at: Optional[datetime] = None
    hospital_name: Optional[str] = None
    class Config:
        from_attributes = True


class BloodRequestCreate(BaseModel):
    patient_name: str
    blood_type: str
    units_required: int
    hospital_name: str
    hospital_address: str
    contact_person: str
    contact_number: str
    urgency: Optional[str] = "normal"
    requested_date: date
    notes: Optional[str] = None


class BloodRequestUpdate(BaseModel):
    blood_type: Optional[str] = None
    units_required: Optional[int] = None
    requested_date: Optional[date] = None
    status: Optional[str] = None

class LoginActivityResponse(BaseModel):
    id: int
    user_id: int
    login_time: datetime
    ip_address: Optional[str]
    status: str
    location: Optional[str]
    class Config:
        from_attributes = True

class AdminStats(BaseModel):
    total_donors: int
    active_donors: int
    total_blood_units: int
    expired_units: int
    pending_tests: int
    # Drive statistics (mapped to old request field names for frontend compatibility)
    total_requests: int  # Total drives
    pending_requests: int  # Upcoming drives
    completed_requests: int  # Completed drives
    cancelled_requests: int  # Cancelled drives
    # Additional drive stats
    active_drives: int
    # Blood request statistics (for backward compatibility)
    total_blood_requests: int
    pending_blood_requests: int
    completed_blood_requests: int
    cancelled_blood_requests: int
    upcoming_donations: int = 0
    pending_verifications: int = 0

class ManagerStats(BaseModel):
    total_users: int
    total_blood_units: int
    total_requests: int

class AdminDonorResponse(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    phone_number: str
    blood_type: str
    city: Optional[str] = None
    last_donated: Optional[date] = None
    total_donations: int = 0
    upcoming_donations: int = 0
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class AdminUserListResponse(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    phone_number: str
    blood_type: str
    role: str
    city: Optional[str] = None
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class AdminUserUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    phone_number: Optional[str] = None
    role: Optional[str] = None


class AdminUserRoleUpdate(BaseModel):
    role: str


class DonorSearchResult(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    phone_number: str
    blood_type: str
    city: Optional[str] = None
    state: Optional[str] = None
    address: Optional[str] = None
    postal_code: Optional[str] = None
    last_donated: Optional[date] = None
    created_at: Optional[datetime] = None
    distance_km: Optional[float] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    location_updated_at: Optional[datetime] = None
    is_live_location: Optional[bool] = False
    location: Optional[str] = None
    location_type: Optional[str] = None
    area: Optional[str] = None

    class Config:
        from_attributes = True


class LocationUpdateRequest(BaseModel):
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    accuracy_m: Optional[float] = None
    active: Optional[bool] = True


class NearbyUsersRequest(BaseModel):
    lat: float
    lon: float
    radius_km: Optional[float] = 3
    blood_type: Optional[str] = None
    gender: Optional[str] = None
    active_only: Optional[bool] = True

# Modify the BloodDriveBase class to include initiator_email instead of coordinator_email
class BloodDriveBase(BaseModel):
    manager_name: str
    initiator_name: str
    location: str
    start_date: date
    end_date: date
    blood_units_collected: int
    team_size: int
    coordinators: Optional[List[str]] = []
    status: str = "upcoming"
    initiator_email: Optional[str] = None  # Replace coordinator_email with this

class BloodDriveCreate(BloodDriveBase):
    pass

class BloodDriveResponse(BloodDriveBase):
    id: int
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class BloodDriveUpdate(BaseModel):
    manager_name: Optional[str] = None
    initiator_name: Optional[str] = None
    initiator_email: Optional[str] = None
    location: Optional[str] = None
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    blood_units_collected: Optional[int] = None
    team_size: Optional[int] = None
    coordinators: Optional[List[str]] = None
    status: Optional[str] = None

class BloodUnitBase(BaseModel):
    blood_type: str
    units_available: int


class BloodBankRegisterRequest(BaseModel):
    facility_name: str
    license_number: Optional[str] = None
    contact_person: str
    email: EmailStr
    phone: str
    password: str
    address: str
    city: str
    state: str
    postal_code: Optional[str] = None
    operating_hours: Optional[str] = None
    description: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class BloodBankUpdateRequest(BaseModel):
    facility_name: Optional[str] = None
    license_number: Optional[str] = None
    contact_person: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    postal_code: Optional[str] = None
    operating_hours: Optional[str] = None
    description: Optional[str] = None


class BloodBankResponse(BaseModel):
    id: int
    user_id: int
    facility_name: str
    license_number: Optional[str] = None
    contact_person: str
    phone: str
    email: Optional[str] = None
    address: str
    city: str
    state: str
    postal_code: Optional[str] = None
    operating_hours: Optional[str] = None
    description: Optional[str] = None
    status: str
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class BloodBankInventoryItem(BaseModel):
    blood_type: str
    units_available: int
    expiry_date: Optional[date] = None
    status: Optional[str] = "available"
    min_threshold: Optional[int] = 10


class BloodBankStatusUpdate(BaseModel):
    status: str


class BloodDriveCollaborationCreate(BaseModel):
    role: Optional[str] = "collection_point"
    blood_types: List[str] = []
    units_committed: int = 0
    notes: Optional[str] = None


class BloodDriveCollaborationUpdate(BaseModel):
    role: Optional[str] = None
    blood_types: Optional[List[str]] = None
    units_committed: Optional[int] = None
    status: Optional[str] = None
    notes: Optional[str] = None


class DonationCreate(BaseModel):
    blood_type: str
    units_donated: int = 1
    donation_date: date
    location: Optional[str] = None
    notes: Optional[str] = None
    status: Optional[str] = "completed"
    blood_drive_id: Optional[int] = None


class AdminDonationCreate(DonationCreate):
    user_id: int
    verified_by: Optional[str] = None


class DonationUpdate(BaseModel):
    blood_type: Optional[str] = None
    units_donated: Optional[int] = None
    donation_date: Optional[date] = None
    location: Optional[str] = None
    notes: Optional[str] = None
    status: Optional[str] = None
    verified_by: Optional[str] = None
    blood_drive_id: Optional[int] = None


class DonationResponse(BaseModel):
    id: int
    user_id: int
    blood_type: str
    units_donated: int
    donation_date: date
    location: Optional[str] = None
    notes: Optional[str] = None
    status: str
    verified_by: Optional[str] = None
    blood_drive_id: Optional[int] = None
    recorded_by_id: Optional[int] = None
    created_at: Optional[datetime] = None
    donor_name: Optional[str] = None
    certificate_id: Optional[str] = None
    is_verified: Optional[bool] = None

    class Config:
        from_attributes = True


class DonationSummaryResponse(BaseModel):
    total_donations: int
    completed_donations: int
    upcoming_donations: int
    pending_verifications: int
    last_donation_date: Optional[date] = None
    total_units_donated: int
    eligible: bool
    days_until_eligible: int
    eligibility_status: str = "eligible"
    eligibility_message: str = "You are eligible to donate"
    eligibility_reasons: List[str] = []
    next_eligible_date: Optional[date] = None
    health_flags: List[str] = []


class EligibilityResponse(BaseModel):
    eligible: bool
    status: str
    message: str
    days_until_eligible: int = 0
    next_eligible_date: Optional[date] = None
    reasons: List[str] = []
    health_flags: List[str] = []
    last_donation_date: Optional[date] = None
    donation_interval_days: int = 56


class BloodDriveCollaborationResponse(BaseModel):
    id: int
    blood_drive_id: int
    blood_bank_id: int
    role: str
    blood_types: List[str] = []
    units_committed: int
    status: str
    notes: Optional[str] = None
    created_at: Optional[datetime] = None
    drive: Optional[BloodDriveResponse] = None

    class Config:
        from_attributes = True


class OutreachCampaignCreate(BaseModel):
    title: str
    campaign_type: str = "general_update"
    target_audience: str = "registered_donors"
    filter_blood_type: Optional[str] = "all"
    filter_location: Optional[str] = "all"
    subject: str
    message_body: str
    action_url: Optional[str] = None
    scheduled_at: Optional[str] = None
    unregistered_contacts: Optional[str] = None


class OutreachOptOutCreate(BaseModel):
    email: str
    reason: Optional[str] = None
