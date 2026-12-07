"""
CodeRed Application Configuration & Email Service (configuration.py)
Standardized according to PROJECT_STRUCTURE.md.

Combines environment-aware application settings, database configurations,
and unified SMTP email delivery services into a single module.
"""

import os
from pathlib import Path
from datetime import date
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from urllib.parse import quote_plus
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Backend directory root — works identically in local development and on cPanel
BACKEND_ROOT = Path(__file__).resolve().parent
ENV_FILE = BACKEND_ROOT / ".env"

# Load local .env when present; platform environment variables take precedence
load_dotenv(ENV_FILE)


def get_env(name: str, default: str | None = None) -> str:
    """Retrieve an environment variable or raise RuntimeError if missing and no default."""
    value = os.getenv(name, default)
    if value is None or value == "":
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value.strip()


# ==============================================================================
# 1. Application & Platform Settings
# ==============================================================================
APP_BASE_URL = os.getenv("APP_BASE_URL", "http://localhost:8000").rstrip("/")
IS_CPANEL = "PASSENGER_APP_ENV" in os.environ or "CPANEL" in os.environ

# ==============================================================================
# 2. Database Connection & ORM Setup (Single Source of Truth)
# ==============================================================================
def _normalize_mysql_host(host: str) -> str:
    """Strip common copy/paste mistakes from cloud DB host values."""
    host = host.strip()
    if host.startswith("@"):
        host = host[1:]
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if "/" in host:
        host = host.split("/", 1)[0]
    if ":" in host and host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.strip()


DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
MYSQL_USER = os.getenv("MYSQL_USER", "codeRed")
MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
MYSQL_HOST = _normalize_mysql_host(os.getenv("MYSQL_HOST", "localhost"))
MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306").split()[0])
MYSQL_DB = os.getenv("MYSQL_DB", "codered").split()[0]

if not DATABASE_URL:
    DATABASE_URL = (
        f"mysql+pymysql://{quote_plus(MYSQL_USER)}:{quote_plus(MYSQL_PASSWORD)}"
        f"@{MYSQL_HOST}:{MYSQL_PORT}/{MYSQL_DB}"
    )

# Create SQLAlchemy engine
engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,       # Avoids stale connections
    pool_recycle=3600,        # Recycles connections every hour
    echo=False                # Set True for SQL debug logs
)

# Session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class for models
Base = declarative_base()


def get_db():
    """Database session helper for Flask routes."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ==============================================================================
# 3. Email / SMTP Settings (Single Source of Truth)
# ==============================================================================
SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587").split()[0])
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
FROM_EMAIL = os.getenv("FROM_EMAIL", SMTP_USERNAME or "notifications@codered.org")

# ==============================================================================
# 4. External APIs
# ==============================================================================
GOOGLE_MAPS_API_KEY = os.getenv("GOOGLE_MAPS_API_KEY", "")


# ==============================================================================
# 5. Unified Email Delivery Service
# ==============================================================================
def send_email(
    to_email: str,
    subject: str,
    html_content: str,
    list_unsubscribe_url: str | None = None,
) -> bool:
    """Send an HTML email via SMTP with TLS encryption."""
    if not to_email:
        print("[EmailService] No recipient email specified.")
        return False
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = FROM_EMAIL
        msg["To"] = to_email
        if list_unsubscribe_url:
            msg["List-Unsubscribe"] = f"<{list_unsubscribe_url}>"
            msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
            plain_part = MIMEText(
                f"{subject}\n\nTo unsubscribe from CodeRed emails, visit:\n{list_unsubscribe_url}\n",
                "plain",
                "utf-8",
            )
            msg.attach(plain_part)

        html_part = MIMEText(html_content, "html", "utf-8")
        msg.attach(html_part)

        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        print(f"[EmailService] Failed to send email to {to_email}: {e}")
        return False


def send_drive_completion_email(drive) -> bool:
    """Send a thank-you email with link to upload post-drive details."""
    if not getattr(drive, "initiator_email", None):
        print(f"[EmailService] No initiator email found for drive {drive.id}")
        return False

    subject = f"Thank You for Hosting the Blood Drive at {drive.location}"
    drive_portal_url = f"{APP_BASE_URL}/drivePortal.html?drive_id={drive.id}"

    html_content = f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
            .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
            .header {{ background-color: #dc3545; color: white; padding: 20px; text-align: center; }}
            .content {{ padding: 20px; }}
            .button {{ display: inline-block; background-color: #dc3545; color: white; padding: 12px 24px; 
                      text-decoration: none; border-radius: 4px; margin-top: 20px; }}
            .footer {{ text-align: center; margin-top: 30px; font-size: 0.8em; color: #777; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>Thank You for Your Blood Drive!</h1>
            </div>
            <div class="content">
                <p>Dear {drive.initiator_name},</p>
                <p>We want to express our sincere gratitude for hosting the blood drive at <strong>{drive.location}</strong> 
                from {drive.start_date} to {drive.end_date}.</p>
                <p>Your commitment to saving lives through blood donation is truly commendable. 
                The CodeRed platform exists because of dedicated individuals like you who take 
                the initiative to organize these crucial events.</p>
                <p>As the drive concludes today, we kindly request you to upload the post-drive details 
                through our portal. This information helps us track the impact of blood drives and 
                improve our services.</p>
                <p><a href="{drive_portal_url}" class="button">Upload Post-Drive Details</a></p>
                <p>If you have any questions or need assistance, please don't hesitate to contact us.</p>
                <p>Thank you again for your contribution to this life-saving cause!</p>
                <p>Warm regards,<br>The CodeRed Team</p>
            </div>
            <div class="footer">
                <p>© {date.today().year} CodeRed. All rights reserved.</p>
                <p>This email was sent to you because you initiated a blood drive through the CodeRed platform.</p>
            </div>
        </div>
    </body>
    </html>
    """
    return send_email(drive.initiator_email, subject, html_content)


def send_drive_acceptance_email(drive, base_origin: str = None) -> bool:
    """Send an acceptance email with link to post-drive portal for details."""
    if not getattr(drive, "initiator_email", None):
        print(f"[EmailService] No initiator email found for drive {drive.id}")
        return False

    subject = f"Your Blood Drive at {drive.location} Has Been Accepted"
    base_url = base_origin or APP_BASE_URL
    drive_portal_url = f"{base_url}/drivePortal.html?drive_id={drive.id}"

    html_content = f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
            .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
            .header {{ background-color: #dc3545; color: white; padding: 20px; text-align: center; }}
            .content {{ padding: 20px; }}
            .button {{ display: inline-block; background-color: #dc3545; color: white; padding: 12px 24px; 
                      text-decoration: none; border-radius: 4px; margin-top: 20px; }}
            .footer {{ text-align: center; margin-top: 30px; font-size: 0.8em; color: #777; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>Your Blood Drive Is Approved</h1>
            </div>
            <div class="content">
                <p>Dear {drive.initiator_name},</p>
                <p>Your request to host a blood drive at <strong>{drive.location}</strong> has been <strong>accepted</strong>.</p>
                <p>Once your drive concludes, please submit the post-drive details using the portal below:</p>
                <p><a href="{drive_portal_url}" class="button">Open Post-Drive Portal</a></p>
                <p>Drive window: {drive.start_date} to {drive.end_date}</p>
                <p>If you have any questions, reply to this email or contact support.</p>
                <p>Thank you for your partnership!</p>
                <p>- The CodeRed Team</p>
            </div>
            <div class="footer">
                <p>© {date.today().year} CodeRed. All rights reserved.</p>
            </div>
        </div>
    </body>
    </html>
    """
    return send_email(drive.initiator_email, subject, html_content)


def send_donor_info_email(requester, donor) -> bool:
    """Send an email to the requester with the donor's information."""
    if not getattr(requester, "email", None):
        print(f"[EmailService] No email found for requester {getattr(requester, 'id', '')}")
        return False

    subject = f"Donor Information for {donor.full_name}"

    donor_info = {
        "Name": donor.full_name,
        "Blood Type": donor.blood_type,
        "City": donor.city or "Not provided",
        "Phone Number": donor.phone_number or "Not provided",
        "Email": donor.email or "Not provided",
    }

    info_items = "".join(
        f"<tr><td style='padding: 8px; border-bottom: 1px solid #eee;'><strong>{key}:</strong></td>"
        f"<td style='padding: 8px; border-bottom: 1px solid #eee;'>{value}</td></tr>"
        for key, value in donor_info.items()
    )

    html_content = f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; }}
            .header {{ background-color: #e63946; color: white; padding: 20px; text-align: center; }}
            .content {{ padding: 20px; }}
            table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
            .footer {{ text-align: center; margin-top: 30px; font-size: 0.8em; color: #777; }}
        </style>
    </head>
    <body>
        <div class="header">
            <h2>Donor Information</h2>
        </div>
        <div class="content">
            <p>Hello {requester.full_name},</p>
            <p>Here is the information for the donor you requested:</p>
            <table>
                {info_items}
            </table>
            <p>Please contact the donor at your earliest convenience to coordinate the donation.</p>
            <p>Thank you for using CodeRed to help save lives!</p>
            <p>Best regards,<br>The CodeRed Team</p>
        </div>
        <div class="footer">
            <p>This email was sent in response to your request for donor information on CodeRed.</p>
            <p>© {date.today().year} CodeRed. All rights reserved.</p>
        </div>
    </body>
    </html>
    """
    return send_email(requester.email, subject, html_content)


def check_ending_drives(db) -> int:
    """Check for drives ending today and send notification emails."""
    from models import BloodDrive
    today = date.today()
    ending_drives = db.query(BloodDrive).filter(BloodDrive.end_date == today).all()

    for drive in ending_drives:
        send_drive_completion_email(drive)

    return len(ending_drives)


def send_outreach_email(
    to_email: str,
    recipient_name: str | None,
    subject: str,
    message_body: str,
    campaign_type: str = "general_update",
    action_url: str | None = None,
    base_origin: str | None = None,
) -> bool:
    """Send a friendly, professional outreach message or registration invitation via SMTP."""
    clean_email = (to_email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        return False

    # Enforce opt-out status from database for all promotional / outreach emails
    try:
        from models import OutreachOptOut
        from sqlalchemy import func
        check_db = SessionLocal()
        try:
            opted_out = check_db.query(OutreachOptOut).filter(
                func.lower(OutreachOptOut.email) == clean_email
            ).first()
            if opted_out:
                print(f"[EmailService] Outreach skipped (unsubscribed): {clean_email}")
                return False
        finally:
            check_db.close()
    except Exception as exc:
        print(f"[EmailService] Outreach opt-out check warning: {exc}")

    base_url = (base_origin or APP_BASE_URL).rstrip("/")
    salutation_name = (recipient_name or "").strip() or "Lifesaver"

    # Default CTA based on campaign type
    cta_text = "Visit CodeRed"
    cta_link = f"{base_url}/index.html"
    type_badge = "COMMUNITY UPDATE"
    badge_bg = "#b3263a"

    if campaign_type == "registration_invite":
        type_badge = "DONOR INVITATION"
        badge_bg = "#10b981"
        cta_text = "Register as a Blood Donor"
        cta_link = f"{base_url}/register.html"
    elif campaign_type == "urgent_requirement":
        type_badge = "URGENT BLOOD REQUIREMENT"
        badge_bg = "#dc2626"
        cta_text = "View Urgent Blood Needs"
        cta_link = f"{base_url}/requests.html"
    elif campaign_type == "camp_reminder":
        type_badge = "BLOOD CAMP REMINDER"
        badge_bg = "#3b82f6"
        cta_text = "View Blood Donation Camps"
        cta_link = f"{base_url}/hostBloodDrive.html"
    elif campaign_type == "awareness":
        type_badge = "DONATION AWARENESS"
        badge_bg = "#8b5cf6"
        cta_text = "Check Your Donation Eligibility"
        cta_link = f"{base_url}/bloodDonationFAQ.html"

    if action_url and action_url.strip():
        cta_link = action_url.strip()
        if not (cta_link.startswith("http://") or cta_link.startswith("https://")):
            cta_link = f"{base_url}/{cta_link.lstrip('/')}"

    try:
        from email_service import generate_unsubscribe_token
        unsub_token = generate_unsubscribe_token(to_email)
        opt_out_link = f"{base_url}/api/outreach/opt-out?email={quote_plus(to_email.strip().lower())}&token={unsub_token}"
    except Exception:
        opt_out_link = f"{base_url}/api/outreach/opt-out?email={quote_plus(to_email)}"

    # Convert multiline message to paragraphs
    paragraphs = "".join(
        f"<p style='margin: 0 0 14px 0; line-height: 1.65; color: #374151;'>{line.strip()}</p>"
        for line in message_body.split("\n")
        if line.strip()
    )

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 0; background-color: #f8fafc; color: #1f2937; }}
            .email-container {{ max-width: 600px; margin: 24px auto; background: #ffffff; border-radius: 14px; border: 1px solid #e2e8f0; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.06); }}
            .email-header {{ background: linear-gradient(135deg, #7f1d1d 0%, #b3263a 50%, #dc2626 100%); padding: 26px 30px; text-align: left; }}
            .email-brand {{ font-size: 24px; font-weight: 800; color: #ffffff; margin: 0; letter-spacing: -0.5px; }}
            .email-brand span {{ color: #fecdd3; }}
            .email-sub {{ font-size: 13px; color: rgba(255,255,255,0.85); margin-top: 4px; }}
            .email-body {{ padding: 32px 30px; background-color: #ffffff; }}
            .type-badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.05em; color: #ffffff; background-color: {badge_bg}; text-transform: uppercase; margin-bottom: 16px; }}
            .greeting {{ font-size: 18px; font-weight: 700; color: #111827; margin: 0 0 16px 0; }}
            .content-box {{ font-size: 15px; color: #374151; }}
            .cta-container {{ margin: 28px 0 20px 0; text-align: center; }}
            .cta-button {{ display: inline-block; background-color: #b3263a; color: #ffffff !important; padding: 13px 26px; border-radius: 8px; font-weight: 700; text-decoration: none; font-size: 15px; box-shadow: 0 2px 6px rgba(179,38,58,0.3); }}
            .support-note {{ font-size: 13px; color: #6b7280; border-top: 1px solid #f1f5f9; padding-top: 18px; margin-top: 24px; }}
            .email-footer {{ background-color: #f8fafc; padding: 20px 30px; text-align: center; font-size: 12px; color: #94a3b8; border-top: 1px solid #e2e8f0; }}
            .email-footer a {{ color: #64748b; text-decoration: underline; }}
        </style>
    </head>
    <body>
        <div class="email-container">
            <div class="email-header">
                <div class="email-brand">Code<span>Red</span></div>
                <div class="email-sub">National Blood Donation & Lifesaver Registry</div>
            </div>
            <div class="email-body">
                <span class="type-badge">{type_badge}</span>
                <h2 class="greeting">Hello {salutation_name},</h2>
                <div class="content-box">
                    {paragraphs}
                </div>
                <div class="cta-container">
                    <a href="{cta_link}" class="cta-button" target="_blank">{cta_text} &rarr;</a>
                </div>
                <div class="support-note">
                    Every whole blood donation can save up to three lives. Thank you for being a vital part of our compassionate community!
                </div>
            </div>
            <div class="email-footer">
                <p style="margin: 0 0 8px 0;">This email was sent by CodeRed Lifesaver Outreach.</p>
                <p style="margin: 0;">Prefer not to receive non-essential outreach messages? <a href="{opt_out_link}" target="_blank">Unsubscribe / Opt Out</a>.</p>
            </div>
        </div>
    </body>
    </html>
    """
    return send_email(to_email, subject, html_content, list_unsubscribe_url=opt_out_link)
