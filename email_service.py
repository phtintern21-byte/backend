"""
CodeRed Automatic Email Trigger & Delivery Service (email_service.py)
Handles real Gmail SMTP integration, responsive branded email templates,
and automatic event triggers (Welcome, Reminders, Camp Invites, Urgent Requests).
"""

import os
import smtplib
import hmac
import hashlib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from datetime import datetime, timedelta, date, timezone
from urllib.parse import quote_plus
from typing import Optional, Dict, Any, List, Tuple
from sqlalchemy import or_, func

from models import (
    User, Request as RequestModel, BloodDrive,
    OutreachOptOut, SystemEmailLog, EmailConfiguration
)

def _detect_lan_ip() -> str:
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "192.168.0.131"

_LAN_IP = _detect_lan_ip()
APP_BASE_URL = os.getenv("APP_BASE_URL", f"http://{_LAN_IP}:8000").rstrip("/")
SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587").split()[0])
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "shrushtikulkarni570@gmail.com")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "vszt brcz fmsw kxfc")
FROM_EMAIL = os.getenv("FROM_EMAIL", SMTP_USERNAME or "shrushtikulkarni570@gmail.com")
FROM_DISPLAY_NAME = "CodeRed Lifesaver Network"
UNSUB_SECRET = os.getenv("UNSUB_SECRET", "codered-unsub-secret-key-2026")

# Essential account, security, and verification emails that are never suppressed by opt-out
ESSENTIAL_EMAIL_TYPES = {
    "welcome",
    "login_alert",
    "password_reset_otp",
    "password_reset_success",
    "security_alert",
}


def generate_unsubscribe_token(email: str) -> str:
    """Generates a secure, tamper-proof signature for the email address."""
    clean = (email or "").strip().lower()
    return hmac.new(UNSUB_SECRET.encode("utf-8"), clean.encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def verify_unsubscribe_token(email: str, token: str) -> bool:
    """Verifies that the provided token matches the email signature."""
    if not email or not token:
        return False
    expected = generate_unsubscribe_token(email)
    return hmac.compare_digest(expected, token.strip())


def generate_unsubscribe_url(email: Optional[str]) -> str:
    """Constructs the secure one-click unsubscribe URL for the recipient."""
    clean = (email or "").strip().lower()
    if not clean:
        return f"{APP_BASE_URL}/api/outreach/opt-out"
    token = generate_unsubscribe_token(clean)
    return f"{APP_BASE_URL}/api/outreach/opt-out?email={quote_plus(clean)}&token={token}"


# ==============================================================================
# 1. Core Gmail SMTP Delivery with Audit Logging & Opt-Out Enforcement
# ==============================================================================

def send_gmail_message(
    to_email: str,
    subject: str,
    html_content: str,
    email_type: str = "general",
    recipient_name: Optional[str] = None,
    db = None,
    ignore_opt_out: bool = False
) -> Tuple[bool, str]:
    """
    Delivers an HTML email directly via Gmail SMTP (TLS 587).
    Respects donor opt-out preferences for non-essential emails,
    and logs delivery result to `system_email_logs`.
    """
    clean_email = (to_email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        err = "Invalid recipient email address"
        _log_email(db, clean_email, recipient_name, email_type, subject, "failed", err)
        return False, err

    # Essential transactional/security emails are kept strictly separate from promotional emails
    is_essential = email_type in ESSENTIAL_EMAIL_TYPES

    # If the email is non-essential, enforce opt-out preference from database
    if not is_essential and not ignore_opt_out and db is not None:
        try:
            is_opted_out = db.query(OutreachOptOut).filter(
                func.lower(OutreachOptOut.email) == clean_email
            ).first()
            if is_opted_out:
                msg = f"Recipient has opted out of non-essential CodeRed emails ({email_type})"
                _log_email(db, clean_email, recipient_name, email_type, subject, "skipped_opt_out", msg)
                print(f"[EmailService] Opt-out enforced: skipped '{email_type}' email to {clean_email}")
                return False, msg
        except Exception as e:
            print(f"[EmailService] Opt-out check warning: {e}")

    # Build MIME message
    try:
        unsub_url = generate_unsubscribe_url(clean_email)
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = formataddr((FROM_DISPLAY_NAME, FROM_EMAIL))
        msg["To"] = formataddr((recipient_name or clean_email, clean_email))
        msg["Date"] = datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S +0000")
        msg["Reply-To"] = FROM_EMAIL
        msg["List-Unsubscribe"] = f"<{unsub_url}>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"

        # Plain-text fallback with unsubscribe link for mobile/text clients
        plain_text = (
            f"{subject}\n\n"
            f"If you no longer wish to receive emails from CodeRed, you can unsubscribe here:\n"
            f"{unsub_url}\n"
        )
        msg.attach(MIMEText(plain_text, "plain", "utf-8"))

        # Attach HTML
        html_part = MIMEText(html_content, "html", "utf-8")
        msg.attach(html_part)

        # Connect and authenticate with Gmail SMTP
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=20)
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()

        # Success
        _log_email(db, clean_email, recipient_name, email_type, subject, "sent", None)
        print(f"[EmailService] Successfully sent '{email_type}' email to {clean_email}")
        return True, "Delivered successfully"

    except Exception as e:
        error_msg = str(e)
        print(f"[EmailService] Failed sending to {clean_email}: {error_msg}")
        _log_email(db, clean_email, recipient_name, email_type, subject, "failed", error_msg)
        return False, error_msg


def _log_email(db, email: str, name: Optional[str], email_type: str, subject: str, status: str, err: Optional[str]):
    """Internal helper to safely log email status into system_email_logs."""
    if db is None:
        return
    try:
        log = SystemEmailLog(
            recipient_email=email,
            recipient_name=name,
            email_type=email_type,
            subject=subject,
            status=status,
            error_message=err,
            sent_at=datetime.utcnow()
        )
        db.add(log)
        db.commit()
    except Exception as log_err:
        try:
            db.rollback()
        except Exception:
            pass
        print(f"[EmailService] Failed to write email log: {log_err}")


# ==============================================================================
# 2. Email Configuration Helper
# ==============================================================================

def get_or_create_email_settings(db) -> EmailConfiguration:
    """Retrieves or initializes default email settings in the database."""
    config = db.query(EmailConfiguration).filter(EmailConfiguration.id == 1).first()
    if not config:
        config = EmailConfiguration(
            id=1,
            reminder_interval_days=90,
            reminders_enabled=True,
            welcome_enabled=True,
            camp_invitations_enabled=True,
            urgent_alerts_enabled=True,
        )
        db.add(config)
        db.commit()
        db.refresh(config)
    return config


# ==============================================================================
# 3. Responsive Branded Email HTML Layout Template Builder
# ==============================================================================

def _build_email_shell(
    preheader: str,
    eyebrow: str,
    heading: str,
    body_content: str,
    cta_text: Optional[str] = None,
    cta_url: Optional[str] = None,
    footer_note: Optional[str] = None,
    opt_out_email: Optional[str] = None
) -> str:
    """
    Renders a responsive, professional HTML email matching the CodeRed brand
    (clean red #b3263a, pure white #ffffff, light pink #fff1f2 / #fff5f7 accents).
    Compatible with Gmail mobile, Gmail web, Apple Mail, Outlook, and web clients.
    """
    opt_out_link = generate_unsubscribe_url(opt_out_email) if opt_out_email else f"{APP_BASE_URL}/dashboard.html"
    cta_button_html = ""
    if cta_text and cta_url:
        cta_button_html = f"""
        <!-- Action Button -->
        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="margin: 24px 0 16px;">
          <tr>
            <td align="center">
              <table role="presentation" border="0" cellpadding="0" cellspacing="0">
                <tr>
                  <td align="center" style="border-radius: 10px; background: linear-gradient(135deg, #b3263a 0%, #dc2626 100%); box-shadow: 0 4px 14px rgba(179, 38, 58, 0.35);">
                    <a href="{cta_url}" target="_blank" style="display: inline-block; padding: 14px 34px; font-size: 15px; font-weight: 700; color: #ffffff; text-decoration: none; border-radius: 10px; letter-spacing: 0.3px;">
                      {cta_text} &rarr;
                    </a>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
        """

    footer_custom = footer_note or "Thank you for being someone's hero. Every drop counts in saving precious lives."

    return f"""<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="X-UA-Compatible" content="IE=edge">
  <title>{heading}</title>
  <style type="text/css">
    body, table, td, a {{ -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }}
    table, td {{ mso-table-lspace: 0pt; mso-table-rspace: 0pt; }}
    img {{ -ms-interpolation-mode: bicubic; border: 0; outline: none; text-decoration: none; }}
    body {{
      margin: 0 !important;
      padding: 0 !important;
      width: 100% !important;
      background-color: #fff1f2;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      color: #334155;
    }}
    @media screen and (max-width: 620px) {{
      .email-container {{ width: 100% !important; max-width: 100% !important; }}
      .mobile-p-20 {{ padding: 22px 18px !important; }}
      .mobile-h1 {{ font-size: 22px !important; line-height: 28px !important; }}
    }}
  </style>
</head>
<body style="margin: 0; padding: 0; background-color: #fff1f2; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #334155;">

  <!-- Preheader text snippet in email preview -->
  <div style="display: none; font-size: 1px; color: #fff1f2; line-height: 1px; max-height: 0px; max-width: 0px; opacity: 0; overflow: hidden;">
    {preheader}
  </div>

  <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color: #fff1f2; padding: 30px 12px;">
    <tr>
      <td align="center">
        <!-- Container card (max-width 600px) -->
        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" class="email-container" style="max-width: 600px; background-color: #ffffff; border-radius: 16px; overflow: hidden; box-shadow: 0 10px 25px -5px rgba(179, 38, 58, 0.12), 0 8px 10px -6px rgba(179, 38, 58, 0.08); border: 1px solid #ffe4e6;">
          
          <!-- Top Accent Bar -->
          <tr>
            <td style="background: linear-gradient(90deg, #b3263a 0%, #e11d48 50%, #f43f5e 100%); height: 6px; font-size: 0; line-height: 0;">&nbsp;</td>
          </tr>

          <!-- Header: CodeRed Branding & Logo -->
          <tr>
            <td align="center" style="padding: 28px 24px 18px; background: linear-gradient(180deg, #fff5f7 0%, #ffffff 100%); border-bottom: 1px solid #fee2e2;">
              <table role="presentation" border="0" cellpadding="0" cellspacing="0">
                <tr>
                  <td align="center" style="vertical-align: middle; padding-right: 12px;">
                    <div style="width: 44px; height: 44px; background: linear-gradient(135deg, #b3263a 0%, #dc2626 100%); border-radius: 12px; display: inline-block; text-align: center; line-height: 44px; box-shadow: 0 4px 10px rgba(179, 38, 58, 0.3);">
                      <svg width="26" height="26" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" style="vertical-align: middle; margin-top: -3px;">
                        <path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z" fill="#ffffff"/>
                      </svg>
                    </div>
                  </td>
                  <td align="left" style="vertical-align: middle;">
                    <div style="font-size: 26px; font-weight: 800; letter-spacing: -0.5px; color: #0f172a; line-height: 1;">
                      Code<span style="color: #b3263a;">Red</span>
                    </div>
                    <div style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1.2px; color: #94a3b8; margin-top: 4px;">
                      Lifesaving Blood Network
                    </div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Main Content Body -->
          <tr>
            <td class="mobile-p-20" style="padding: 28px 36px 24px;">
              
              <!-- Eyebrow Tag -->
              <div style="text-align: center; margin-bottom: 10px;">
                <span style="display: inline-block; background-color: #fff1f2; color: #b3263a; border: 1px solid #fecdd3; border-radius: 9999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.8px; padding: 4px 12px;">
                  {eyebrow}
                </span>
              </div>

              <!-- Primary Heading -->
              <h1 class="mobile-h1" style="margin: 0 0 20px 0; font-size: 24px; font-weight: 800; color: #b3263a; text-align: center; letter-spacing: -0.5px; line-height: 1.3;">
                {heading}
              </h1>

              <!-- Dynamic Body Content -->
              <div style="font-size: 15px; line-height: 1.65; color: #334155;">
                {body_content}
              </div>

              <!-- Action Button -->
              {cta_button_html}

              <!-- Divider -->
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="margin: 20px 0 16px;">
                <tr>
                  <td style="border-top: 1px solid #fee2e2; font-size: 0; line-height: 0;">&nbsp;</td>
                </tr>
              </table>

              <!-- Thank you Note -->
              <div style="text-align: center; font-size: 13.5px; color: #64748b; line-height: 1.55;">
                <p style="margin: 0 0 6px 0; font-weight: 600; color: #881337;">
                  {footer_custom}
                </p>
                <p style="margin: 0; font-size: 14px; font-weight: 700; color: #0f172a;">
                  With heartfelt gratitude,<br>
                  <span style="color: #b3263a;">The CodeRed Lifesaver Team</span>
                </p>
              </div>

            </td>
          </tr>

          <!-- Footer Information Section -->
          <tr>
            <td style="background-color: #fff5f7; border-top: 1px solid #ffe4e6; padding: 22px 28px; text-align: center;">
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
                <tr>
                  <td align="center" style="font-size: 12px; color: #64748b; line-height: 1.6;">
                    <p style="margin: 0 0 6px 0; font-weight: 600; color: #334155;">
                      CodeRed Blood Donation Network • Every Life Matters
                    </p>
                    <p style="margin: 0 0 6px 0;">
                      📞 Helpline: <strong>1800-123-RED (733)</strong> &nbsp;|&nbsp; 
                      💬 WhatsApp: <strong>+91 9880463355</strong> &nbsp;|&nbsp;
                      ✉️ Email: <a href="mailto:{FROM_EMAIL}" style="color:#b3263a; text-decoration:underline;">{FROM_EMAIL}</a>
                    </p>
                    <p style="margin: 0 0 10px 0;">
                      <a href="{APP_BASE_URL}/findDonor.html" style="color: #b3263a; text-decoration: underline; margin: 0 5px;">Find Donors</a> •
                      <a href="{APP_BASE_URL}/index.html" style="color: #b3263a; text-decoration: underline; margin: 0 5px;">Visit Website</a> •
                      <a href="{opt_out_link}" style="color: #64748b; text-decoration: underline; margin: 0 5px;">Notification Preferences / Unsubscribe</a>
                    </p>
                    <div style="font-size: 11px; color: #94a3b8; border-top: 1px solid #fecdd3; padding-top: 8px; margin-top: 8px;">
                      If you no longer wish to receive emails from CodeRed, you can <a href="{opt_out_link}" style="color: #b3263a; text-decoration: underline;">unsubscribe here</a>.
                    </div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>

</body>
</html>"""


# ==============================================================================
# 4. Trigger 1: Immediate Welcome Email After Registration
# ==============================================================================

def trigger_welcome_email(user: User, db) -> Tuple[bool, str]:
    """
    Sends an immediate welcome email as soon as a donor registers.
    Guaranteed de-duplication: won't re-send if welcome email already logged.
    """
    if not user or not user.email:
        return False, "User has no email address"

    clean_email = user.email.strip().lower()

    # De-duplication check: check if welcome email already sent to this address
    existing_welcome = db.query(SystemEmailLog).filter(
        SystemEmailLog.recipient_email == clean_email,
        SystemEmailLog.email_type == "welcome",
        SystemEmailLog.status == "sent"
    ).first()

    if existing_welcome:
        print(f"[EmailService] Welcome email already sent to {clean_email}, skipping duplicate.")
        return False, "Welcome email already sent previously"

    name = user.full_name or "Lifesaver"
    blood_type = user.blood_type or "Universal"
    city = user.city or "your area"
    unsubscribe_url = generate_unsubscribe_url(clean_email)

    body = f"""
    <p style="margin-top: 0; font-size: 16px;">Dear <strong>{name}</strong>,</p>
    <p style="font-size: 15px; line-height: 1.6;">Thank you for joining CodeRed! You are now part of a community that helps save lives through blood donation.</p>
    <p style="font-size: 15px; line-height: 1.6;">Please consider donating blood when you are eligible. Your one donation can help save lives.</p>

    <!-- Donor Membership Card -->
    <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background: linear-gradient(135deg, #fff5f7 0%, #fff1f2 100%); border: 1.5px dashed #f43f5e; border-radius: 12px; margin: 18px 0; padding: 16px;">
      <tr>
        <td>
          <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 130px;"><strong>Donor Name:</strong></td>
              <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{name}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Blood Group:</strong></td>
              <td style="padding: 4px 0; font-size: 15px; font-weight: 800; color: #b3263a;">{blood_type}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Registered Email:</strong></td>
              <td style="padding: 4px 0; font-size: 13.5px; color: #334155;">{clean_email}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Location:</strong></td>
              <td style="padding: 4px 0; font-size: 13.5px; color: #334155;">{city}</td>
            </tr>
          </table>
        </td>
      </tr>
    </table>

    <h4 style="margin: 16px 0 8px; color: #881337; font-size: 15px;">Ways You Can Help Save Lives:</h4>
    <ul style="padding-left: 20px; margin: 0 0 16px 0; line-height: 1.6;">
      <li><strong>Donate Blood</strong>: Schedule or pledge a blood donation appointment when you are eligible.</li>
      <li><strong>Emergency Appeals</strong>: Help patients who need {blood_type} blood urgently in your vicinity.</li>
      <li><strong>Share Your Location</strong>: Keep live location sharing active on your donor dashboard so emergency responders can locate nearby donors quickly.</li>
    </ul>

    <p style="margin-top: 24px; font-size: 13px; color: #64748b; line-height: 1.5;">
      If you no longer wish to receive emails from CodeRed, you can <a href="{unsubscribe_url}" style="color: #b3263a; text-decoration: underline;">unsubscribe here</a>.
    </p>
    """

    subject = "Welcome to CodeRed – Thank You for Registering!"
    html_content = _build_email_shell(
        preheader=f"Welcome {name}! Thank you for joining CodeRed. Blood Group: {blood_type}",
        eyebrow="Registration Successful",
        heading="Welcome to CodeRed!",
        body_content=body,
        cta_text="Donate Blood",
        cta_url=f"{APP_BASE_URL}/donate.html",
        footer_note="Every donation can make a difference. Thank you for helping save lives.",
        opt_out_email=clean_email
    )

    return send_gmail_message(
        to_email=clean_email,
        subject=subject,
        html_content=html_content,
        email_type="welcome",
        recipient_name=name,
        db=db,
        ignore_opt_out=True  # Welcome email is immediate transactional confirmation
    )


# ==============================================================================
# 4b. Trigger 1b: Immediate Login Notification Email on Sign-In
# ==============================================================================

def trigger_login_notification_email(user: User, db, client_ip: Optional[str] = None, user_agent: Optional[str] = None) -> Tuple[bool, str]:
    """
    Sends an immediate security alert / login notification email to the user's
    registered email address whenever a successful sign-in occurs.
    Includes donor name, login date/time, and unauthorized activity instructions.
    Prevents duplicate emails for the same login event.
    """
    if not user or not user.email:
        return False, "User has no email address"

    clean_email = user.email.strip().lower()
    name = user.full_name or "Lifesaver"
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    now_ist = datetime.now(timezone.utc).astimezone(ist_tz)
    login_time_str = now_ist.strftime("%d %B %Y, %I:%M %p IST")
    unsubscribe_url = generate_unsubscribe_url(clean_email)

    # Deduplication guard: prevent sending duplicate emails for the same user within 15 seconds
    if db is not None:
        try:
            recent_sent = db.query(SystemEmailLog).filter(
                SystemEmailLog.recipient_email == clean_email,
                SystemEmailLog.email_type == "login_alert",
                SystemEmailLog.sent_at >= datetime.utcnow() - timedelta(seconds=15),
            ).first()
            if recent_sent:
                print(f"[EmailService] Duplicate login email suppressed for {clean_email}")
                return True, "Suppressed duplicate login email"
        except Exception:
            pass

    # Format device/browser info from User-Agent
    device_summary = "Standard Web Browser"
    if user_agent:
        ua = user_agent.lower()
        if "chrome" in ua and "edg" not in ua:
            browser = "Google Chrome"
        elif "firefox" in ua:
            browser = "Mozilla Firefox"
        elif "edg" in ua:
            browser = "Microsoft Edge"
        elif "safari" in ua:
            browser = "Apple Safari"
        else:
            browser = "Web Browser"

        if "windows" in ua:
            os_name = "Windows"
        elif "mac" in ua:
            os_name = "macOS"
        elif "android" in ua:
            os_name = "Android"
        elif "iphone" in ua or "ipad" in ua:
            os_name = "iOS"
        elif "linux" in ua:
            os_name = "Linux"
        else:
            os_name = "Desktop/Mobile"

        device_summary = f"{browser} on {os_name}"

    ip_display = client_ip or "127.0.0.1 (Localhost)"

    body = f"""
    <p style="margin-top: 0; font-size: 16px;">Dear <strong>{name}</strong>,</p>
    <p style="font-size: 15px; line-height: 1.6; color: #1e293b;">
        <strong>You have successfully logged in to your CodeRed account.</strong>
    </p>

    <!-- Sign-in Details Card -->
    <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background: linear-gradient(135deg, #fff5f7 0%, #fff1f2 100%); border: 1.5px dashed #f43f5e; border-radius: 12px; margin: 18px 0; padding: 16px;">
      <tr>
        <td>
          <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 140px;"><strong>Donor Name:</strong></td>
              <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{name}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Registered Email:</strong></td>
              <td style="padding: 4px 0; font-size: 14px; font-weight: 600; color: #0f172a;">{clean_email}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Date & Time:</strong></td>
              <td style="padding: 4px 0; font-size: 14px; font-weight: 600; color: #b3263a;">{login_time_str}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>IP Address:</strong></td>
              <td style="padding: 4px 0; font-size: 13.5px; color: #334155;">{ip_display}</td>
            </tr>
            <tr>
              <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Device & Browser:</strong></td>
              <td style="padding: 4px 0; font-size: 13.5px; color: #334155;">{device_summary}</td>
            </tr>
          </table>
        </td>
      </tr>
    </table>

    <div style="background-color: #f8fafc; border-left: 4px solid #10b981; padding: 12px 16px; border-radius: 6px; margin: 16px 0;">
      <p style="margin: 0; font-size: 14px; color: #334155;">
        <strong>Was this you?</strong> If you just logged in, no further action is needed. You can safely explore the portal.
      </p>
    </div>

    <!-- Security Warning & Support Advice -->
    <div style="background-color: #fff1f2; border-left: 4px solid #b3263a; padding: 14px 18px; border-radius: 8px; margin: 18px 0;">
      <p style="margin: 0; font-size: 14px; color: #881337; line-height: 1.6;">
        <strong>Didn't log in?</strong> If this login was not made by you, please <strong>change your password immediately</strong> and contact CodeRed support at <a href="mailto:shrushtikulkarni570@gmail.com" style="color: #b3263a; font-weight: 700; text-decoration: underline;">shrushtikulkarni570@gmail.com</a> or our 24/7 Helpline at <strong>1800-123-RED (733)</strong> to secure your account.
      </p>
    </div>

    <p style="margin-top: 24px; font-size: 13px; color: #64748b; line-height: 1.5; text-align: center;">
      If you no longer wish to receive emails from CodeRed, you can <a href="{unsubscribe_url}" style="color: #b3263a; text-decoration: underline;">unsubscribe here</a>.
    </p>
    """

    subject = "CodeRed – Successful Login to Your Account"
    html_content = _build_email_shell(
        preheader=f"Hi {name}, you have successfully logged in to your CodeRed account at {login_time_str}.",
        eyebrow="Security Alert • Sign-In Notice",
        heading="Successful Sign-In Notice",
        body_content=body,
        cta_text="Access Donor Portal",
        cta_url=f"{APP_BASE_URL}/dashboard.html",
        footer_note="Your account security and privacy are our top priorities.",
        opt_out_email=clean_email
    )

    return send_gmail_message(
        to_email=clean_email,
        subject=subject,
        html_content=html_content,
        email_type="login_alert",
        recipient_name=name,
        db=db,
        ignore_opt_out=True  # Security login alert is a critical transactional notification
    )


# ==============================================================================
# 4c. Trigger 1c: Password Reset Verification Code & Confirmation
# ==============================================================================

def trigger_password_reset_email(user: User, otp: str, db) -> Tuple[bool, str]:
    """
    Sends a 6-digit verification code to the registered email address for password reset.
    """
    if not user or not user.email:
        return False, "User has no email address"

    clean_email = user.email.strip().lower()
    name = user.full_name or "Lifesaver"

    body = f"""
    <p style="margin-top: 0; font-size: 16px;">Dear <strong>{name}</strong>,</p>
    <p style="font-size: 15px; line-height: 1.6;">We received a request to reset the password for your <strong>CodeRed</strong> account (<code>{clean_email}</code>).</p>
    <p style="font-size: 15px; line-height: 1.6;">Use the verification code below to complete your password reset:</p>

    <!-- 6-Digit OTP Box -->
    <div style="text-align: center; margin: 24px 0;">
      <div style="display: inline-block; background: linear-gradient(135deg, #fff5f7 0%, #ffe4e6 100%); border: 2px dashed #b3263a; border-radius: 12px; padding: 16px 36px; box-shadow: 0 4px 12px rgba(179, 38, 58, 0.08);">
        <span style="font-size: 34px; font-weight: 800; letter-spacing: 8px; color: #b3263a; font-family: monospace;">{otp}</span>
      </div>
      <p style="font-size: 13px; color: #64748b; margin-top: 8px;">This code is valid for <strong>15 minutes</strong>.</p>
    </div>

    <div style="background-color: #fff1f2; border-left: 4px solid #b3263a; padding: 12px 16px; border-radius: 6px; margin: 16px 0;">
      <p style="margin: 0; font-size: 13.5px; color: #881337;">
        <strong>Didn't request this?</strong> If you did not ask to reset your password, please ignore this email. Your current password remains safe and unchanged.
      </p>
    </div>
    """

    subject = "CodeRed – Password Reset Verification Code"
    html_content = _build_email_shell(
        preheader=f"Your CodeRed verification code is {otp}. Valid for 15 minutes.",
        eyebrow="Security • Password Reset",
        heading="Password Reset Request",
        body_content=body,
        cta_text="Reset Password",
        cta_url=f"{APP_BASE_URL}/forgotPassword.html?email={clean_email}",
        footer_note="Never share your verification code with anyone.",
        opt_out_email=clean_email
    )

    return send_gmail_message(
        to_email=clean_email,
        subject=subject,
        html_content=html_content,
        email_type="password_reset_otp",
        recipient_name=name,
        db=db,
        ignore_opt_out=True
    )


def trigger_password_reset_success_email(user: User, db) -> Tuple[bool, str]:
    """
    Sends a confirmation email after password has been successfully updated.
    """
    if not user or not user.email:
        return False, "User has no email address"

    clean_email = user.email.strip().lower()
    name = user.full_name or "Lifesaver"
    time_str = datetime.utcnow().strftime("%d %b %Y, %I:%M %p UTC")

    body = f"""
    <p style="margin-top: 0; font-size: 16px;">Dear <strong>{name}</strong>,</p>
    <p style="font-size: 15px; line-height: 1.6;">Your <strong>CodeRed</strong> account password was successfully updated on <strong>{time_str}</strong>.</p>

    <div style="background-color: #f0fdf4; border-left: 4px solid #16a34a; padding: 12px 16px; border-radius: 6px; margin: 16px 0;">
      <p style="margin: 0; font-size: 14px; color: #166534;">
        <strong>All set!</strong> You can now sign in with your new password on any device.
      </p>
    </div>

    <div style="background-color: #fff1f2; border-left: 4px solid #b3263a; padding: 12px 16px; border-radius: 6px; margin: 16px 0;">
      <p style="margin: 0; font-size: 13.5px; color: #881337;">
        <strong>Didn't make this change?</strong> If you did not reset your password, contact our 24/7 emergency helpline immediately at <strong>1800-123-RED (733)</strong> to protect your account.
      </p>
    </div>
    """

    subject = "CodeRed – Password Successfully Reset"
    html_content = _build_email_shell(
        preheader="Your CodeRed account password has been successfully changed.",
        eyebrow="Security Update",
        heading="Password Changed Successfully",
        body_content=body,
        cta_text="Sign In to CodeRed",
        cta_url=f"{APP_BASE_URL}/login.html",
        footer_note="Your account security is our highest priority.",
        opt_out_email=clean_email
    )

    return send_gmail_message(
        to_email=clean_email,
        subject=subject,
        html_content=html_content,
        email_type="password_reset_success",
        recipient_name=name,
        db=db,
        ignore_opt_out=True
    )


# ==============================================================================
# 5. Trigger 2: Automatic Donation Reminder Emails
# ==============================================================================

def trigger_donation_reminders(db, force: bool = False) -> Dict[str, Any]:
    """
    Checks registered donors who haven't recorded a donation within the configured
    reminder interval (default 90 days), and sends friendly, non-pressuring reminders.
    Excludes opted-out donors and donors who received a reminder recently.
    """
    config = get_or_create_email_settings(db)
    if not config.reminders_enabled and not force:
        return {"status": "disabled", "sent": 0, "skipped": 0, "failed": 0}

    interval_days = config.reminder_interval_days or 90
    cutoff_date = datetime.utcnow() - timedelta(days=interval_days)

    # Opted out set
    opted_out = set(row[0].lower() for row in db.query(OutreachOptOut.email).all())

    # Recently reminded set within the reminder interval
    recent_reminded = set(
        row[0].lower() for row in db.query(SystemEmailLog.recipient_email).filter(
            SystemEmailLog.email_type == "donation_reminder",
            SystemEmailLog.status == "sent",
            SystemEmailLog.sent_at >= cutoff_date
        ).all()
    )

    # Eligible donors: role='donor', not admin, not manager, not blood bank
    donors = db.query(User).filter(
        User.role == "donor",
        User.is_admin == False,
        User.is_manager == False,
        User.is_blood_bank == False
    ).all()

    sent_count = 0
    skipped_count = 0
    failed_count = 0

    for donor in donors:
        email = (donor.email or "").strip().lower()
        if not email or email in opted_out:
            skipped_count += 1
            continue

        if email in recent_reminded:
            skipped_count += 1
            continue

        # Check last donation date
        if donor.last_donated:
            # If last donated is more recent than cutoff, donor is not yet due
            try:
                last_dt = datetime.combine(donor.last_donated, datetime.min.time())
                if last_dt > cutoff_date:
                    skipped_count += 1
                    continue
            except Exception:
                pass

        # Send reminder
        name = donor.full_name or "Lifesaver"
        blood_type = donor.blood_type or "eligible"

        body = f"""
        <p style="margin-top: 0;">Hello <strong>{name}</strong> 👋,</p>
        <p>We hope this message finds you in excellent health and high spirits!</p>
        <p>It has been over <strong>{interval_days} days</strong> since your last recorded donation on CodeRed. As an essential member of our lifesaver network, your willingness to donate makes an extraordinary difference in the lives of emergency patients and their families.</p>

        <!-- Stat Pill -->
        <div style="background-color: #fff1f2; border: 1px solid #fecdd3; border-radius: 10px; padding: 14px 18px; margin: 18px 0; text-align: center;">
          <span style="font-size: 15px; font-weight: 700; color: #b3263a;">
            🩸 1 Donation = Up to 3 Lives Saved • Takes Only 15 Minutes
          </span>
          <div style="font-size: 12.5px; color: #64748b; margin-top: 4px;">
            Safe, hygienic and supervised by medical professionals.
          </div>
        </div>

        <p>If you are feeling healthy, fit, and have not donated in the past 90 days, we would be deeply honored to welcome you for another life-giving gift.</p>
        <p style="font-size: 13.5px; color: #64748b;"><em>Note: Please donate only if you feel completely healthy and eligible. If you have recently donated elsewhere or have any temporary health condition, please take care of yourself first!</em></p>
        """

        subject = f"A Friendly Blood Donation Reminder ❤️ - CodeRed"
        html = _build_email_shell(
            preheader=f"Hi {name}, you have the power to save lives! A friendly reminder from CodeRed.",
            eyebrow="Routine Donor Reminder",
            heading="A Friendly Blood Donation Reminder ❤️",
            body_content=body,
            cta_text="Find Donors & Blood Drives",
            cta_url=f"{APP_BASE_URL}/findDonor.html",
            footer_note="Thank you for being someone's reason to celebrate another tomorrow.",
            opt_out_email=email
        )

        ok, _ = send_gmail_message(
            to_email=email,
            subject=subject,
            html_content=html,
            email_type="donation_reminder",
            recipient_name=name,
            db=db
        )

        if ok:
            sent_count += 1
            recent_reminded.add(email)
        else:
            failed_count += 1

    # Update last reminder run timestamp
    try:
        config.last_reminder_run = datetime.utcnow()
        db.commit()
    except Exception:
        pass

    return {
        "status": "completed",
        "interval_days": interval_days,
        "sent": sent_count,
        "skipped": skipped_count,
        "failed": failed_count,
        "timestamp": datetime.utcnow().isoformat()
    }


# ==============================================================================
# 6. Trigger 3: Blood Camp Invitations
# ==============================================================================

def trigger_camp_invitations(drive: BloodDrive, db) -> Dict[str, Any]:
    """
    Automatically sends email invitations to relevant, opted-in donors
    when a new blood donation camp/drive is created.
    """
    if not drive:
        return {"sent": 0, "failed": 0, "skipped": 0}

    config = get_or_create_email_settings(db)
    if not config.camp_invitations_enabled:
        return {"status": "disabled", "sent": 0}

    opted_out = set(row[0].lower() for row in db.query(OutreachOptOut.email).all())
    donors = db.query(User).filter(
        User.role == "donor",
        User.is_admin == False,
        User.is_manager == False,
        User.is_blood_bank == False
    ).all()

    start_str = drive.start_date.strftime("%d %b %Y") if hasattr(drive.start_date, "strftime") else str(drive.start_date)
    end_str = drive.end_date.strftime("%d %b %Y") if hasattr(drive.end_date, "strftime") else str(drive.end_date)
    dates = f"{start_str} - {end_str}" if start_str != end_str else start_str

    sent_count = 0
    failed_count = 0
    skipped_count = 0

    for donor in donors:
        email = (donor.email or "").strip().lower()
        if not email or email in opted_out:
            skipped_count += 1
            continue

        name = donor.full_name or "Lifesaver"
        body = f"""
        <p style="margin-top: 0;">Dear <strong>{name}</strong>,</p>
        <p>A new <strong>Community Blood Donation Camp</strong> has been published on CodeRed! We invite you to join our team of lifesavers.</p>

        <!-- Camp Details Box -->
        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background: linear-gradient(135deg, #fff5f7 0%, #fff1f2 100%); border: 1.5px dashed #f43f5e; border-radius: 12px; margin: 18px 0; padding: 18px;">
          <tr>
            <td>
              <h3 style="margin: 0 0 10px 0; color: #881337; font-size: 17px;">
                📍 {drive.location}
              </h3>
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 120px;"><strong>Organized By:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{drive.initiator_name or 'CodeRed Partner'}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Dates:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{dates}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Drive Location:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; color: #334155;">{drive.location}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Perks:</strong></td>
                  <td style="padding: 4px 0; font-size: 13px; color: #16a34a; font-weight: 600;">Free Health Screening • Refreshments • Donor Certificate</td>
                </tr>
              </table>
            </td>
          </tr>
        </table>

        <p>Walk-ins are warmly welcome. Please join us and help us reach our target to support local hospital blood banks.</p>
        """

        subject = f"Upcoming Blood Donation Camp: {drive.location} 📍 - CodeRed"
        html = _build_email_shell(
            preheader=f"Blood Donation Camp at {drive.location} on {dates}. Join us!",
            eyebrow="Blood Camp Invitation",
            heading=f"Upcoming Blood Camp at {drive.location} 📍",
            body_content=body,
            cta_text="View Blood Drives & Register",
            cta_url=f"{APP_BASE_URL}/index.html#blood-drives",
            footer_note="Your participation makes blood accessible for patients in critical need.",
            opt_out_email=email
        )

        ok, _ = send_gmail_message(
            to_email=email,
            subject=subject,
            html_content=html,
            email_type="camp_invitation",
            recipient_name=name,
            db=db
        )

        if ok:
            sent_count += 1
        else:
            failed_count += 1

    return {"sent": sent_count, "failed": failed_count, "skipped": skipped_count}


# ==============================================================================
# 7. Trigger 4: Urgent Blood Request Notification Emails
# ==============================================================================

def trigger_urgent_request_notifications(req: RequestModel, db) -> Dict[str, Any]:
    """
    Notifies eligible, opted-in donors when an urgent blood request is published.
    Filters by blood group compatibility and protects patient personal information.
    """
    if not req or req.urgency != "urgent":
        return {"sent": 0, "skipped": 0, "failed": 0}

    config = get_or_create_email_settings(db)
    if not config.urgent_alerts_enabled:
        return {"status": "disabled", "sent": 0}

    opted_out = set(row[0].lower() for row in db.query(OutreachOptOut.email).all())

    # Blood group compatibility mapping
    COMPATIBLE_DONORS = {
        "A+": ["A+", "A-", "O+", "O-"],
        "A-": ["A-", "O-"],
        "B+": ["B+", "B-", "O+", "O-"],
        "B-": ["B-", "O-"],
        "AB+": ["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"],
        "AB-": ["AB-", "A-", "B-", "O-"],
        "O+": ["O+", "O-"],
        "O-": ["O-"],
    }
    target_groups = COMPATIBLE_DONORS.get(req.blood_type, [req.blood_type])

    # Query matching donors
    donors = db.query(User).filter(
        User.role == "donor",
        User.is_admin == False,
        User.is_manager == False,
        User.is_blood_bank == False,
        User.blood_type.in_(target_groups)
    ).all()

    sent_count = 0
    failed_count = 0
    skipped_count = 0

    for donor in donors:
        email = (donor.email or "").strip().lower()
        if not email or email in opted_out:
            skipped_count += 1
            continue

        name = donor.full_name or "Lifesaver"

        # Protected body content (no private patient clinical details)
        body = f"""
        <p style="margin-top: 0;">Dear <strong>{name}</strong>,</p>
        <p><strong style="color: #dc2626;">URGENT APPEAL:</strong> A verified urgent blood request has just been submitted that matches your blood type (<strong>{donor.blood_type}</strong>).</p>

        <!-- Urgent Request Details -->
        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color: #fef2f2; border: 2px solid #ef4444; border-radius: 12px; margin: 18px 0; padding: 18px;">
          <tr>
            <td>
              <div style="font-size: 16px; font-weight: 800; color: #b91c1c; margin-bottom: 10px;">
                🚨 Urgent Blood Appeal Details
              </div>
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 130px;"><strong>Blood Group:</strong></td>
                  <td style="padding: 4px 0; font-size: 16px; font-weight: 800; color: #b3263a;">{req.blood_type}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Units Required:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{req.units_required} Unit(s)</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Hospital / Facility:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{req.hospital_name or 'City Hospital'}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Location / Area:</strong></td>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #334155;">{req.hospital_address or 'Bengaluru'}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Coordinator:</strong></td>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #0f172a;">{req.contact_person or 'CodeRed Coordinator'} ({req.contact_number or '1800-123-RED'})</td>
                </tr>
              </table>
            </td>
          </tr>
        </table>

        <p>If you are eligible, available and in the area, your quick response can save a life today.</p>
        """

        subject = f"🚨 URGENT: {req.blood_type} Blood Needed at {req.hospital_name or 'Hospital'} - CodeRed"
        html = _build_email_shell(
            preheader=f"Urgent {req.blood_type} blood required at {req.hospital_name}. Can you help?",
            eyebrow="Emergency Blood Alert",
            heading=f"Urgent Need for {req.blood_type} Blood 🚨",
            body_content=body,
            cta_text="Respond to Urgent Request",
            cta_url=f"{APP_BASE_URL}/requests.html",
            footer_note="Time is critical in emergency blood shortages. Thank you for your readiness.",
            opt_out_email=email
        )

        ok, _ = send_gmail_message(
            to_email=email,
            subject=subject,
            html_content=html,
            email_type="urgent_request",
            recipient_name=name,
            db=db
        )

        if ok:
            sent_count += 1
        else:
            failed_count += 1

    return {"sent": sent_count, "failed": failed_count, "skipped": skipped_count}


# ==============================================================================
# 8. Template HTML Generator for Previews
# ==============================================================================

def get_email_template_preview(template_type: str, sample_name: str = "Rahul Sharma") -> Dict[str, str]:
    """Generates a complete, rendered HTML preview for manager dashboard inspection."""
    name = sample_name or "Rahul Sharma"
    t = (template_type or "welcome").lower()

    if t == "welcome":
        body = f"""
        <p style="margin-top: 0;">Dear <strong>{name}</strong>,</p>
        <p>Welcome to <strong>CodeRed</strong>! We are honored and grateful to have you join our voluntary blood donation community.</p>
        <p>Every 2 seconds, someone in our country requires life-saving blood. Because of compassionate lifesavers like you, patients battling emergencies, surgeries, cancer, and thalassemia receive another chance at tomorrow.</p>

        <!-- Donor Membership Card -->
        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background: linear-gradient(135deg, #fff5f7 0%, #fff1f2 100%); border: 1.5px dashed #f43f5e; border-radius: 12px; margin: 18px 0; padding: 16px;">
          <tr>
            <td>
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 130px;"><strong>Donor Name:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">{name}</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Blood Group:</strong></td>
                  <td style="padding: 4px 0; font-size: 15px; font-weight: 800; color: #b3263a;">O+ (Positive)</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Status:</strong></td>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #16a34a; font-weight: 700;">Verified Active Lifesaver 🩸</td>
                </tr>
              </table>
            </td>
          </tr>
        </table>

        <h4 style="margin: 16px 0 8px; color: #881337; font-size: 15px;">Next Steps:</h4>
        <ul style="padding-left: 20px; margin: 0 0 16px 0; line-height: 1.6;">
          <li>Visit your dashboard to view your donation history and saved preferences.</li>
          <li>We will notify you immediately when an urgent blood appeal matches your blood group.</li>
        </ul>

        <p style="margin-top: 24px; font-size: 13px; color: #64748b; line-height: 1.5;">
          If you no longer wish to receive emails from CodeRed, you can <a href="{APP_BASE_URL}/api/outreach/opt-out" style="color: #b3263a; text-decoration: underline;">unsubscribe here</a>.
        </p>
        """
        subject = f"Welcome to CodeRed, {name}! ❤️ Thank you for saving lives"
        html = _build_email_shell(
            preheader=f"Welcome {name}! Your registration is complete. Join our lifesavers.",
            eyebrow="Registration Confirmation",
            heading="Welcome to the CodeRed Community! ❤️",
            body_content=body,
            cta_text="Access Your Donor Dashboard",
            cta_url=f"{APP_BASE_URL}/dashboard.html",
            footer_note="You have the power to save up to three lives with every single donation.",
            opt_out_email=f"{name.lower().replace(' ', '.')}@example.com"
        )
        return {"subject": subject, "html": html, "type": "welcome"}

    elif t == "donation_reminder":
        body = f"""
        <p style="margin-top: 0;">Hello <strong>{name}</strong> 👋,</p>
        <p>We hope this message finds you in excellent health and high spirits!</p>
        <p>It has been over <strong>90 days</strong> since your last recorded donation on CodeRed. As an essential member of our lifesaver network, your willingness to donate makes an extraordinary difference in the lives of emergency patients and their families.</p>

        <div style="background-color: #fff1f2; border: 1px solid #fecdd3; border-radius: 10px; padding: 14px 18px; margin: 18px 0; text-align: center;">
          <span style="font-size: 15px; font-weight: 700; color: #b3263a;">
            🩸 1 Donation = Up to 3 Lives Saved • Takes Only 15 Minutes
          </span>
          <div style="font-size: 12.5px; color: #64748b; margin-top: 4px;">
            Safe, hygienic and supervised by licensed doctors.
          </div>
        </div>

        <p>If you are feeling healthy, fit, and have not donated in the past 3 months, we would be deeply honored to welcome you for another life-giving gift.</p>
        <p style="font-size: 13.5px; color: #64748b;"><em>Please donate only when eligible and feeling completely well.</em></p>
        """
        subject = "A Friendly Blood Donation Reminder ❤️ - CodeRed"
        html = _build_email_shell(
            preheader=f"Hi {name}, you have the power to save lives! A friendly reminder from CodeRed.",
            eyebrow="Routine Donor Reminder",
            heading="A Friendly Blood Donation Reminder ❤️",
            body_content=body,
            cta_text="Find Donors & Blood Drives",
            cta_url=f"{APP_BASE_URL}/findDonor.html",
            footer_note="Thank you for being someone's reason to celebrate another tomorrow.",
            opt_out_email=f"{name.lower().replace(' ', '.')}@example.com"
        )
        return {"subject": subject, "html": html, "type": "donation_reminder"}

    elif t == "camp_invitation":
        body = f"""
        <p style="margin-top: 0;">Dear <strong>{name}</strong>,</p>
        <p>A new <strong>Community Blood Donation Camp</strong> is taking place near you! We invite you to join our team of lifesavers.</p>

        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background: linear-gradient(135deg, #fff5f7 0%, #fff1f2 100%); border: 1.5px dashed #f43f5e; border-radius: 12px; margin: 18px 0; padding: 18px;">
          <tr>
            <td>
              <h3 style="margin: 0 0 10px 0; color: #881337; font-size: 17px;">
                📍 City Central Health Center, Auditorium Hall, MG Road, Bengaluru
              </h3>
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 120px;"><strong>Date & Time:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">Saturday, Dec 5, 2026 (9:00 AM – 3:30 PM)</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Organizer:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">Red Cross & CodeRed Chapter</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Facilities:</strong></td>
                  <td style="padding: 4px 0; font-size: 13px; color: #16a34a; font-weight: 600;">Free Health Screening • Refreshments • Donor Certificate</td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
        """
        subject = "Upcoming Blood Donation Camp: MG Road, Bengaluru 📍 - CodeRed"
        html = _build_email_shell(
            preheader="Upcoming blood donation camp near you. Walk-ins welcome!",
            eyebrow="Blood Camp Invitation",
            heading="Upcoming Blood Camp at MG Road 📍",
            body_content=body,
            cta_text="View Blood Drives & Register",
            cta_url=f"{APP_BASE_URL}/index.html#blood-drives",
            footer_note="Your participation makes blood accessible for patients in critical need.",
            opt_out_email=f"{name.lower().replace(' ', '.')}@example.com"
        )
        return {"subject": subject, "html": html, "type": "camp_invitation"}

    else:  # urgent_request
        body = f"""
        <p style="margin-top: 0;">Dear <strong>{name}</strong>,</p>
        <p><strong style="color: #dc2626;">URGENT APPEAL:</strong> A verified emergency blood request has just been submitted that matches your blood type (<strong>O+</strong>).</p>

        <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%" style="background-color: #fef2f2; border: 2px solid #ef4444; border-radius: 12px; margin: 18px 0; padding: 18px;">
          <tr>
            <td>
              <div style="font-size: 16px; font-weight: 800; color: #b91c1c; margin-bottom: 10px;">
                🚨 Urgent Blood Appeal Details
              </div>
              <table role="presentation" border="0" cellpadding="0" cellspacing="0" width="100%">
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b; width: 130px;"><strong>Blood Group:</strong></td>
                  <td style="padding: 4px 0; font-size: 16px; font-weight: 800; color: #b3263a;">O+ (Positive)</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Units Required:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">2 Units</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Hospital:</strong></td>
                  <td style="padding: 4px 0; font-size: 14px; font-weight: 700; color: #0f172a;">City Central Hospital, Emergency Ward</td>
                </tr>
                <tr>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #64748b;"><strong>Location:</strong></td>
                  <td style="padding: 4px 0; font-size: 13.5px; color: #334155;">Bengaluru Central</td>
                </tr>
              </table>
            </td>
          </tr>
        </table>

        <p>If you are eligible, available and in the area, please click below to connect with the coordinator immediately.</p>
        """
        subject = "🚨 URGENT: O+ Blood Needed at City Central Hospital - CodeRed"
        html = _build_email_shell(
            preheader="Urgent O+ blood required at City Central Hospital. Can you help?",
            eyebrow="Emergency Blood Alert",
            heading="Urgent Need for O+ Blood 🚨",
            body_content=body,
            cta_text="Respond to Urgent Request",
            cta_url=f"{APP_BASE_URL}/requests.html",
            footer_note="Time is critical in emergency blood shortages. Thank you for your readiness.",
            opt_out_email=f"{name.lower().replace(' ', '.')}@example.com"
        )
        return {"subject": subject, "html": html, "type": "urgent_request"}
