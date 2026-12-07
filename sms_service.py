"""
CodeRed SMS Notification Service (sms_service.py)
Supports Twilio, Fast2SMS, or MSG91 when configured via backend/.env.
"""

import os
import re
from typing import Tuple
import requests


def normalize_phone_number(phone: str) -> str:
    """Normalizes a registered mobile number to digits / E.164 where possible."""
    raw = (phone or "").strip()
    if not raw:
        return ""
    if raw.startswith("+"):
        digits = "+" + re.sub(r"\D", "", raw[1:])
        return digits if len(digits) >= 11 else ""
    digits = re.sub(r"\D", "", raw)
    # Strip leading 0 on 11-digit Indian mobile numbers (e.g., 07483163409 -> +917483163409)
    if len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) == 10:
        return "+91" + digits
    if len(digits) >= 11:
        return "+" + digits
    return ""


def send_sms(phone_number: str, message: str) -> Tuple[bool, str]:
    """
    Sends an SMS confirmation to the user's registered mobile number.
    Uses configured SMS gateway credentials from environment variables:
      - Twilio: TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER
      - Fast2SMS: FAST2SMS_API_KEY
      - MSG91: MSG91_AUTH_KEY, MSG91_SENDER_ID (optional)
    """
    normalized = normalize_phone_number(phone_number)
    if not normalized:
        return False, "No valid registered mobile number available"

    provider = os.getenv("SMS_PROVIDER", "").strip().lower()

    # 1. Twilio REST API
    twilio_sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    twilio_token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    twilio_from = os.getenv("TWILIO_FROM_NUMBER", "").strip()
    if (provider in ("", "twilio")) and twilio_sid and twilio_token and twilio_from:
        try:
            url = f"https://api.twilio.com/2010-04-01/Accounts/{twilio_sid}/Messages.json"
            resp = requests.post(
                url,
                data={"To": normalized, "From": twilio_from, "Body": message},
                auth=(twilio_sid, twilio_token),
                timeout=10,
            )
            if resp.status_code in (200, 201):
                print(f"[SMSService] Twilio SMS sent to {normalized}")
                return True, "SMS sent via Twilio"
            err = f"Twilio error {resp.status_code}: {resp.text[:200]}"
            print(f"[SMSService] {err}")
            return False, err
        except Exception as exc:
            err = f"Twilio request failed: {exc}"
            print(f"[SMSService] {err}")
            return False, err

    # 2. Fast2SMS API (10-digit Indian mobile number)
    fast2sms_key = os.getenv("FAST2SMS_API_KEY", "").strip()
    if (provider in ("", "fast2sms")) and fast2sms_key:
        ten_digit = re.sub(r"\D", "", normalized)[-10:]
        try:
            resp = requests.post(
                "https://www.fast2sms.com/dev/bulkV2",
                headers={"authorization": fast2sms_key, "Content-Type": "application/json"},
                json={"route": "q", "message": message, "language": "english", "numbers": ten_digit},
                timeout=10,
            )
            if resp.ok and resp.json().get("return") is True:
                print(f"[SMSService] Fast2SMS sent to {ten_digit}")
                return True, "SMS sent via Fast2SMS"
            err = f"Fast2SMS error {resp.status_code}: {resp.text[:200]}"
            print(f"[SMSService] {err}")
            return False, err
        except Exception as exc:
            err = f"Fast2SMS request failed: {exc}"
            print(f"[SMSService] {err}")
            return False, err

    # 3. MSG91 Flow / SMS API
    msg91_key = os.getenv("MSG91_AUTH_KEY", "").strip()
    if (provider in ("", "msg91")) and msg91_key:
        digits = re.sub(r"\D", "", normalized)
        try:
            resp = requests.post(
                "https://control.msg91.com/api/v5/flow/",
                headers={"authkey": msg91_key, "Content-Type": "application/json"},
                json={
                    "template_id": os.getenv("MSG91_TEMPLATE_ID", "").strip(),
                    "short_url": "0",
                    "recipients": [{"mobiles": digits, "message": message}],
                },
                timeout=10,
            )
            if resp.ok:
                print(f"[SMSService] MSG91 SMS sent to {digits}")
                return True, "SMS sent via MSG91"
            err = f"MSG91 error {resp.status_code}: {resp.text[:200]}"
            print(f"[SMSService] {err}")
            return False, err
        except Exception as exc:
            err = f"MSG91 request failed: {exc}"
            print(f"[SMSService] {err}")
            return False, err

    print(f"[SMSService] No SMS gateway configured in .env; skipped SMS to {normalized}: {message}")
    return False, "SMS provider not configured"
