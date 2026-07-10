from datetime import datetime, date
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from sqlalchemy.orm import Session
from config import get_env
from models import BloodDrive, User

SMTP_SERVER = get_env("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(get_env("SMTP_PORT", "587"))
SMTP_USERNAME = get_env("SMTP_USERNAME")
SMTP_PASSWORD = get_env("SMTP_PASSWORD")
FROM_EMAIL = get_env("FROM_EMAIL", SMTP_USERNAME)
APP_BASE_URL = get_env("APP_BASE_URL", "http://localhost:8000")


def send_email(to_email, subject, html_content):
    """Send an email with the given subject and HTML content"""
    try:
        # Create message container
        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From'] = FROM_EMAIL
        msg['To'] = to_email

        # Create the HTML part of the message
        html_part = MIMEText(html_content, 'html')
        msg.attach(html_part)

        # Send the message via SMTP server
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()

        return True
    except Exception as e:
        print(f"Failed to send email: {e}")
        return False

# Rename the function and update it to use initiator's email


def send_drive_completion_email(drive):
    """Send a thank you email with link to upload post-drive details"""
    # Use initiator_email from the drive record
    if not drive.initiator_email:
        print(f"No initiator email found for drive {drive.id}")
        return False

    subject = f"Thank You for Hosting the Blood Drive at {drive.location}"

    # Base URL of your application
    base_url = APP_BASE_URL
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
                
                <p>Warm regards,<br>
                The CodeRed Team</p>
            </div>
            <div class="footer">
                <p>© 2023 CodeRed. All rights reserved.</p>
                <p>This email was sent to you because you initiated a blood drive through the CodeRed platform.</p>
            </div>
        </div>
    </body>
    </html>
    """

    return send_email(drive.initiator_email, subject, html_content)


def send_drive_acceptance_email(drive, base_origin: str = None):
    """Send an acceptance email with link to post-drive portal for details"""
    if not drive.initiator_email:
        print(f"No initiator email found for drive {drive.id}")
        return False

    subject = f"Your Blood Drive at {drive.location} Has Been Accepted"
    # Resolve base URL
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
                <p>© 2025 CodeRed. All rights reserved.</p>
            </div>
        </div>
    </body>
    </html>
    """

    return send_email(drive.initiator_email, subject, html_content)


def send_donor_info_email(requester: User, donor: User):
    """Send an email to the requester with the donor's information"""
    if not requester.email:
        print(f"No email found for requester {requester.id}")
        return False

    subject = f"Donor Information for {donor.full_name}"

    # Format the donor's information
    donor_info = {
        "Name": donor.full_name,
        "Blood Type": donor.blood_type,
        "City": donor.city or "Not provided",
        "Phone Number": donor.phone_number or "Not provided",
        "Email": donor.email or "Not provided"
    }

    # Create HTML content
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


def check_ending_drives(db: Session):
    """Check for drives ending today and send notification emails"""
    today = date.today()

    # Find all drives ending today
    ending_drives = db.query(BloodDrive).filter(
        BloodDrive.end_date == today).all()

    for drive in ending_drives:
        # Send the completion email directly using the initiator_email from the drive record
        send_drive_completion_email(drive)

    return len(ending_drives)
