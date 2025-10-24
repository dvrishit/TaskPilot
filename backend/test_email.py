import os
import smtplib
from dotenv import load_dotenv

# Load the variables from your .env file
load_dotenv()

print("--- Starting Email Login Test ---")

# Get credentials
username = os.getenv('MAIL_USERNAME')
password = os.getenv('MAIL_PASSWORD')

if not username or not password:
    print("❌ ERROR: MAIL_USERNAME or MAIL_PASSWORD not found in .env file.")
else:
    print(f"Attempting to log in as: {username}")
    try:
        # Connect to Google's SMTP server
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        # Try to login
        server.login(username, password)
        server.quit()
        print("\n✅ SUCCESS: Login was successful! Your credentials are correct.")
    except Exception as e:
        print("\n❌ FAILED: Login failed. The credentials in your .env file are incorrect.")
        print(f"   Error details: {e}")

print("--- Test Complete ---")