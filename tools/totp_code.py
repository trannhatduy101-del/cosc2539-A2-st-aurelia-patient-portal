"""Print the current one-time code for a demo doctor account.

    python tools/totp_code.py dr_tran

Stands in for the doctor's authenticator app during the demo. The otpauth URI
can also be typed into a real authenticator app to get the same codes on a phone.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import db   # noqa: E402
import otp  # noqa: E402

user = sys.argv[1] if len(sys.argv) > 1 else "dr_tran"
secret = db.TOTP_SECRETS.get(user)
if not secret:
    raise SystemExit(f"{user} has no second factor (only doctors do): {', '.join(db.TOTP_SECRETS)}")
left = otp.STEP - int(time.time()) % otp.STEP
print(f"{user}: {otp.totp(secret)}   (valid for {left} s more)")
print(f"add to an authenticator app: {otp.otpauth_uri(user, secret)}")
