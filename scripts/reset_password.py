"""Reset the ReconAI admin password.

    ./venv/bin/python scripts/reset_password.py            # generates a random password and prints it
    ./venv/bin/python scripts/reset_password.py 'my-pass'  # sets the given password (min 10 characters)

Run it on the server, with the same RECONAI_DATA as the dashboard. Existing sessions are logged out.
"""
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import db  # noqa: E402
from app.main import hash_password  # noqa: E402

pw = sys.argv[1] if len(sys.argv) > 1 else secrets.token_urlsafe(18)
if len(pw) < 10:
    sys.exit("Password must be at least 10 characters.")
db.set_setting("admin_password", hash_password(pw))
db.ex("DELETE FROM sessions")
print("Admin password updated." + ("" if len(sys.argv) > 1 else f" New password: {pw}"))
