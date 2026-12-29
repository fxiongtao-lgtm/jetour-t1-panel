#!/usr/bin/env python3
"""Local, interactive Jetour account login for WorkBuddy MCP.

All credentials (phone, SMS code, passphrase, tokens) are entered and handled
locally on this machine. Nothing is printed to logs or sent to any model.
"""
import getpass
import json
import os
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "python" / "src"))

from chery_vehicle_sdk import EncryptedFileStore, JetourAccountClient  # noqa: E402

DEVICE_FILE = ROOT / "device_id.txt"
SESSION_FILE = ROOT / "jetour.session.enc"


def get_device_id():
    if DEVICE_FILE.exists():
        value = DEVICE_FILE.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = str(uuid.uuid4())
    DEVICE_FILE.write_text(value, encoding="utf-8")
    try:
        os.chmod(DEVICE_FILE, 0o600)
    except OSError:
        pass
    return value


def ask(prompt, hidden=False, allow_empty=False):
    fn = getpass.getpass if hidden else input
    while True:
        try:
            value = fn(prompt).strip()
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
            sys.exit(130)
        if value or allow_empty:
            return value
        print("  Cannot be empty, please retry.")


def main():
    print("=== Jetour local login (credentials stay on this machine) ===")
    phone = ask("Phone number (Jetour App account): ")
    if not re.fullmatch(r"1[0-9]{10}", phone):
        print("Phone number format looks invalid; continuing anyway.")

    slide_raw = ask("Slide-verify JSON if required by server (blank = none): ", allow_empty=True)
    slide = None
    if slide_raw:
        try:
            slide = json.loads(slide_raw)
        except ValueError:
            print("Invalid JSON for slide verify; sending without it.")
            slide = None

    device_id = get_device_id()
    with JetourAccountClient(device_id=device_id) as client:
        print("Sending one login SMS (no automatic retry)...")
        try:
            client.send_sms(phone, slide_verify_param=slide)
        except Exception as exc:
            print(f"SMS request failed: {exc}")
            print("The server may require a slide-verify object or rate limit; do not blindly retry.")
            return 1
        code = ask("SMS verification code (hidden): ", hidden=True)
        try:
            session = client.login_sms(phone, code, slide_verify_param=slide)
        except Exception as exc:
            print(f"Login failed: {exc}")
            return 1

    passphrase = os.environ.get("CHERY_MCP_PASSPHRASE") or ask(
        "Session encryption passphrase (hidden, remember it): ", hidden=True
    )
    EncryptedFileStore(SESSION_FILE, passphrase).save(session)
    try:
        os.chmod(SESSION_FILE, 0o600)
    except OSError:
        pass

    print("\nLogin OK. Encrypted session saved to:", SESSION_FILE)
    print("Next steps:")
    print("  1. Set user env vars CHERY_MCP_PASSPHRASE and JETOUR_CONTROL_PIN (6-digit car control PIN), then restart WorkBuddy.")
    print("  2. In WorkBuddy connector settings, Trust/enable MCP server 'jetour-t1'.")
    print("  3. Ask the assistant to call list_vehicles / get_vehicle_state to verify.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
