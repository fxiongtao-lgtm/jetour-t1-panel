#!/usr/bin/env python3
"""Stepwise local Jetour login helper for the assistant to drive.

Usage:
  python jetour_login_step.py send-sms <phone> [slide_json]
  python jetour_login_step.py login <phone> <sms_code> [slide_json]
  python jetour_login_step.py login-pwd <phone> [slide_json]   (password from JETOUR_LOGIN_PASSWORD env)
  python jetour_login_step.py verify

Reads the local passphrase and stable device_id from sibling files.
Never prints tokens or session contents to stdout.
"""
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "python" / "src"))

from chery_vehicle_sdk import EncryptedFileStore, JetourAccountClient, jetour_client_from_session  # noqa: E402

DEVICE_FILE = ROOT / "device_id.txt"
SESSION_FILE = ROOT / "jetour.session.enc"
PASSPHRASE_FILE = ROOT / ".mcp_passphrase"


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


def get_passphrase():
    return PASSPHRASE_FILE.read_text(encoding="utf-8").strip()


def parse_slide(raw):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "missing subcommand"}))
        return 2
    cmd = sys.argv[1]

    if cmd == "send-sms":
        phone = sys.argv[2]
        slide = parse_slide(sys.argv[3]) if len(sys.argv) > 3 else None
        with JetourAccountClient(device_id=get_device_id()) as client:
            client.send_sms(phone, slide_verify_param=slide)
        print(json.dumps({"ok": True, "step": "sms_sent", "phone_tail": phone[-4:]}, ensure_ascii=False))
        return 0

    if cmd == "login":
        phone, code = sys.argv[2], sys.argv[3]
        slide = parse_slide(sys.argv[4]) if len(sys.argv) > 4 else None
        with JetourAccountClient(device_id=get_device_id()) as client:
            session = client.login_sms(phone, code, slide_verify_param=slide)
        # Validate the session the same way import-session does, then save encrypted.
        probe = jetour_client_from_session(session)
        probe.close()
        store = EncryptedFileStore(SESSION_FILE, get_passphrase())
        store.save(session)
        try:
            os.chmod(SESSION_FILE, 0o600)
        except OSError:
            pass
        print(json.dumps({
            "ok": True,
            "step": "logged_in",
            "provider": session.get("provider"),
            "has_pwd_token": bool(session.get("pwd_token")),
            "session_file": str(SESSION_FILE),
        }, ensure_ascii=False))
        return 0

    if cmd == "login-pwd":
        phone = sys.argv[2]
        password = os.environ.get("JETOUR_LOGIN_PASSWORD")
        if not password:
            print(json.dumps({"ok": False, "error": "JETOUR_LOGIN_PASSWORD env not set"}))
            return 2
        slide = parse_slide(sys.argv[3]) if len(sys.argv) > 3 else None
        with JetourAccountClient(device_id=get_device_id()) as client:
            session = client.login(phone, password, slide_verify_param=slide)
        probe = jetour_client_from_session(session)
        probe.close()
        store = EncryptedFileStore(SESSION_FILE, get_passphrase())
        store.save(session)
        try:
            os.chmod(SESSION_FILE, 0o600)
        except OSError:
            pass
        print(json.dumps({
            "ok": True,
            "step": "logged_in_password",
            "provider": session.get("provider"),
            "has_pwd_token": bool(session.get("pwd_token")),
            "session_file": str(SESSION_FILE),
        }, ensure_ascii=False))
        return 0

    if cmd == "verify":
        phrase = get_passphrase()
        store = EncryptedFileStore(SESSION_FILE, phrase)
        session = store.load()
        if not session:
            print(json.dumps({"ok": False, "error": "no session file"}))
            return 1
        print(json.dumps({
            "ok": True,
            "provider": session.get("provider"),
            "device_id_tail": str(session.get("device_id", ""))[-6:],
            "has_access_token": bool(session.get("access_token")),
            "has_sdk_token": bool(session.get("sdk_token")),
            "has_pwd_token": bool(session.get("pwd_token")),
        }, ensure_ascii=False))
        return 0

    print(json.dumps({"ok": False, "error": "unknown subcommand: " + cmd}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
