#!/usr/bin/env python3
"""通过原厂 PIN 校验换取 jtwToken，加密写入会话的 pwd_token 字段。

MCP 适配层加载会话时会自动把 pwd_token 作为 STSP 车控请求的 pcode_token 头，
从而解开 508「车控密码错误」。jtwToken 约 24 小时有效，过期后重跑本脚本即可。

用法（不回显 token、不落盘明文）：
  JETOUR_CONTROL_PIN=<六位车控密码> python local/refresh_control_token.py
"""
import base64
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_der_public_key

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "python" / "src"))

from chery_vehicle_sdk import EncryptedFileStore, jetour_client_from_session  # noqa: E402
from chery_vehicle_sdk.jetour_stsp import NTSP_PASSWORD_VALID, NTSP_PUBLIC_KEY  # noqa: E402

SESSION_FILE = ROOT / "jetour.session.enc"
PASSPHRASE_FILE = ROOT / ".mcp_passphrase"


def refresh(pin):
    """用六位车控密码做原厂 PIN 校验，把 jtwToken 加密写入会话 pwd_token。返回 (ok, valid_hours)。"""
    if not isinstance(pin, str) or not pin.isdigit():
        return False, None
    phrase = PASSPHRASE_FILE.read_text(encoding="utf-8").strip()
    store = EncryptedFileStore(SESSION_FILE, phrase)
    session = store.load()
    if not session:
        return False, None

    client = jetour_client_from_session(session)
    try:
        auth = client._ensure_auth()
        material = client._ntsp_request(NTSP_PUBLIC_KEY, {"channelCode": "jetour"})
        key = load_der_public_key(base64.b64decode(material["publicKey"], validate=True))
        encrypted = base64.b64encode(key.encrypt(pin.encode("ascii"), padding.PKCS1v15())).decode("ascii")
        reply = client._ntsp_request(NTSP_PASSWORD_VALID, {
            "tid": auth["userId"], "channelCode": "jetour", "password": encrypted, "type": 0})
        token = reply.get("jtwToken")
        if not isinstance(token, str) or not token:
            return False, None
        expires_in_ms = reply.get("expiresIn")
    finally:
        client.close()

    session["pwd_token"] = token
    store.save(session)
    try:
        os.chmod(SESSION_FILE, 0o600)
    except OSError:
        pass
    hours = round(expires_in_ms / 3600000, 1) if isinstance(expires_in_ms, (int, float)) else None
    return True, hours


def read_pin_from_mcp_config():
    """从 ~/.workbuddy/mcp.json 读取已配置的 JETOUR_CONTROL_PIN（不新增明文落盘）。"""
    cfg = Path.home() / ".workbuddy" / "mcp.json"
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
        return data["mcpServers"]["jetour-t1"]["env"].get("JETOUR_CONTROL_PIN", "")
    except Exception:
        return ""


def main():
    pin = os.environ.get("JETOUR_CONTROL_PIN") or read_pin_from_mcp_config()
    if not pin:
        print(json.dumps({"ok": False, "error": "JETOUR_CONTROL_PIN not available"}))
        return 2
    ok, hours = refresh(pin)
    if not ok:
        print(json.dumps({"ok": False, "error": "PIN verification failed"}))
        return 1
    print(json.dumps({"ok": True, "step": "control_token_bound", "valid_hours": hours}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
