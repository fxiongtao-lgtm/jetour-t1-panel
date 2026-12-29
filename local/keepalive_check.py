"""捷途山海 T1 MCP 会话保活检测（只读探活）。

跑一次只读查询判断本端 token 是否仍有效，追加一条脱敏状态到 local/keepalive.log；
一旦探测失败，写 local/session_expired.flag 提示需要重新短信登录。
不打印、不落盘任何 token / 手机号 / 验证码。
"""
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SDK = ROOT.parent
LOG = ROOT / "keepalive.log"
FLAG = ROOT / "session_expired.flag"
PASSPHRASE_FILE = ROOT / ".mcp_passphrase"
PROFILES = ROOT / "profiles.json"
PROFILE = os.environ.get("JETOUR_PROFILE", "jetour_t1")
VEHICLE_ID = os.environ.get("JETOUR_VEHICLE_ID", "")


def _load_local_env():
    env_file = ROOT / ".env.local"
    if not env_file.exists():
        return
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
    except OSError:
        pass


_load_local_env()
VEHICLE_ID = os.environ.get("JETOUR_VEHICLE_ID", VEHICLE_ID)

AUTH_HINTS = ("401", "601", "token", "unauthorized", "鉴权", "登录", "失效", "expired")


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def redact(text):
    return re.sub(r"[A-Za-z0-9_\-]{24,}", "<REDACTED>", str(text))


def load_passphrase():
    if not os.environ.get("CHERY_MCP_PASSPHRASE") and PASSPHRASE_FILE.exists():
        os.environ["CHERY_MCP_PASSPHRASE"] = PASSPHRASE_FILE.read_text(encoding="utf-8").strip()


def probe():
    for p in (SDK / "mcp" / "src", SDK / "python" / "src"):
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))
    from chery_vehicle_mcp import AgentAdapter
    a = AgentAdapter.from_config(str(PROFILES))
    try:
        vehicles = a.call_tool("list_vehicles", {"profile": PROFILE})
        vid = VEHICLE_ID
        if not vid:
            rows = (vehicles.get("data") or {}).get("vehicles") or []
            vid = rows[0].get("vehicle_id", "") if rows else ""
        state = a.call_tool("get_vehicle_state", {"profile": PROFILE, "vehicle_id": vid})
        return vehicles, state
    finally:
        a.close()


def brief_error(r):
    if not isinstance(r, dict):
        return redact(r)[:200]
    parts = [r.get("error"), r.get("message"), r.get("code")]
    return redact(" | ".join(str(x) for x in parts if x))[:300] or redact(json.dumps(r, ensure_ascii=False))[:300]


def refresh_control_token():
    """探活成功时顺带刷新车控令牌（约24h有效，6h刷新保证远控不退回508）。best-effort。"""
    try:
        sys.path.insert(0, str(ROOT))
        import refresh_control_token as rct
        pin = os.environ.get("JETOUR_CONTROL_PIN") or rct.read_pin_from_mcp_config()
        if not pin:
            return "no_pin"
        ok, hours = rct.refresh(pin)
        return "refreshed" if ok else "refresh_failed"
    except Exception:
        return "refresh_error"


def main():
    load_passphrase()
    ts = now()
    try:
        vehicles, state = probe()
    except Exception as e:
        ok, summary, reason = False, None, redact(f"{type(e).__name__}: {e}")
    else:
        v_ok, s_ok = bool(vehicles.get("ok")), bool(state.get("ok"))
        ok = v_ok and s_ok
        summary = (state.get("data") or {}).get("summary") if s_ok else None
        reason = "" if ok else (brief_error(vehicles) if not v_ok else brief_error(state))

    if ok:
        FLAG.unlink(missing_ok=True)
        s = summary or {}
        ctl = refresh_control_token()
        line = (f"{ts} OK | battery={s.get('battery_percent')}% "
                f"door={s.get('door_lock')} | session alive | ctl_token={ctl}")
        print(line)
        with LOG.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return 0

    auth_suspect = any(h in reason.lower() for h in AUTH_HINTS)
    FLAG.write_text(f"{ts} | auth_suspect={auth_suspect} | {reason}\n", encoding="utf-8")
    line = f"{ts} FAIL | auth_suspect={auth_suspect} | {reason}"
    print(line, file=sys.stderr)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
