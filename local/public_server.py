#!/usr/bin/env python3
"""公网部署版车控 Web 服务（带登录鉴权）。

与 local/web_server.py（仅本机 127.0.0.1 + 一次性令牌）的区别：
- 面向公网：提供登录页 + 口令（scrypt 哈希）+ 可选 TOTP 动态码。
- 登录后签发 HttpOnly/SameSite=Strict 会话 Cookie；所有写操作额外要求
  X-Bridge-Token（每会话独立 CSRF 令牌，注入页面 meta，复用 dashboard.html）。
- 防爆破：按来源 IP 统计口令失败次数，连续失败锁定（锁定时长递增）。
- 审计：登录成败、车控下发、令牌刷新写入 local/audit.log（不记任何口令/token）。
- 可选：JETOUR_ALLOW_IPS 来源白名单、JETOUR_TLS_CERT/KEY 内建 HTTPS、
  JETOUR_TRUST_PROXY=1 时信任反代头（Nginx/Caddy 后建议开启）。
- 后台线程每 6 小时刷新一次车控令牌（jtwToken，约 24h 有效），保持远控可用。

用法：
  python local/public_server.py set-password      # 设置/修改访问口令
  python local/public_server.py enable-totp       # 启用 TOTP 动态码（可选）
  python local/public_server.py disable-totp
  python local/public_server.py                    # 启动服务
"""
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import ssl
import struct
import sys
import threading
import time
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import web_server as ws  # noqa: E402

AUTH_FILE = HERE / "auth.json"
LOGIN_HTML = HERE / "login.html"
AUDIT_LOG = HERE / "audit.log"
PIN_FILE = HERE / "control_pin.txt"

# PWA / iOS 主屏幕所需的静态资源（不含敏感信息，无需登录即可获取）
STATIC_ASSETS = {
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/icons/icon-192.png": ("icons/icon-192.png", "image/png"),
    "/icons/icon-512.png": ("icons/icon-512.png", "image/png"),
    "/icons/apple-touch-icon.png": ("icons/apple-touch-icon.png", "image/png"),
    "/apple-touch-icon.png": ("icons/apple-touch-icon.png", "image/png"),
    "/apple-touch-icon-precomposed.png": ("icons/apple-touch-icon.png", "image/png"),
}

BIND = os.environ.get("JETOUR_BIND", "127.0.0.1")
PORT = int(os.environ.get("JETOUR_PUBLIC_PORT", "8790"))
TLS_CERT = os.environ.get("JETOUR_TLS_CERT", "")
TLS_KEY = os.environ.get("JETOUR_TLS_KEY", "")
TRUST_PROXY = os.environ.get("JETOUR_TRUST_PROXY", "0") == "1"
ALLOW_IPS = {x.strip() for x in os.environ.get("JETOUR_ALLOW_IPS", "").split(",") if x.strip()}

SESSION_IDLE = 30 * 60        # 未勾选「记住」：空闲 30 分钟失效
SESSION_ABS = 12 * 3600       # 未勾选「记住」：绝对有效期 12 小时
# 勾选「记住这台设备」后的长期会话（滚动续期，长期不用才过期）
REMEMBER_IDLE = 365 * 24 * 3600      # 空闲 1 年才清理
REMEMBER_ABS = 10 * 365 * 24 * 3600  # 绝对上限 10 年
REMEMBER_COOKIE = 400 * 24 * 3600    # Cookie Max-Age（Chrome 上限 400 天，每次访问滚动刷新）
REMEMBER_TOUCH = 6 * 3600            # 距上次续期超过 6 小时才重发 Set-Cookie
COOKIE_NAME = "jtsid"
SESS_FILE = HERE / "sessions.json"   # 持久化会话（键为 sid 的 SHA-256，不落原始令牌）

FAIL_LIMIT = 5                # 连续失败 5 次锁定
FAIL_WINDOW = 600             # 10 分钟统计窗口
LOCK_BASE = 900               # 首次锁定 15 分钟，之后翻倍，封顶 2 小时

SESSIONS = {}
SESS_LOCK = threading.Lock()
FAILS = {}
FAIL_LOCK = threading.Lock()
AUDIT_LOCK = threading.Lock()
API_HITS = {}
API_LOCK = threading.Lock()


# ---------------------------------------------------------------- 审计 / 口令

def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def audit(event, ip="", detail=""):
    line = f"{now_str()} | {event} | ip={ip or '-'} | {detail}".rstrip()
    with AUDIT_LOCK:
        try:
            with AUDIT_LOG.open("a", encoding="utf-8") as f:
                f.write(line[:500] + "\n")
        except OSError:
            pass


def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(pw, stored):
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def totp_code(secret_b32, ts=None, step=30, digits=6):
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
    counter = int((ts if ts is not None else time.time()) // step)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    val = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(val).zfill(digits)


def verify_totp(secret_b32, code):
    code = str(code or "").strip()
    if not (code.isdigit() and len(code) == 6):
        return False
    for d in (-1, 0, 1):  # 容忍 ±30s 时钟偏差
        if hmac.compare_digest(totp_code(secret_b32, ts=time.time() + d * 30), code):
            return True
    return False


def load_auth():
    if not AUTH_FILE.exists():
        return None
    try:
        return json.loads(AUTH_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_auth(data):
    tmp = AUTH_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, AUTH_FILE)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass


# ---------------------------------------------------------------- 会话 / 限流

def _sid_key(sid):
    """会话在内存/磁盘中的键：sid 的 SHA-256（磁盘上不保存可直接使用的令牌）。"""
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def _save_sessions_locked():
    """持久化未过期的会话（调用方需持有 SESS_LOCK）。任何异常都不能影响请求。"""
    try:
        now = time.time()
        data = {}
        for key, s in SESSIONS.items():
            if not s.get("remember"):
                continue  # 短会话只存内存，重启即失效
            idle, absn = REMEMBER_IDLE, REMEMBER_ABS
            if now - s["created"] > absn or now - s["last"] > idle:
                continue
            data[key] = s
        tmp = SESS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, SESS_FILE)
        try:
            os.chmod(SESS_FILE, 0o600)
        except OSError:
            pass
    except Exception:
        pass


def load_sessions():
    """启动时恢复持久化会话（仅长期「记住」的会话会被保留）。"""
    try:
        if not SESS_FILE.is_file():
            return
        raw = json.loads(SESS_FILE.read_text(encoding="utf-8") or "{}")
        now = time.time()
        with SESS_LOCK:
            for key, s in (raw or {}).items():
                if not isinstance(s, dict) or not s.get("csrf"):
                    continue
                if not s.get("remember"):
                    continue
                if now - s.get("created", 0) > REMEMBER_ABS or now - s.get("last", 0) > REMEMBER_IDLE:
                    continue
                SESSIONS[key] = s
    except Exception:
        pass


def new_session(ip, remember=False):
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = time.time()
    with SESS_LOCK:
        SESSIONS[_sid_key(sid)] = {"csrf": csrf, "created": now, "last": now, "ip": ip,
                                   "remember": bool(remember), "touch": now}
        _save_sessions_locked()
    return sid, csrf


def find_session(sid, ip):
    """查找并推进会话。返回 (session, renewed)：

    - 未记住设备：严格绑定来源 IP，30 分钟空闲 / 12 小时绝对过期；
    - 已记住设备（长期登录）：不因换网络（IP 变化）掉线，空闲/绝对上限极长，到期前滚动续期。
    """
    if not sid:
        return None, False
    now = time.time()
    key = _sid_key(sid)
    with SESS_LOCK:
        s = SESSIONS.get(key)
        if not s:
            return None, False
        if s.get("remember"):
            idle, absn = REMEMBER_IDLE, REMEMBER_ABS
        else:
            idle, absn = SESSION_IDLE, SESSION_ABS
        if now - s["created"] > absn or now - s["last"] > idle:
            SESSIONS.pop(key, None)
            _save_sessions_locked()
            return None, False
        if not s.get("remember") and s["ip"] != ip:
            # 普通会话仍绑定来源 IP，盗用 Cookie 也无法异地使用
            return None, False
        s["last"] = now
        if s.get("remember") and s["ip"] != ip:
            # 手机在 Wi-Fi/蜂窝之间切换会换 IP：长期会话放行并记录新 IP
            s["ip"] = ip
            s["ip_changed"] = now
            ip_changed = True
        else:
            ip_changed = False
        renewed = bool(s.get("remember") and now - s.get("touch", 0) > REMEMBER_TOUCH)
        if renewed:
            s["touch"] = now
            _save_sessions_locked()
    if ip_changed:
        audit("session_ip_change", ip, "remember=1")
    return s, renewed


def drop_session(sid):
    if not sid:
        return
    with SESS_LOCK:
        SESSIONS.pop(_sid_key(sid), None)
        _save_sessions_locked()


def drop_all_sessions():
    with SESS_LOCK:
        SESSIONS.clear()
        _save_sessions_locked()


def session_cookie(sid, remember=False, secure=False):
    """构造 Set-Cookie 值。remember=True 用长 Max-Age，实现「一次登录长期有效」。"""
    max_age = REMEMBER_COOKIE if remember else SESSION_ABS
    c = f"{COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
    if secure:
        c += "; Secure"
    return c


def _fail_record(ip):
    now = time.time()
    with FAIL_LOCK:
        rec = FAILS.get(ip)
        if not rec or now - rec["first"] > FAIL_WINDOW:
            rec = {"count": 0, "first": now, "locked_until": 0.0}
            FAILS[ip] = rec
        return rec


def blocked_for(ip):
    rec = _fail_record(ip)
    if rec["locked_until"] > time.time():
        return int(rec["locked_until"] - time.time()) + 1
    return 0


def register_fail(ip):
    now = time.time()
    with FAIL_LOCK:
        rec = FAILS.get(ip) or {"count": 0, "first": now, "locked_until": 0.0}
        if now - rec["first"] > FAIL_WINDOW:
            rec = {"count": 0, "first": now, "locked_until": 0.0}
        rec["count"] += 1
        if rec["count"] >= FAIL_LIMIT:
            extra = (rec["count"] - FAIL_LIMIT) // 2
            rec["locked_until"] = now + min(LOCK_BASE * (2 ** extra), 7200)
        FAILS[ip] = rec
        return rec["count"], rec["locked_until"] > now


def clear_fails(ip):
    with FAIL_LOCK:
        FAILS.pop(ip, None)


def api_rate_ok(ip, limit=120, window=60):
    now = time.time()
    with API_LOCK:
        arr = [t for t in API_HITS.get(ip, []) if now - t < window]
        if len(arr) >= limit:
            API_HITS[ip] = arr
            return False
        arr.append(now)
        API_HITS[ip] = arr
        return True


# ---------------------------------------------------------------- 页面渲染

def render_dashboard(html, csrf):
    html = html.replace("__BRIDGE_TOKEN__", csrf)
    repl = [
        ("本机桥接 · 数据不出本机 · 车控需二次确认", "公网部署 · 登录鉴权 · 车控需二次确认"),
        ("最近一次车况上报 · 仅本机可见", "最近一次车况上报 · 仅登录后可见"),
        ("无法连接本机服务", "无法连接服务"),
        ('<button onclick="load()">刷新车况</button>',
         '<button onclick="load()">刷新车况</button><button onclick="logout()">退出登录</button>'),
    ]
    for a, b in repl:
        html = html.replace(a, b)
    logout_js = ("\nfunction logout(){fetch('/api/logout',{method:'POST',"
                 "headers:{'X-Bridge-Token':TOKEN}}).then(()=>{location.href='/login';});}\n")
    idx = html.rfind("</script>")
    if idx != -1:
        html = html[:idx] + logout_js + html[idx:]
    return html


# ---------------------------------------------------------------- HTTP 处理

class Handler(BaseHTTPRequestHandler):
    server_version = "JetourPanel"
    sys_version = ""

    def log_message(self, fmt, *args):
        # 不记录查询串与任何鉴权信息
        sys.stderr.write("[%s] %s %s\n" % (time.strftime("%H:%M:%S"), self.command, self.path.split("?")[0]))

    # --- 基础工具 ---
    def _ip(self):
        if TRUST_PROXY:
            xff = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if xff:
                return xff
        return self.client_address[0]

    def _is_secure(self):
        if isinstance(self.request, ssl.SSLSocket):
            return True
        return TRUST_PROXY and self.headers.get("X-Forwarded-Proto", "") == "https"

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'; object-src 'none'",
        )
        if self._is_secure():
            self.send_header("Strict-Transport-Security", "max-age=15552000; includeSubDomains")
        if getattr(self, "_pending_cookie", None):
            self.send_header("Set-Cookie", self._pending_cookie)
            self._pending_cookie = None
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, obj, code=200, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", extra)

    def _redirect(self, location):
        self._send(302, b"", "text/html; charset=utf-8", [("Location", location)])

    def _body_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return {}
        if n <= 0 or n > 65536:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def _sid_from_cookie(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        m = c.get(COOKIE_NAME)
        return m.value if m else None

    def _session(self):
        """返回 (session, reason)：reason in (None, 'noauth', 'csrf'|'expired')"""
        ip = self._ip()
        sid = self._sid_from_cookie()
        sess, renewed = find_session(sid, ip)
        if not sess:
            return None, "noauth"
        if not hmac.compare_digest(self.headers.get("X-Bridge-Token", ""), sess["csrf"]):
            return None, "csrf"
        self._renew_cookie(sid, sess, renewed)
        return sess, None

    def _renew_cookie(self, sid, sess, renewed):
        """长期会话滚动续期：距上次续期超过阈值时重发 Set-Cookie 延长有效期。"""
        if renewed and sid and sess.get("remember"):
            self._pending_cookie = session_cookie(sid, True, self._is_secure())

    def _ip_allowed(self):
        if not ALLOW_IPS:
            return True
        return self._ip() in ALLOW_IPS

    # --- GET ---
    def do_GET(self):
        path = self.path.split("?")[0]
        if not self._ip_allowed():
            self._json({"ok": False, "error": "forbidden"}, 403)
            return
        if path in STATIC_ASSETS:
            rel, ctype = STATIC_ASSETS[path]
            asset = HERE / rel
            if asset.is_file():
                self._send(200, asset.read_bytes(), ctype)
            else:
                self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if path in ("/", "/index.html"):
            sid = self._sid_from_cookie()
            sess, renewed = find_session(sid, self._ip())
            if not sess:
                self._redirect("/login")
                return
            self._renew_cookie(sid, sess, renewed)
            raw = ws.HTML_FILE.read_text(encoding="utf-8")
            body = render_dashboard(raw, sess["csrf"]).encode("utf-8")
            self._send(200, body)
            return
        if path == "/login":
            if find_session(self._sid_from_cookie(), self._ip())[0]:
                self._redirect("/")
                return
            if not LOGIN_HTML.exists():
                self._send(500, b"login.html missing")
                return
            self._send(200, LOGIN_HTML.read_bytes())
            return
        if path == "/api/authinfo":
            auth = load_auth() or {}
            self._json({"ok": True, "need_totp": bool(auth.get("totp_secret"))})
            return
        if not api_rate_ok(self._ip()):
            self._json({"ok": False, "error": "too_many_requests"}, 429)
            return
        sess, reason = self._session()
        if reason == "noauth":
            self._json({"ok": False, "error": "unauthorized"}, 401)
            return
        if reason:
            self._json({"ok": False, "error": "forbidden"}, 403)
            return
        a = ws.get_adapter()
        qs = self.path.split("?", 1)[1] if "?" in self.path else ""
        force = "force=1" in qs
        if path == "/api/overview":
            ws.refresh_pending(a)
            self._json({"state": ws.cached_state(a, force=force), "operations": ws.brief_operations(a)})
        elif path == "/api/state":
            # 车况自动刷新：服务端 10 秒节流缓存，前端 4 秒轮询，数据无变化不重绘
            self._json(ws.cached_state(a, force=force))
        elif path == "/api/operations":
            # 轻量接口：只读本地操作流水 + 节流推进挂起回执，不拉云端车况，供前端高频自动刷新
            ws.refresh_pending(a)
            self._json(ws.brief_operations(a))
        elif path == "/api/catalog":
            cat = a.call_tool("get_control_catalog", {"profile": ws.PROFILE, "vehicle_id": ws.VEHICLE_ID})
            cat["executable"] = ws.EXECUTABLE
            self._json(cat)
        else:
            self._json({"ok": False, "error": "not_found"}, 404)

    # --- POST ---
    def do_POST(self):
        path = self.path.split("?")[0]
        ip = self._ip()
        if not self._ip_allowed():
            self._json({"ok": False, "error": "forbidden"}, 403)
            return
        if path == "/api/login":
            self._handle_login(ip)
            return
        if not api_rate_ok(ip):
            self._json({"ok": False, "error": "too_many_requests"}, 429)
            return
        sess, reason = self._session()
        if reason == "noauth":
            self._json({"ok": False, "error": "unauthorized"}, 401)
            return
        if reason:
            self._json({"ok": False, "error": "forbidden"}, 403)
            return
        data = self._body_json()
        a = ws.get_adapter()
        if path == "/api/logout":
            drop_session(self._sid_from_cookie())
            audit("logout", ip)
            self._json({"ok": True}, 200, [("Set-Cookie", f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")])
        elif path == "/api/control":
            if data.get("confirm") is not True:
                self._json({"ok": False, "error": "confirm_required", "message": "必须二次确认后才下发车控。"}, 400)
                return
            action = data.get("action")
            params = data.get("parameters") or {}
            if not isinstance(action, str) or not isinstance(params, dict):
                self._json({"ok": False, "error": "invalid_parameters"}, 400)
                return
            if action not in ws.EXECUTABLE["allowed"]:
                self._json({"ok": False, "error": "unsupported_action",
                            "message": "该动作无协议命令映射，已过滤，不予下发。"}, 400)
                return
            ws.refresh_pending(a)
            req_id = "pub_" + secrets.token_hex(8)
            r = a.call_tool("control_vehicle", {
                "profile": ws.PROFILE,
                "vehicle_id": ws.VEHICLE_ID,
                "action": action,
                "parameters": params,
                "request_id": req_id,
            })
            op = (r.get("data") or {}).get("operation_id") if r.get("ok") else None
            receipt = None
            if op:
                receipt = a.call_tool("get_operation", {"profile": ws.PROFILE, "operation_id": op})
            ok = bool(r.get("ok"))
            audit("control", ip, f"action={action} ok={ok} op={op or '-'}")
            self._json({"control": r, "receipt": receipt})
        elif path == "/api/receipt":
            op_id = data.get("operation_id")
            if not op_id:
                self._json({"ok": False, "error": "invalid_parameters"}, 400)
                return
            self._json(a.call_tool("get_operation", {"profile": ws.PROFILE, "operation_id": op_id}))
        elif path == "/api/resolve":
            if data.get("confirm") is not True or data.get("vehicle_checked") is not True:
                self._json({"ok": False, "error": "confirm_required",
                            "message": "请先核实车辆状态，确认后再解除阻塞。"}, 400)
                return
            op_id = data.get("operation_id") if isinstance(data.get("operation_id"), str) else ""
            res = ws.resolve_operation(op_id)
            audit("resolve", ip, f"op={op_id or '-'} ok={res.get('ok')} prev={res.get('previous_status', '-')}")
            self._json(res, 200 if res.get("ok") else 400)
        else:
            self._json({"ok": False, "error": "not_found"}, 404)

    def _handle_login(self, ip):
        wait = blocked_for(ip)
        if wait > 0:
            audit("login_blocked", ip, f"retry_after={wait}s")
            self._json({"ok": False, "error": "locked", "retry_after": wait,
                        "message": f"尝试过于频繁，请 {wait} 秒后再试。"}, 429)
            return
        auth = load_auth()
        if not auth or not auth.get("password"):
            self._json({"ok": False, "error": "not_configured", "message": "服务尚未设置访问口令。"}, 503)
            return
        data = self._body_json()
        pw = data.get("password")
        code = data.get("code")
        if not isinstance(pw, str) or not pw:
            self._json({"ok": False, "error": "invalid_credentials", "message": "口令错误。"}, 401)
            return
        ok = verify_password(pw, auth["password"])
        if ok and auth.get("totp_secret"):
            ok = verify_totp(auth["totp_secret"], code)
        if not ok:
            count, locked = register_fail(ip)
            audit("login_fail", ip, f"count={count} locked={locked}")
            time.sleep(0.6)  # 拖慢在线爆破
            if locked:
                self._json({"ok": False, "error": "locked", "message": "失败次数过多，已临时锁定，请稍后再试。"}, 429)
            else:
                self._json({"ok": False, "error": "invalid_credentials",
                            "message": "口令或动态码错误。"}, 401)
            return
        clear_fails(ip)
        remember = data.get("remember") is True
        sid, _csrf = new_session(ip, remember=remember)
        cookie = session_cookie(sid, remember=remember, secure=self._is_secure())
        audit("login_ok", ip, f"remember={1 if remember else 0}")
        self._json({"ok": True, "remember": remember}, 200, [("Set-Cookie", cookie)])


# ---------------------------------------------------------------- 维护线程

def maintenance_loop():
    """启动后 5 分钟起每 6 小时刷新车控令牌并推进挂起回执。"""
    time.sleep(300)
    while True:
        try:
            pin = os.environ.get("JETOUR_CONTROL_PIN", "")
            if pin:
                sys.path.insert(0, str(HERE))
                import refresh_control_token as rct
                ok, hours = rct.refresh(pin)
                audit("ctl_refresh", "-", f"ok={ok} hours={hours}")
            a = ws.get_adapter()
            ws.refresh_pending(a)
        except Exception as e:  # 不因维护失败影响主服务
            audit("ctl_refresh_error", "-", type(e).__name__)
        time.sleep(6 * 3600)


# ---------------------------------------------------------------- CLI

def cli_set_password():
    if sys.stdin.isatty():
        pw = getpass.getpass("设置网页访问口令（至少 10 位，建议含大小写/数字/符号）: ")
        pw2 = getpass.getpass("再输入一次: ")
        if pw != pw2:
            print("两次输入不一致，未修改。", file=sys.stderr)
            return 1
    else:
        pw = sys.stdin.readline().rstrip("\r\n")
    if len(pw) < 10:
        print("口令至少 10 位。", file=sys.stderr)
        return 1
    auth = load_auth() or {}
    auth["password"] = hash_password(pw)
    auth.setdefault("totp_secret", None)
    save_auth(auth)
    print("访问口令已更新（scrypt 哈希存储，不落明文）。")
    return 0


def cli_totp(enable):
    auth = load_auth() or {}
    if enable:
        secret = base64.b32encode(secrets.token_bytes(20)).decode().replace("=", "")
        auth["totp_secret"] = secret
        save_auth(auth)
        print("TOTP 已启用。请立即把以下密钥加入身份验证器（如 Google Authenticator / 微软验证器）：")
        print("  密钥:", secret)
        print("  otpauth URL: otpauth://totp/JetourT1?secret=" + secret + "&issuer=JetourT1")
        print("（密钥只显示这一次，请妥善保存；之后登录需同时输入口令+6位动态码）")
    else:
        auth["totp_secret"] = None
        save_auth(auth)
        print("TOTP 已关闭。")
    return 0


def load_env():
    ws.load_secrets()
    # 公网服务器通常没有 ~/.workbuddy/mcp.json：从 local/control_pin.txt 兜底读取车控 PIN
    if not os.environ.get("JETOUR_CONTROL_PIN") and PIN_FILE.exists():
        pin = PIN_FILE.read_text(encoding="utf-8").strip()
        if pin:
            os.environ["JETOUR_CONTROL_PIN"] = pin


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "set-password":
        return cli_set_password()
    if len(sys.argv) > 1 and sys.argv[1] == "enable-totp":
        return cli_totp(True)
    if len(sys.argv) > 1 and sys.argv[1] == "disable-totp":
        return cli_totp(False)
    if len(sys.argv) > 1 and sys.argv[1] == "gen-pin-file":
        pin = getpass.getpass("车控 PIN（6 位）: ") if sys.stdin.isatty() else sys.stdin.readline().strip()
        if not (pin.isdigit() and len(pin) == 6):
            print("PIN 必须是 6 位数字。", file=sys.stderr)
            return 1
        PIN_FILE.write_text(pin, encoding="utf-8")
        try:
            os.chmod(PIN_FILE, 0o600)
        except OSError:
            pass
        print("已写入 local/control_pin.txt")
        return 0

    if len(sys.argv) > 1 and sys.argv[1] == "revoke-sessions":
        # 吊销全部登录态（含长期「记住」的会话），下次访问需重新登录
        drop_all_sessions()
        print("已吊销全部登录会话（sessions.json 已清空）；如服务正在运行，请再重启服务使内存中的会话立即失效。")
        return 0

    if not load_auth() or not (load_auth() or {}).get("password"):
        print("尚未设置访问口令。请先运行：python local/public_server.py set-password", file=sys.stderr)
        return 2

    load_env()
    load_sessions()  # 恢复持久化的长期会话（服务重启不掉线）
    ws.get_adapter()  # 预热：启动即确认会话可用
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    tls = False
    if TLS_CERT and TLS_KEY:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        tls = True
    t = threading.Thread(target=maintenance_loop, daemon=True)
    t.start()
    scheme = "https" if tls else "http"
    print(f"Jetour public panel listening on {scheme}://{BIND}:{PORT}", flush=True)
    audit("server_start", "-", f"bind={BIND}:{PORT} tls={tls} trust_proxy={TRUST_PROXY}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
