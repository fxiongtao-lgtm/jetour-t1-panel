#!/usr/bin/env python3
"""本机车控 Web 桥接服务（仅监听 127.0.0.1）。

安全边界：
- 只绑定 127.0.0.1，绝不对公网/局域网开放。
- 凭据（会话加密口令、车控密码）只在后端进程内读取，不进前端、不回显、不落日志。
- 每个页面注入一次性随机的 X-Bridge-Token，所有 API 必须携带，防本机其他页面跨站调用。
- 车控必须带 confirm=true（前端有二次确认弹窗），且只下发一次、不自动重发。
- 复用 chery_vehicle_mcp.AgentAdapter，全部车况/车控/回执能力与原 MCP 链路一致。
"""
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "mcp" / "src"))
sys.path.insert(0, str(ROOT / "python" / "src"))

from chery_vehicle_mcp import AgentAdapter  # noqa: E402
from chery_vehicle_sdk import stsp  # noqa: E402
from chery_vehicle_sdk.control_catalog import control_catalog  # noqa: E402
from chery_vehicle_sdk.stsp_features import stsp_feature_catalog, stsp_feature_command  # noqa: E402

def _load_local_env():
    """读取 local/.env.local 的 KEY=VALUE 注入环境变量（不覆盖已有值）。"""
    env_file = HERE / ".env.local"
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

PROFILE = os.environ.get("JETOUR_PROFILE", "jetour_t1")
VEHICLE_ID = os.environ.get("JETOUR_VEHICLE_ID", "")
BASE = HERE
HTML_FILE = HERE / "dashboard.html"
PORT = int(os.environ.get("JETOUR_WEB_PORT", "8765"))

# PWA / iOS 主屏幕静态资源（本机版与公网版共用同一批文件）
STATIC_ASSETS = {
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/icons/icon-192.png": ("icons/icon-192.png", "image/png"),
    "/icons/icon-512.png": ("icons/icon-512.png", "image/png"),
    "/icons/apple-touch-icon.png": ("icons/apple-touch-icon.png", "image/png"),
    "/apple-touch-icon.png": ("icons/apple-touch-icon.png", "image/png"),
    "/apple-touch-icon-precomposed.png": ("icons/apple-touch-icon.png", "image/png"),
}


def load_secrets():
    """从本地配置读取口令与车控密码注入环境变量，不打印任何明文。"""
    phrase_file = HERE / ".mcp_passphrase"
    if not os.environ.get("CHERY_MCP_PASSPHRASE") and phrase_file.exists():
        os.environ["CHERY_MCP_PASSPHRASE"] = phrase_file.read_text(encoding="utf-8").strip()
    try:
        mcp_cfg = Path("~/.workbuddy/mcp.json").expanduser()
        data = json.loads(mcp_cfg.read_text(encoding="utf-8")) if mcp_cfg.exists() else {}
        env = (data.get("mcpServers", {}).get("jetour-t1", {}).get("env") or {})
        if env.get("JETOUR_CONTROL_PIN"):
            os.environ["JETOUR_CONTROL_PIN"] = env["JETOUR_CONTROL_PIN"]
    except Exception:
        pass
    global VEHICLE_ID
    VEHICLE_ID = os.environ.get("JETOUR_VEHICLE_ID", VEHICLE_ID)


ADAPTER = None
BRIDGE_TOKEN = secrets.token_urlsafe(32)
LOCK = threading.Lock()


def get_adapter():
    global ADAPTER
    with LOCK:
        if ADAPTER is None:
            ADAPTER = AgentAdapter.from_config(str(HERE / "profiles.json"))
        return ADAPTER


_OP_REFRESH_LOCK = threading.Lock()
_OP_REFRESH_TS = {}


def refresh_pending(a):
    """只读刷新挂起的回执（推进 pending 到终态），绝不重发车控。

    前端会高频轮询操作列表，这里按操作号做节流（默认 6 秒内不重复打云端），
    避免频繁调用 get_operation 触发云端限流。
    """
    now = time.time()
    try:
        ops = a.call_tool("list_operations", {"profile": PROFILE})
        for op in (ops.get("data") or {}).get("operations", []):
            status = op.get("status")
            if status in ("pending", "accepted", "prepared", "intermediate", "uncertain"):
                oid = op["operation_id"]
                with _OP_REFRESH_LOCK:
                    if now - _OP_REFRESH_TS.get(oid, 0) < 6:
                        continue
                    _OP_REFRESH_TS[oid] = now
                    if len(_OP_REFRESH_TS) > 200:
                        for k in [k for k, v in _OP_REFRESH_TS.items() if now - v > 3600]:
                            _OP_REFRESH_TS.pop(k, None)
                try:
                    a.call_tool("get_operation", {"profile": PROFILE, "operation_id": oid})
                except Exception:
                    pass
    except Exception:
        pass


ACTIVE_OP_STATUSES = ("prepared", "accepted", "pending", "intermediate", "uncertain",
                      "requires_vehicle_confirmation")


def resolve_operation(op_id):
    """人工核对车辆后，把阻塞中的操作标记为 checked 释放活动指令槽位。

    只改本地流水状态，不发送、不重发、不撤销任何车控指令；与 CLI mark-checked 等价。
    """
    if not isinstance(op_id, str) or not re.fullmatch(r"op_[0-9a-f]{32}", op_id):
        return {"ok": False, "error": "invalid_operation_id", "message": "操作号格式不正确。"}
    try:
        cfg = json.loads((HERE / "profiles.json").read_text(encoding="utf-8"))
        db_path = Path(cfg.get("state_file") or "operations.sqlite3").expanduser()
        if not db_path.is_absolute():
            db_path = HERE / db_path
    except Exception:
        return {"ok": False, "error": "config_error", "message": "读取本地流水配置失败。"}
    if not db_path.exists():
        return {"ok": False, "error": "journal_missing", "message": "未找到本地操作流水。"}
    db = sqlite3.connect(str(db_path), timeout=10)
    try:
        db.execute("PRAGMA busy_timeout=5000")
        row = db.execute("SELECT status FROM operations WHERE id=? AND profile=?", (op_id, PROFILE)).fetchone()
        if not row:
            return {"ok": False, "error": "not_found", "message": "没有找到该操作记录。"}
        prev = row[0]
        if prev not in ACTIVE_OP_STATUSES:
            return {"ok": False, "error": "not_blocking", "status": prev,
                    "message": "该操作不在阻塞状态，无需解除。"}
        db.execute("UPDATE operations SET status=?, details=? WHERE id=? AND status=?",
                   ("checked", json.dumps({"operator_reported_vehicle_checked": True}), op_id, prev))
        db.commit()
        return {"ok": True, "operation_id": op_id, "previous_status": prev, "status": "checked"}
    except Exception:
        return {"ok": False, "error": "resolve_failed", "message": "更新本地流水失败，请稍后重试。"}
    finally:
        db.close()


_CHARGE_TEXT = {0: "未充电", 1: "充电中", 2: "充电完成", 3: "未连接", 4: "充电故障"}


def _to_float(value):
    """把云端数值/数字字符串解析为 float；布尔与非数值返回 None。"""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            f = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
    elif isinstance(value, str):
        s = value.strip()
        if not s or s.lower() in ("none", "null"):
            return None
        try:
            f = float(s)
        except ValueError:
            return None
    else:
        return None
    return f if math.isfinite(f) else None


def _fmt_num(value, max_dec=2):
    """云端数值格式化为简洁字符串；None/空/NaN → None（前端显示为 —）。"""
    if value is None:
        return None
    if isinstance(value, bool):
        return "是" if value else "否"
    f = _to_float(value)
    if f is None:
        if isinstance(value, (int, float)):
            return None
        s = str(value).strip()
        return None if (not s or s.lower() in ("none", "null")) else s
    if f == int(f):
        return str(int(f))
    return f"{round(f, max_dec):.{max_dec}f}".rstrip("0").rstrip(".")


def _open_close(value):
    """车门/车窗/舱盖状态：0=关闭，1=打开，其余=未知/不支持。"""
    if value is False:
        return "关闭", "ok"
    if value is True:
        return "打开", "warn"
    if value in (0, "0"):
        return "关闭", "ok"
    if value in (1, "1"):
        return "打开", "warn"
    return "未知/不支持", "muted"


def stsp_state_details(raw, summary=None):
    """把 STSP 车况整理为页面分组。保守原则：只翻译有把握的枚举，其余展示云端原值。"""
    summary = summary or {}

    def it(label, value, unit="", tone="", field=""):
        return {"label": label, "value": value, "unit": unit, "tone": tone, "field": field}

    def num(key, label, unit="", dec=2, tone=""):
        v = raw.get(key)
        s = _fmt_num(v, dec)
        if s is None:
            return it(label, None, unit, "muted", key)
        if tone == "" and _to_float(v) == -1.0:
            tone = "muted"  # -1 常见为云端"无效/未知"占位
        return it(label, s, unit, tone, key)

    def door(key, label):
        txt, tone = _open_close(raw.get(key))
        return it(label, txt, "", tone, key)

    lock_state = summary.get("door_lock")
    lock_txt = {"locked": "已上锁", "unlocked": "已解锁"}.get(lock_state, "未知")
    lock_tone = {"locked": "ok", "unlocked": "warn"}.get(lock_state, "muted")

    cs = raw.get("chargeStatus")
    cs_num = _to_float(cs)
    cs_txt = _CHARGE_TEXT.get(int(cs_num)) if cs_num is not None else None

    return [
        {"title": "动力电池与能耗", "icon": "🔋", "items": [
            num("electricitySurplus", "动力电池电量 SOC", "%"),
            num("drivMileage", "续航里程", "km"),
            num("batteryHealthIndex", "电池健康指数"),
            num("batteryCapacity", "电池容量读数"),
            num("fuelLevel", "剩余油量", "%"),
            num("batteryVoltage", "蓄电池电压", "V"),
            it("充电状态", cs_txt if cs_txt is not None else _fmt_num(cs),
               "", "" if cs_txt is not None else "muted", "chargeStatus"),
            num("subChargeStatus", "副充电状态"),
            num("powerCons", "平均电耗", "kWh/100km"),
            num("avgFuelConsumption", "平均油耗", "L/100km"),
            num("mileage", "总里程", "km"),
        ]},
        {"title": "温度与空调", "icon": "🌡️", "items": [
            num("externalTemperatureRaw", "车外温度", "℃", 1),
            num("internalTemperatureRaw", "车内温度", "℃", 1),
            num("mainAcTemperature", "主驾设定温度", "℃", 1),
            num("viceAcTemperature", "副驾设定温度", "℃", 1),
            num("airCondSwitch", "空调开关"),
            num("airConditionFront", "前排空调"),
            num("airConditionRear", "后排空调"),
            num("windLevel", "风量档位"),
            num("airCondModel", "空调模式"),
            num("repidCooling", "一键降温"),
            num("repidHeating", "一键加热"),
            num("anionPurify", "空气净化"),
            num("greenCaBinAuto", "自动绿色座舱"),
            num("airQualityIndex", "空气质量指数"),
            num("airQualityLevel", "空气质量等级"),
        ]},
        {"title": "车门、车窗与舱盖", "icon": "🚪", "items": [
            door("lfbfDoor", "左前门"),
            door("rhbfDoor", "右前门"),
            door("lrbfDoor", "左后门"),
            door("rrbfDoor", "右后门"),
            door("trunkDoor", "后备箱"),
            door("engineHood", "引擎盖"),
            door("scuttle", "天窗"),
            door("lfbfWind", "左前车窗"),
            door("rhbfWind", "右前车窗"),
            door("lfatWind", "左后车窗"),
            door("rhatWind", "右后车窗"),
        ]},
        {"title": "锁止与行驶", "icon": "🛡️", "items": [
            it("中控门锁", lock_txt, "", lock_tone, "doorLock"),
            num("handBreak", "手刹"),
            num("gearPosition", "挡位"),
            num("vehicleSpeed", "车速", "km/h"),
            num("avgSpeed", "平均车速", "km/h"),
            num("engineSpeedNow", "发动机转速"),
            num("vehStatus", "车辆状态"),
            num("vehType", "车辆类型"),
            num("alarmMode", "报警模式"),
            num("wiperStatus", "雨刷状态"),
        ]},
        {"title": "灯光", "icon": "💡", "items": [
            num("headLight", "近光灯"),
            num("highBeamLight", "远光灯"),
            num("parkingLight", "示廓灯"),
            num("floorLight", "脚部照明"),
            num("atmosphereLight", "氛围灯"),
            num("lightShowModel", "灯光秀模式"),
        ]},
    ]


def stsp_metrics(raw):
    """顶部核心卡片的关键指标：值已格式化为字符串，None 表示未知（前端显示 —）。

    -1 在 STSP 里通常是"无效/不支持"占位，按未知处理，避免把 -1 当成真实读数。
    """
    def m(key, dec=2):
        f = _to_float(raw.get(key))
        if f is None or f == -1.0:
            return None
        return _fmt_num(f, dec)

    cs = _to_float(raw.get("chargeStatus"))
    code = int(cs) if cs is not None and int(cs) in _CHARGE_TEXT else None
    return {
        "fuel": m("fuelLevel"),
        "avg_fuel": m("avgFuelConsumption"),
        "avg_power": m("powerCons"),
        "mileage": m("mileage"),
        "charge": _CHARGE_TEXT.get(code) if code is not None else m("chargeStatus"),
        "charge_code": code,
        "temp_in": m("internalTemperatureRaw", 1),
        "temp_out": m("externalTemperatureRaw", 1),
    }


def brief_state(a):
    """脱敏车况，不含 VIN 全文/凭证；位置经 allow_location 显式开启后单独返回。"""
    st = a.call_tool("get_vehicle_state", {"profile": PROFILE, "vehicle_id": VEHICLE_ID, "include_raw": True})
    if not st.get("ok"):
        return st
    data = st["data"]
    summary = data.get("summary") or {}
    health = data.get("health") or {}
    raw = data.get("raw") or {}
    # STSP 原状态无 time 字段，用 uploadTime(ms) 兜底，供车况上报时间与定位时间显示
    if not summary.get("data_time") and isinstance(raw.get("uploadTime"), (int, float)):
        summary["data_time"] = int(raw["uploadTime"])
    tyres = []
    for i, t in enumerate(health.get("tyres") or []):
        tyres.append({
            "pos": ("左前", "右前", "左后", "右后")[i] if i < 4 else f"轮{i+1}",
            "kpa": t.get("pressure_kpa"),
            "status": t.get("status"),
            "warning": t.get("warning"),
        })
    # 定位数据：显式开启 allow_location 后才返回，失败不影响车况展示
    location = None
    try:
        loc = a.call_tool("get_vehicle_location", {"profile": PROFILE, "vehicle_id": VEHICLE_ID})
        if loc.get("ok"):
            d = loc.get("data") or {}
            location = {
                "latitude": d.get("latitude"),
                "longitude": d.get("longitude"),
                "data_time": d.get("data_time") or summary.get("data_time"),
                "source": "stsp-state",
            }
    except Exception:
        location = None
    raw_public = {k: v for k, v in raw.items() if k not in ("vin", "journeys")}
    details = stsp_state_details(raw, summary) if data.get("protocol") == "stsp" else []
    return {
        "ok": True,
        "protocol": data.get("protocol"),
        "summary": summary,
        "metrics": stsp_metrics(raw),
        "tyres": tyres,
        "location": location,
        "tyre_warning": health.get("tyre_warning"),
        "low_voltage_battery": health.get("low_voltage_battery"),
        "details": details,
        "raw": raw_public,
    }


# 车况自动刷新：前端 4 秒轮询，服务端 10 秒节流缓存，避免高频请求压垮云端接口
_STATE_CACHE = {"ts": 0.0, "data": None}
_STATE_BUSY = threading.Lock()
_STATE_TTL = 10


def cached_state(a, force=False):
    """带节流缓存的车况；失败时回退上次成功结果。force=True 强制拉云端。"""
    now = time.time()
    cache = _STATE_CACHE
    if not force and cache["data"] is not None and (now - cache["ts"]) < _STATE_TTL:
        return cache["data"]
    if not _STATE_BUSY.acquire(blocking=force):
        return cache["data"] if cache["data"] is not None else brief_state(a)
    try:
        st = brief_state(a)
        if st.get("ok"):
            cache["data"] = st
            cache["ts"] = time.time()
            return st
        return cache["data"] if cache["data"] is not None else st
    finally:
        _STATE_BUSY.release()


def journal_db_path():
    """本地操作流水 SQLite 路径（profiles.json 的 state_file）。"""
    try:
        cfg = json.loads((HERE / "profiles.json").read_text(encoding="utf-8"))
        p = Path(cfg.get("state_file") or "operations.sqlite3").expanduser()
        if not p.is_absolute():
            p = HERE / p
        return p
    except Exception:
        return HERE / "operations.sqlite3"


def journal_created_map():
    """从本地流水库读取 operation_id -> created(unix 秒)。

    SDK 的 operation_view 不返回 created 字段，这里直接从 sqlite 补齐，
    用于回执列表显示操作时间。
    """
    db_path = journal_db_path()
    if not db_path.exists():
        return {}
    try:
        db = sqlite3.connect(str(db_path), timeout=3)
        try:
            rows = db.execute("SELECT id, created FROM operations").fetchall()
        finally:
            db.close()
        return {r[0]: r[1] for r in rows}
    except Exception:
        return {}


_ACTION_LABEL_CACHE = None


def action_label(action):
    """action -> 中文动作名，供操作与回执列表展示（未知动作原样返回 code）。"""
    global _ACTION_LABEL_CACHE
    if _ACTION_LABEL_CACHE is None:
        m = {}
        try:
            for k, v in (control_catalog() or {}).items():
                if isinstance(v, dict) and v.get("label"):
                    m[k] = v["label"]
        except Exception:
            pass
        for items in (EXECUTABLE.get("groups") or {}).values():
            for it in items:
                if it.get("label"):
                    m[it["action"]] = it["label"]
        for name, label in STSP_LABELS.items():
            m.setdefault("stsp:" + name, label)
        m.update({"lock": "锁车", "unlock": "解锁"})
        _ACTION_LABEL_CACHE = m
    return _ACTION_LABEL_CACHE.get(action) or action


def brief_operations(a):
    ops = a.call_tool("list_operations", {"profile": PROFILE})
    if not ops.get("ok"):
        return ops
    created_map = journal_created_map()
    rows = []
    for op in (ops.get("data") or {}).get("operations", []):
        created = op.get("created")
        if created is None:
            created = created_map.get(op.get("operation_id"))
        rows.append({
            "operation_id": op["operation_id"],
            "action": op["action"],
            "label": action_label(op["action"]),
            "status": op["status"],
            "details": op.get("details") or {},
            "created": created,
        })
    return {"ok": True, "operations": rows}


# 实测验证过的动作（accepted + CMD_SUCCEED）
VERIFIED = {"find_car", "lock", "unlock"}
# 协议有映射但实车曾返回 failed 的动作，单独标注、谨慎下发
FAILED_LIVE = {"steering_wheel_control", "sentinel_mode"}
# 常见 STSP 扩展功能中文名
STSP_LABELS = {
    "rapid_cool": "一键降温", "rapid_heat": "一键加热", "air_clean": "空调清洁",
    "high_temperature_sterilize": "高温杀菌", "green_cabin": "绿色座舱",
    "pet_mode": "宠物模式", "sentinel_mode": "哨兵模式", "defense_mode": "防御模式",
    "camping_mode": "露营模式", "vehicle_power": "整车电源", "phev_power": "混动电源",
    "air_purifier": "空气净化器", "charging_flap": "充电口盖", "charging_port_lock": "充电枪锁",
    "nap_mode": "小憩模式", "battery_preheat": "电池预热", "charge_limit": "充电上限",
    "charge_schedule": "预约充电", "travel_schedule": "预约出行", "welcome_light": "迎宾灯",
    "low_beam": "近光灯", "vehicle_inspection": "车辆检测", "cab_overheat": "座舱过热保护",
    "remote_start": "远程启动", "power_doors": "四门独立控制", "scene_control": "场景联动",
}
# 目录动作的开/关成对预设：(显示后缀, 参数, 类别 on/off/other/single)
# 参数方向依据 docs/stsp.md、docs/stsp-features.md 与 python/src/chery_vehicle_sdk/stsp.py
CATALOG_PRESETS = {
    "air": [
        ("开启 24℃", {"airType": "0", "airControlType": "1", "temperature": "24"}, "on"),
        ("关闭", {"airType": "0", "airControlType": "0"}, "off"),
    ],
    "window": [
        ("四窗全开", {"controlType": "1"}, "on"),
        ("全部关闭", {"controlType": "0"}, "off"),
        ("通风", {"controlType": "2"}, "other"),
    ],
    "sunroof": [
        ("整窗模式0", {"skylightType": "0", "controlType": "0"}, "other"),
        ("整窗模式1", {"skylightType": "0", "controlType": "1"}, "other"),
        ("通风(模式2)", {"skylightType": "0", "controlType": "2"}, "other"),
    ],
    "charge_start_stop_control": [
        ("开始充电", {"controlType": "1"}, "on"),
        ("停止充电", {"controlType": "0"}, "off"),
    ],
    "steering_wheel_control": [
        ("开启加热", {"controlType": "1"}, "on"),
        ("关闭加热", {"controlType": "0"}, "off"),
    ],
    "engine": [
        ("启动", {"controlType": "1"}, "on"),
        ("熄火", {"controlType": "0"}, "off"),
    ],
    "tailgate": [
        ("打开", {"controlType": "1"}, "on"),
        ("关闭", {"controlType": "0"}, "off"),
    ],
    "voltage": [
        ("高压上电", {"controlType": "1"}, "on"),
        ("高压断电", {"controlType": "0"}, "off"),
    ],
    "seat": [
        ("主驾加热1档", {"mSeatHeating": "1"}, "on"),
        ("加热全关", {"mSeatHeating": "0", "pSeatHeating": "0", "blSeatHeating": "0",
                    "bmSeatHeating": "0", "brSeatHeating": "0"}, "off"),
    ],
    "find_car": [("鸣笛闪灯", {"controlType": 1}, "single")],
    "lock": [("上锁", {}, "single")],
    "unlock": [("解锁", {}, "single")],
    "back_lock_control": [("释放后门锁", {}, "single")],
    "vehicle_start_control": [("上电启动", {}, "single")],
    "vehicle_temp_start": [("临时启动", {}, "single")],
}


def _sample_params(case):
    """按 manifest 的 required 字段推导一组合法默认参数，并用 SDK 校验。"""
    out = {}
    for key in case.get("required", []):
        f = case["fields"][key]
        if "enum" in f:
            out[key] = f["enum"][-1] if f["enum"] else 0
        elif f["type"] == "integer":
            out[key] = max(f.get("min", 0), 1)
        elif f["type"] == "string" and "pattern" in f:
            out[key] = "24"
        elif f["type"] == "cycle":
            out[key] = "1"
        elif f["type"] == "scene_requests":
            out[key] = "[{\"type\":1,\"value\":1}]"
        elif f["type"] == "scene_changes":
            out[key] = "[{\"serialNo\":1,\"changeStatus\":1}]"
        else:
            out[key] = ""
    return out


def _stsp_presets(name, cases):
    """为 STSP 扩展功能生成开/关成对预设，逐个用 stsp_feature_command 校验。"""
    out = []
    # 座舱过热保护：switch_state 开关
    if name == "cab_overheat":
        for suffix, val, kind in (("开启 24℃", 1, "on"), ("关闭", 0, "off")):
            cand = {"switch_state": val}
            if val == 1:
                cand["temperature"] = "24"
            try:
                stsp_feature_command(name, cand)
                out.append((suffix, cand, kind))
            except Exception:
                pass
        return out
    # 迎宾灯：enabled=0 关闭，enabled=1 + mode 开启
    if name == "welcome_light":
        for suffix, cand, kind in (("关闭", {"enabled": 0}, "off"),
                                   ("开启 模式1", {"enabled": 1, "mode": 1}, "on"),
                                   ("开启 模式2", {"enabled": 1, "mode": 2}, "other")):
            try:
                stsp_feature_command(name, cand)
                out.append((suffix, cand, kind))
            except Exception:
                pass
        return out
    # 带 enabled 整数开关的功能：1=开启、0=关闭
    if cases and set(cases[0].get("fields", {})) == {"enabled"} and \
            cases[0]["fields"]["enabled"].get("type") == "integer":
        for suffix, val, kind in (("开启", 1, "on"), ("关闭", 0, "off")):
            cand = {"enabled": val}
            try:
                stsp_feature_command(name, cand)
                out.append((suffix, cand, kind))
            except Exception:
                pass
        if out:
            return out
    # 充电上限：给一个合理默认值并附关闭(0%)预设不适用，仅配置执行
    if name == "charge_limit":
        for suffix, cand, kind in (("设为 80%", {"soc": 80}, "other"),
                                   ("设为 100%", {"soc": 100}, "other")):
            try:
                stsp_feature_command(name, cand)
                out.append((suffix, cand, kind))
            except Exception:
                pass
        return out
    # 其余（预约/场景/无参触发等）：按 manifest 推导一组合法参数
    for case in cases:
        cand = _sample_params(case)
        try:
            stsp_feature_command(name, cand)
            out.append(("执行", cand, "single"))
            break
        except Exception:
            continue
    return out


def executable_catalog():
    """仅返回 SDK 能真正构造命令的可执行动作，并为双向动作配开/关预设。"""
    labels = {k: v.get("label", k) for k, v in control_catalog().items()}
    labels["unlock"] = "中控锁解锁"
    features = stsp_feature_catalog()["features"]

    groups = {"verified": [], "mapped": [], "risky": [], "stsp": []}
    allowed = set()

    # 1) 目录动作：用 stsp.command 实际校验每个预设能否构造命令
    for action, raw_presets in sorted(CATALOG_PRESETS.items()):
        presets = []
        for suffix, params, kind in raw_presets:
            try:
                stsp.command(action, dict(params))
            except Exception:
                continue
            presets.append({"label": suffix, "params": params, "kind": kind})
        if not presets:
            continue
        allowed.add(action)
        item = {"action": action, "label": labels.get(action, action), "presets": presets}
        if action in FAILED_LIVE:
            item["note"] = "实测曾返回失败，谨慎下发"
            groups["risky"].append(item)
        elif action in VERIFIED:
            item["note"] = "已实车验证成功"
            groups["verified"].append(item)
        else:
            groups["mapped"].append(item)

    # 2) STSP 扩展功能：开/关预设 + stsp_feature_command 校验
    for name, cases in sorted(features.items()):
        action = "stsp:" + name
        raw = _stsp_presets(name, cases)
        presets = [{"label": s, "params": p, "kind": k} for s, p, k in raw]
        if not presets:
            continue
        allowed.add(action)
        item = {"action": action, "label": STSP_LABELS.get(name, name), "presets": presets}
        if action in FAILED_LIVE or name in FAILED_LIVE:
            item["note"] = "实测曾返回失败，谨慎下发"
            groups["risky"].append(item)
        else:
            groups["stsp"].append(item)

    excluded = len(labels) - len([a for a in allowed if not a.startswith("stsp:")])
    return {"groups": groups, "allowed": sorted(allowed), "excluded_catalog_count": max(0, excluded)}


EXECUTABLE = executable_catalog()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # 只记一行不敏感的访问时间/路径，不记任何 body/token
        sys.stderr.write("[%s] %s %s\n" % (time.strftime("%H:%M:%S"), self.command, self.path.split("?")[0]))

    def _check(self):
        host = self.headers.get("Host", "")
        if not (host.startswith("127.0.0.1:") or host.startswith("localhost:")):
            return False
        if self.headers.get("X-Bridge-Token") != BRIDGE_TOKEN:
            return False
        return True

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _html(self):
        if not HTML_FILE.exists():
            self.send_error(500, "dashboard.html missing")
            return
        raw = HTML_FILE.read_text(encoding="utf-8")
        raw = raw.replace("__BRIDGE_TOKEN__", BRIDGE_TOKEN)
        body = raw.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _body_json(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        if n <= 0 or n > 65536:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in STATIC_ASSETS:
            rel, ctype = STATIC_ASSETS[path]
            asset = HERE / rel
            if not asset.is_file():
                self.send_error(404)
                return
            body = asset.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("/", "/index.html"):
            # 页面本身也需要同源校验：只允许本机 Host
            host = self.headers.get("Host", "")
            if not (host.startswith("127.0.0.1:") or host.startswith("localhost:")):
                self.send_error(403)
                return
            self._html()
            return
        if not self._check():
            self._json({"ok": False, "error": "forbidden"}, 403)
            return
        a = get_adapter()
        qs = self.path.split("?", 1)[1] if "?" in self.path else ""
        force = "force=1" in qs
        if path == "/api/overview":
            refresh_pending(a)
            self._json({"state": cached_state(a, force=force), "operations": brief_operations(a)})
        elif path == "/api/state":
            # 车况自动刷新：服务端 10 秒节流缓存，前端 4 秒轮询，数据无变化不重绘
            self._json(cached_state(a, force=force))
        elif path == "/api/operations":
            # 轻量接口：只读本地操作流水 + 节流推进挂起回执，不拉云端车况，供前端高频自动刷新
            refresh_pending(a)
            self._json(brief_operations(a))
        elif path == "/api/catalog":
            cat = a.call_tool("get_control_catalog", {"profile": PROFILE, "vehicle_id": VEHICLE_ID})
            cat["executable"] = EXECUTABLE
            self._json(cat)
        else:
            self._json({"ok": False, "error": "not_found"}, 404)

    def do_POST(self):
        if not self._check():
            self._json({"ok": False, "error": "forbidden"}, 403)
            return
        path = self.path.split("?")[0]
        data = self._body_json()
        a = get_adapter()
        if path == "/api/control":
            if data.get("confirm") is not True:
                self._json({"ok": False, "error": "confirm_required", "message": "必须二次确认后才下发车控。"}, 400)
                return
            action = data.get("action")
            params = data.get("parameters") or {}
            if not isinstance(action, str) or not isinstance(params, dict):
                self._json({"ok": False, "error": "invalid_parameters"}, 400)
                return
            if action not in EXECUTABLE["allowed"]:
                self._json({"ok": False, "error": "unsupported_action",
                            "message": "该动作无协议命令映射，已过滤，不予下发。"}, 400)
                return
            refresh_pending(a)
            req_id = "web_" + secrets.token_hex(8)
            r = a.call_tool("control_vehicle", {
                "profile": PROFILE,
                "vehicle_id": VEHICLE_ID,
                "action": action,
                "parameters": params,
                "request_id": req_id,
            })
            op = (r.get("data") or {}).get("operation_id") if r.get("ok") else None
            receipt = None
            if op:
                receipt = a.call_tool("get_operation", {"profile": PROFILE, "operation_id": op})
            self._json({"control": r, "receipt": receipt})
        elif path == "/api/receipt":
            op_id = data.get("operation_id")
            if not op_id:
                self._json({"ok": False, "error": "invalid_parameters"}, 400)
                return
            self._json(a.call_tool("get_operation", {"profile": PROFILE, "operation_id": op_id}))
        elif path == "/api/resolve":
            if data.get("confirm") is not True or data.get("vehicle_checked") is not True:
                self._json({"ok": False, "error": "confirm_required",
                            "message": "请先核实车辆状态，确认后再解除阻塞。"}, 400)
                return
            res = resolve_operation(data.get("operation_id"))
            self._json(res, 200 if res.get("ok") else 400)
        else:
            self._json({"ok": False, "error": "not_found"}, 404)


def main():
    import webbrowser
    load_secrets()
    if not VEHICLE_ID:
        print("缺少 JETOUR_VEHICLE_ID：请在 local/.env.local 或环境变量设置车辆 vehicle_id。", flush=True)
        return
    try:
        get_adapter()  # 预热，启动即确认会话可用
        srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        print(f"服务已在 http://127.0.0.1:{PORT} 运行，直接打开浏览器。", flush=True)
        webbrowser.open(f"http://127.0.0.1:{PORT}")
        return
    print(f"Jetour T1 local web bridge listening on http://127.0.0.1:{PORT}", flush=True)
    if "--open" in sys.argv:
        threading.Timer(1.2, lambda: webbrowser.open(f"http://127.0.0.1:{PORT}")).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
