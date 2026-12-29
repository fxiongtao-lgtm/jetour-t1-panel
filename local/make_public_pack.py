#!/usr/bin/env python3
"""打「公网部署包」：只挑公网版需要的文件，输出 ../jetour-public-pack.zip。

包含凭据（加密会话、加密口令、车控 PIN），压缩包请妥善保管、传完即删。
"""
import hashlib
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT.parent / "jetour-public-pack.zip"
TOP = "jetour-public"

LOCAL_KEEP = [
    "public_server.py", "web_server.py", "dashboard.html", "login.html",
    "refresh_control_token.py", "profiles.json", "jetour.session.enc",
    ".mcp_passphrase", "operations.sqlite3", "requirements_public.txt",
    "start_public.cmd", "DEPLOY_PUBLIC.md",
]


def read_pin():
    cfg = Path.home() / ".workbuddy" / "mcp.json"
    try:
        env = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]["jetour-t1"]["env"]
        return env.get("JETOUR_CONTROL_PIN", "")
    except Exception:
        return ""


def add_tree(zf, src_dir, arc_prefix):
    n = 0
    for p in sorted(src_dir.rglob("*")):
        if p.is_dir():
            continue
        if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo"):
            continue
        zf.write(p, f"{arc_prefix}/{p.relative_to(src_dir).as_posix()}")
        n += 1
    return n


def main():
    missing = [f for f in LOCAL_KEEP if not (HERE / f).exists()]
    if missing:
        raise SystemExit(f"缺少文件: {missing}")
    if OUT.exists():
        OUT.unlink()

    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        n_sdk = add_tree(zf, ROOT / "python" / "src" / "chery_vehicle_sdk", f"{TOP}/python/src/chery_vehicle_sdk")
        n_mcp = add_tree(zf, ROOT / "mcp" / "src" / "chery_vehicle_mcp", f"{TOP}/mcp/src/chery_vehicle_mcp")
        for f in LOCAL_KEEP:
            arc = f"{TOP}/local/" + ("requirements.txt" if f == "requirements_public.txt" else f)
            zf.write(HERE / f, arc)
        pin = read_pin()
        if pin:
            zf.writestr(f"{TOP}/local/control_pin.txt", pin)
        else:
            print("WARN: 未从 mcp.json 读取到 JETOUR_CONTROL_PIN，包内不含 control_pin.txt")

    digest = hashlib.sha256(OUT.read_bytes()).hexdigest()[:16]
    size_kb = OUT.stat().st_size / 1024
    print(f"pack ok: {OUT} ({size_kb:.1f} KB) sha256[:16]={digest}")
    print(f"contents: sdk={n_sdk} mcp={n_mcp} local={len(LOCAL_KEEP)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
