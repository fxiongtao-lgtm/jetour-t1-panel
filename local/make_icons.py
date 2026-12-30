"""生成车控面板的 PWA / iOS 主屏幕图标（纯离线，依赖 Pillow）。

用法：python local/make_icons.py
产物：local/icons/icon-192.png、icon-512.png、apple-touch-icon.png
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent / "icons"
OUT.mkdir(parents=True, exist_ok=True)

TOP = (13, 22, 38)        # #0d1626 深蓝黑（与页面主题一致）
MID = (16, 46, 76)        # #102e4c
BOTTOM = (12, 32, 54)     # #0c2036
ACCENT = (46, 230, 168)   # #2ee6a8 电光绿


def _font(size):
    for name in ("segoeuib.ttf", "arialbd.ttf", "msyhbd.ttc"):
        p = Path("C:/Windows/Fonts") / name
        if p.exists():
            try:
                return ImageFont.truetype(str(p), size)
            except Exception:
                pass
    return ImageFont.load_default()


def _gradient(size, top, mid, bottom):
    img = Image.new("RGB", (size, size), top)
    px = img.load()
    for y in range(size):
        t = y / max(1, size - 1)
        if t < 0.45:
            u = t / 0.45
            c = tuple(int(top[i] + (mid[i] - top[i]) * u) for i in range(3))
        else:
            u = (t - 0.45) / 0.55
            c = tuple(int(mid[i] + (bottom[i] - mid[i]) * u) for i in range(3))
        for x in range(size):
            px[x, y] = c
    return img


def build(size):
    img = _gradient(size, TOP, MID, BOTTOM)
    d = ImageDraw.Draw(img)

    # 细微内描边（RGBA 叠加合成，避免低透明度被当成实色）
    pad = max(1, int(size * 0.012))
    ov = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    od = ImageDraw.Draw(ov)
    od.rounded_rectangle((pad, pad, size - 1 - pad, size - 1 - pad),
                         radius=int(size * 0.20), outline=(255, 255, 255, 34),
                         width=max(1, int(size * 0.008)))
    img = Image.alpha_composite(img.convert("RGBA"), ov).convert("RGB")
    d = ImageDraw.Draw(img)

    # 主体文字 T1
    font = _font(int(size * 0.50))
    text = "T1"
    box = d.textbbox((0, 0), text, font=font)
    tw, th = box[2] - box[0], box[3] - box[1]
    d.text(((size - tw) / 2 - box[0], (size - th) / 2 - box[1] - size * 0.04),
           text, font=font, fill=(255, 255, 255))

    # 下方绿色状态条（比圆点更稳，不会压到文字）
    bar_w, bar_h = size * 0.30, size * 0.035
    bx0 = (size - bar_w) / 2
    by0 = size * 0.735
    d.rounded_rectangle((bx0, by0, bx0 + bar_w, by0 + bar_h),
                        radius=bar_h / 2, fill=ACCENT)
    return img


def main():
    for name, size in (
        ("icon-512.png", 512),
        ("icon-192.png", 192),
        ("apple-touch-icon.png", 180),
    ):
        p = OUT / name
        build(size).save(p, "PNG", optimize=True)
        print("wrote", p.relative_to(OUT.parent.parent), p.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
