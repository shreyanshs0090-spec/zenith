"""Generates assets/zenith.ico - a simple shield glyph used for the tray
icon and the built exe's icon, so we don't need to ship a binary asset."""
from pathlib import Path
from PIL import Image, ImageDraw

BASE_DIR = Path(__file__).resolve().parent.parent
OUT_PATH = BASE_DIR / "assets" / "zenith.ico"


def make_shield(size):
    scale = size / 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    outer = [(32, 3), (59, 14), (59, 33), (32, 61), (5, 33), (5, 14)]
    inner = [(32, 15), (49, 21), (32, 47), (15, 21)]
    outer = [(x * scale, y * scale) for x, y in outer]
    inner = [(x * scale, y * scale) for x, y in inner]
    d.polygon(outer, fill=(18, 74, 128, 255), outline=(219, 227, 240, 255))
    d.polygon(inner, fill=(77, 163, 255, 255))
    return img


def main():
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    sizes = [16, 24, 32, 48, 64, 128, 256]
    base = make_shield(256)
    images = [base.resize((s, s), Image.LANCZOS) for s in sizes]
    base.save(OUT_PATH, format="ICO", sizes=[(s, s) for s in sizes])
    print(f"wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
