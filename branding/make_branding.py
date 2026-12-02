"""Builds the Hexume logo files from one drawing:  .venv\\Scripts\\python.exe branding\\make_branding.py

branding/                      SVGs (icon, small, flat, wordmark), the GitHub preview image
dfir_processor/gui/assets/     window / sidebar PNGs
packaging/hexume.ico           icon of hexume.exe
../hexume-imager/               the same for Hexume Imager, when its checkout is there

Every corner of the cube lies on a 32-unit grid in a 512 box (16 x 16), so edges are sharp at 16, 32, 48, 64 ... px.
Sizes up to 32 px use the "small" drawing: lighter outer faces, so the cube shows on dark backgrounds.
"""
import os
import struct
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt  # noqa: E402
from PySide6.QtGui import QColor, QFont, QGuiApplication, QImage, QPainter, QPainterPath  # noqa: E402
from PySide6.QtSvg import QSvgRenderer  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT, ASSETS = ROOT / "branding", ROOT / "dfir_processor" / "gui" / "assets"
ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)

LARGE = dict(top=("#243C63", "#2A4672"), side=("#172A49", "#13233E"), front=("#3C8FDB", "#28609F", "#1B3459"))
SMALL = dict(top=("#4A6EA8", "#5076B2"), side=("#2C4C80", "#284676"), front=("#3C8FDB", "#2C66A8", "#264C82"))


def stops(*pairs):
    return "".join(f'<stop offset="{o}" stop-color="{c}"/>' for o, c in pairs)


def mark(p) -> str:
    """Defs and shapes of the cube; the recess is the only light source."""
    u = 'gradientUnits="userSpaceOnUse"'
    return f"""<defs>
    <linearGradient id="top" x1="0" y1="32" x2="0" y2="160" {u}>{stops((0, p['top'][0]), (1, p['top'][1]))}</linearGradient>
    <linearGradient id="side" x1="352" y1="0" x2="480" y2="0" {u}>{stops((0, p['side'][0]), (1, p['side'][1]))}</linearGradient>
    <radialGradient id="front" cx="192" cy="320" r="226" {u}>{stops((0.40, p['front'][0]), (0.62, p['front'][1]), (1, p['front'][2]))}</radialGradient>
    <radialGradient id="back" cx="224" cy="288" r="110" {u}>{stops((0, '#FFFFFF'), (0.45, '#D9F8FF'), (1, '#8FE4FF'))}</radialGradient>
    <linearGradient id="wall" x1="160" y1="0" x2="96" y2="0" {u}>{stops((0, '#7FDDFF'), (1, '#2F9BEF'))}</linearGradient>
    <linearGradient id="floor" x1="0" y1="352" x2="0" y2="416" {u}>{stops((0, '#A5EBFF'), (1, '#45B4F8'))}</linearGradient>
  </defs>
  <path d="M342 150 L450 42 L480 32 V352 L352 480 L342 470 Z" fill="url(#side)"/>
  <path d="M32 160 L160 32 H480 L352 160 L342 170 H42 Z" fill="url(#top)"/>
  <path d="M32 160 H352 V480 H32 Z" fill="url(#front)"/>
  <path d="M96 224 H288 V416 H96 Z" fill="url(#back)"/>
  <path d="M96 224 H160 V352 L96 416 Z" fill="url(#wall)"/>
  <path d="M96 416 L160 352 H288 V416 Z" fill="url(#floor)"/>"""


FLAT = """<path d="M342 150 L450 42 L480 32 V352 L352 480 L342 470 Z" fill="#14294A"/>
  <path d="M32 160 L160 32 H480 L352 160 L342 170 H42 Z" fill="#365E9C"/>
  <path d="M32 160 H352 V480 H32 Z" fill="#234479"/>
  <path d="M96 224 H288 V416 H96 Z" fill="#E4FAFF"/>
  <path d="M96 224 H160 V352 L96 416 Z" fill="#4DB8F6"/>
  <path d="M96 416 L160 352 H288 V416 Z" fill="#9CE6FF"/>"""

# Hexume Imager: the same cube and light in green; a round opening, like a disk.
IM_LARGE = dict(top=("#1F4A4C", "#245659"), side=("#143638", "#102D30"), front=("#2FB890", "#217C6C", "#174245"))
IM_SMALL = dict(top=("#3E8783", "#44928D"), side=("#235F5E", "#1F5656"), front=("#2FB890", "#248A75", "#1F6560"))


def imager_mark(p) -> str:
    u = 'gradientUnits="userSpaceOnUse"'
    return f"""<defs>
    <linearGradient id="top" x1="0" y1="32" x2="0" y2="160" {u}>{stops((0, p['top'][0]), (1, p['top'][1]))}</linearGradient>
    <linearGradient id="side" x1="352" y1="0" x2="480" y2="0" {u}>{stops((0, p['side'][0]), (1, p['side'][1]))}</linearGradient>
    <radialGradient id="front" cx="192" cy="320" r="226" {u}>{stops((0.40, p['front'][0]), (0.62, p['front'][1]), (1, p['front'][2]))}</radialGradient>
    <radialGradient id="back" cx="232" cy="280" r="104" {u}>{stops((0, '#FFFFFF'), (0.45, '#DDFFF1'), (1, '#8FF3CF'))}</radialGradient>
    <linearGradient id="wall" x1="240" y1="272" x2="130" y2="382" {u}>{stops((0, '#86F0C8'), (1, '#1FA883'))}</linearGradient>
  </defs>
  <path d="M342 150 L450 42 L480 32 V352 L352 480 L342 470 Z" fill="url(#side)"/>
  <path d="M32 160 L160 32 H480 L352 160 L342 170 H42 Z" fill="url(#top)"/>
  <path d="M32 160 H352 V480 H32 Z" fill="url(#front)"/>
  <circle cx="192" cy="320" r="96" fill="url(#wall)"/>
  <path d="M164.1 228.1 A96 96 0 0 1 283.9 347.9 A96 96 0 0 1 164.1 228.1 Z" fill="url(#back)"/>"""


def svg(title, body, w=512, h=512) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">\n'
            f"  <title>{title}</title>\n  {body}\n</svg>\n")


def image(text: str, w: int, h: int | None = None) -> QImage:
    h = h or w
    img = QImage(w, h, QImage.Format_ARGB32_Premultiplied)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    QSvgRenderer(QByteArray(text.encode())).render(p, QRectF(0, 0, w, h))
    p.end()
    return img


def png(img: QImage) -> bytes:
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.WriteOnly)
    img.save(buf, "PNG")
    buf.close()
    return bytes(data.data())


def ico(images: list[QImage]) -> bytes:
    """ICO file; every entry is a PNG (Windows Vista and later)."""
    blobs = [png(i) for i in images]
    head, body, pos = struct.pack("<HHH", 0, 1, len(blobs)), b"", 6 + 16 * len(blobs)
    for img, b in zip(images, blobs):
        head += struct.pack("<BBBBHHII", img.width() % 256, img.height() % 256, 0, 0, 1, 32, len(b), pos)
        body += b
        pos += len(b)
    return head + body


def text_path(text: str, x: float, baseline: float, px: int) -> tuple[str, float]:
    """The text as outlines, so it looks the same without the font. Returns path data and width."""
    f = QFont("Segoe UI Variable Display")
    f.setPixelSize(px)
    f.setWeight(QFont.DemiBold)
    path = QPainterPath()
    path.addText(x, baseline, f, text)
    d, i = [], 0
    while i < path.elementCount():
        e = path.elementAt(i)
        kind = e.type
        if kind == QPainterPath.ElementType.CurveToElement:
            c2, end = path.elementAt(i + 1), path.elementAt(i + 2)
            d.append(f"C{e.x:.1f} {e.y:.1f} {c2.x:.1f} {c2.y:.1f} {end.x:.1f} {end.y:.1f}")
            i += 3
            continue
        d.append(("M" if kind == QPainterPath.ElementType.MoveToElement else "L") + f"{e.x:.1f} {e.y:.1f}")
        i += 1
    return " ".join(d), path.boundingRect().right()


def preview(large: str, name: str, px: int, tagline: str) -> QImage:
    """GitHub social preview, 1280 x 640."""
    card = QImage(1280, 640, QImage.Format_RGB32)
    card.fill(QColor("#0E1117"))
    p = QPainter(card)
    p.setRenderHint(QPainter.Antialiasing)
    p.drawImage(110, 160, image(large, 320))
    f = QFont("Segoe UI Variable Display")
    f.setPixelSize(px)
    f.setWeight(QFont.DemiBold)
    p.setFont(f)
    p.setPen(QColor("#EAF1FA"))
    p.drawText(QRectF(490, 190, 780, 180), Qt.AlignLeft | Qt.AlignVCenter, name)
    f = QFont("Segoe UI Variable Text")
    f.setPixelSize(44)
    p.setFont(f)
    p.setPen(QColor("#93A4BC"))
    p.drawText(QRectF(497, 375, 760, 70), Qt.AlignLeft | Qt.AlignVCenter, tagline)
    p.end()
    return card


def build(name: str, slug: str, mark_large: str, mark_small: str, out: Path, pngs: Path, ico_file: Path,
          preview_px: int, tagline: str, extra=None) -> None:
    large, small = svg(name, mark_large), svg(name, mark_small)
    files = {f"{slug}-icon.svg": large, f"{slug}-icon-small.svg": small, **(extra or {})}
    d, right = text_path(name, 258, 168, 140)
    for suffix, ink in (("", "#13294A"), ("-dark", "#EAF1FA")):
        body = (f'<g transform="translate(6 6) scale(0.42)">{mark_large}</g>\n  <path d="{d}" fill="{ink}"/>')
        files[f"{slug}-wordmark{suffix}.svg"] = svg(name, body, int(right) + 14, 228)
    out.mkdir(exist_ok=True)
    for file, text in files.items():
        (out / file).write_text(text, encoding="utf-8", newline="\n")
    icons = [image(small if s <= 32 else large, s) for s in ICON_SIZES]
    for s, img in zip(ICON_SIZES, icons):
        img.save(str(pngs / f"{slug}-{s}.png"))
    ico_file.write_bytes(ico(icons))
    preview(large, name, preview_px, tagline).save(str(out / "github-preview.png"))


def main() -> int:
    app = QGuiApplication(sys.argv)  # noqa: F841 - fonts need it
    build("Hexume", "hexume", mark(LARGE), mark(SMALL), OUT, ASSETS, ROOT / "packaging" / "hexume.ico", 150,
          "Data Exhumation", {"hexume-icon-flat.svg": svg("Hexume", FLAT)})
    imager = ROOT.parent / "hexume-imager"          # the Imager's checkout, when it is next to this one
    if (imager / "resources").is_dir():
        build("Hexume Imager", "imager", imager_mark(IM_LARGE), imager_mark(IM_SMALL), imager / "branding",
              imager / "resources", imager / "resources" / "imager.ico", 92, "Forensic acquisition")
    print("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
