"""MagicCarver — deleted file recovery by file-signature (magic bytes) carving.

Lab/forensics-education tool. It scans a disk image (or any binary file)
for known file headers/footers and carves out the files in between.
Delete removes the pointer, not the data, so the bytes are usually
still there until something overwrites them.

Usage:
    python carver.py make-demo demo.img        # create a practice disk image
    python carver.py carve demo.img -o output  # recover deleted files
    python carver.py identify mystery.bin      # what type is this file really?
"""
import argparse
import base64
import datetime
import hashlib
import html
import io
import json
import os
import random
import struct
import sys
import zipfile
import zlib

SIGNATURES = [
    # name, extension, header, footer (None = sized by structure/max)
    ("JPEG image", "jpg", b"\xff\xd8\xff", b"\xff\xd9"),
    ("PNG image", "png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    ("PDF document", "pdf", b"%PDF", b"%%EOF"),
    ("GIF image", "gif", b"GIF8", b"\x00;"),
    ("ZIP/DOCX/XLSX/APK", "zip", b"PK\x03\x04", b"PK\x05\x06"),
    ("MP3 audio", "mp3", b"ID3", None),
    ("RAR archive", "rar", b"Rar!\x1a\x07", None),
    ("7z archive", "7z", b"7z\xbc\xaf\x27\x1c", None),
    ("BMP image", "bmp", b"BM", None),
]
# Formats sized by their own structure (parsed specially in carve):
# MP4/MOV (ftyp box), WebP/WAV/AVI (RIFF size), MP3 frames.

__version__ = "1.0.0"

CATEGORIES = {
    "jpg": "photos", "png": "photos", "gif": "photos", "webp": "photos",
    "bmp": "photos",
    "mp4": "videos", "mov": "videos", "avi": "videos",
    "mp3": "audio", "wav": "audio",
    "pdf": "documents",
    "zip": "archives", "rar": "archives", "7z": "archives",
}


def category_for(ext: str) -> str:
    """Return the recovery subfolder category for an extension."""
    return CATEGORIES.get((ext or "").lower(), "other")


def exif_datetime(data: bytes):
    """Extract JPEG EXIF DateTimeOriginal (or DateTime), stdlib only.

    Returns a string like '2026:12:20 02:09:05' or None. Never raises:
    carved files may be truncated or have corrupt metadata.
    """
    try:
        if len(data) < 4 or data[:2] != b"\xff\xd8":
            return None
        pos = 2
        tiff = None
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                break
            marker = data[pos + 1]
            if marker in (0xD9, 0xDA):  # EOI / SOS: metadata is over
                break
            seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
            if seg_len < 2 or pos + 2 + seg_len > len(data):
                break
            segment = data[pos + 4:pos + 2 + seg_len]
            if marker == 0xE1 and segment.startswith(b"Exif\x00\x00"):
                tiff = segment[6:]
                break
            pos += 2 + seg_len
        if not tiff or len(tiff) < 8:
            return None
        if tiff[:2] == b"II":
            endian = "<"
        elif tiff[:2] == b"MM":
            endian = ">"
        else:
            return None
        if struct.unpack(endian + "H", tiff[2:4])[0] != 42:
            return None

        def read_ifd(offset):
            entries = {}
            if offset + 2 > len(tiff):
                return entries
            count = struct.unpack(endian + "H", tiff[offset:offset + 2])[0]
            for i in range(count):
                at = offset + 2 + i * 12
                if at + 12 > len(tiff):
                    break
                tag, typ, num = struct.unpack(
                    endian + "HHI", tiff[at:at + 8])
                entries[tag] = (typ, num, tiff[at + 8:at + 12])
            return entries

        def ascii_value(entry):
            typ, num, raw = entry
            if typ != 2 or num == 0:
                return None
            if num <= 4:
                value = raw[:num]
            else:
                off = struct.unpack(endian + "I", raw)[0]
                value = tiff[off:off + num]
            text = value.split(b"\x00")[0].decode("ascii", "ignore").strip()
            return text or None

        ifd0_off = struct.unpack(endian + "I", tiff[4:8])[0]
        ifd0 = read_ifd(ifd0_off)
        # DateTimeOriginal lives in the Exif sub-IFD (pointer tag 0x8769).
        if 0x8769 in ifd0:
            exif_off = struct.unpack(endian + "I", ifd0[0x8769][2])[0]
            exif = read_ifd(exif_off)
            if 0x9003 in exif:
                return ascii_value(exif[0x9003])
        if 0x0132 in ifd0:  # fallback: IFD0 DateTime
            return ascii_value(ifd0[0x0132])
    except Exception:
        return None
    return None


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def identify(data: bytes):
    """Identify a file by magic bytes, ignoring its name/extension."""
    for name, ext, header, _ in SIGNATURES:
        if data.startswith(header):
            return {"type": name, "extension": ext,
                    "magic": header.hex(" ").upper()}
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12]
        ext = "mov" if brand.startswith(b"qt") else "mp4"
        return {"type": "MP4/MOV video", "extension": ext,
                "magic": data[4:12].hex(" ").upper()}
    if len(data) >= 12 and data[:4] == b"RIFF":
        kind = {b"WEBP": ("WebP image", "webp"), b"WAVE": ("WAV audio", "wav"),
                b"AVI ": ("AVI video", "avi")}.get(data[8:12])
        if kind:
            return {"type": kind[0], "extension": kind[1],
                    "magic": data[:4].hex(" ").upper() + " .. .. .. .. "
                             + data[8:12].decode("ascii", "replace")}
    if len(data) >= 2 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0:
        return {"type": "MP3 audio (frame sync)", "extension": "mp3",
                "magic": data[:2].hex(" ").upper()}
    if data.startswith(b"MZ"):
        return {"type": "Windows EXE", "extension": "exe", "magic": "4D 5A"}
    return {"type": "Unknown", "extension": None,
            "magic": data[:8].hex(" ").upper()}


def validate(ext: str, data: bytes) -> bool:
    """Check a carved file is real, not a false positive."""
    try:
        if ext == "png":
            # Walk PNG chunks and verify CRCs
            pos = 8
            while pos + 8 <= len(data):
                length = struct.unpack(">I", data[pos:pos + 4])[0]
                ctype = data[pos + 4:pos + 8]
                chunk = data[pos + 8:pos + 8 + length]
                crc = struct.unpack(
                    ">I", data[pos + 8 + length:pos + 12 + length])[0]
                if zlib.crc32(ctype + chunk) & 0xFFFFFFFF != crc:
                    return False
                if ctype == b"IEND":
                    return True
                pos += 12 + length
            return False
        if ext == "zip":
            return zipfile.ZipFile(io.BytesIO(data)).testzip() is None
        if ext == "jpg":
            return data[:3] == b"\xff\xd8\xff" and data[-2:] == b"\xff\xd9"
        if ext == "pdf":
            return data.startswith(b"%PDF") and b"%%EOF" in data[-32:]
        if ext == "gif":
            return data[:4] == b"GIF8" and data[-2:] == b"\x00;"
        if ext == "bmp":
            return _bmp_size(data, 0) == len(data)
        if ext == "rar":
            return _rar_size(data, 0) == len(data)
        if ext == "7z":
            return _7z_size(data, 0) == len(data)
        if ext in ("mp4", "mov", "webp", "wav", "avi", "mp3"):
            return len(data) > 16
    except Exception:
        return False
    return False


def _bmp_size(image, start):
    """Total BMP size from its header, or None if it does not look real.

    'BM' alone is only two bytes, so random data matches it constantly.
    The reserved bytes must be zero and the declared size must fit.
    """
    if start + 18 > len(image) or image[start + 6:start + 10] != b"\x00" * 4:
        return None
    size = struct.unpack("<I", image[start + 2:start + 6])[0]
    dib = struct.unpack("<I", image[start + 14:start + 18])[0]
    if size < 26 or dib not in (12, 16, 40, 52, 56, 108, 124):
        return None
    if start + size > len(image):
        return None
    return size


def _7z_size(image, start):
    """Total 7z size: 32-byte signature header + next header offset/size."""
    if start + 32 > len(image):
        return None
    next_off, next_size = struct.unpack("<QQ", image[start + 12:start + 28])
    total = 32 + next_off + next_size
    if total < 32 or start + total > len(image):
        return None
    return total


def _rar_vint(image, pos):
    value = shift = 0
    while pos < len(image) and shift < 64:
        byte = image[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    return None, pos


def _rar_size(image, start):
    """Walk RAR4/RAR5 blocks to the end-of-archive block; None if broken."""
    if image[start:start + 8] == b"Rar!\x1a\x07\x01\x00":  # RAR5
        pos = start + 8
        while pos + 5 <= len(image):
            header_size, p = _rar_vint(image, pos + 4)  # skip header CRC
            if header_size is None or header_size < 2:
                return None
            header_at = p  # header_size counts from here to header end
            block_type, p = _rar_vint(image, p)
            flags, p = _rar_vint(image, p)
            if block_type is None or flags is None:
                return None
            data_size = 0
            if flags & 0x0001:  # extra area size comes first
                _, p = _rar_vint(image, p)
            if flags & 0x0002:  # data area present
                data_size, p = _rar_vint(image, p)
                if data_size is None:
                    return None
            end = header_at + header_size + data_size
            if end > len(image) or end <= pos:
                return None
            pos = end
            if block_type == 5:  # end of archive
                return pos - start
        return None
    if image[start:start + 7] == b"Rar!\x1a\x07\x00":  # RAR4
        pos = start + 7
        while pos + 7 <= len(image):
            block_type = image[pos + 2]
            flags, head_size = struct.unpack("<HH", image[pos + 3:pos + 7])
            if head_size < 7:
                return None
            add_size = 0
            if flags & 0x8000:
                if pos + 11 > len(image):
                    return None
                add_size = struct.unpack("<I", image[pos + 7:pos + 11])[0]
            end = pos + head_size + add_size
            if end > len(image) or end <= pos:
                return None
            pos = end
            if block_type == 0x7B:  # end of archive
                return pos - start
        return None
    return None




def carve(image: bytes, max_size: int = 10 * 1024 * 1024, progress=None):
    """Scan raw bytes for signatures; return list of carved file dicts."""
    found = []
    claimed = []  # (start, end) ranges already carved
    total_stages = len(SIGNATURES) + 2  # + MP4/MOV and RIFF passes

    def report_progress(stage):
        if progress is not None:
            progress(min(100, round(stage * 100 / total_stages)))

    for stage, (name, ext, header, footer) in enumerate(SIGNATURES, 1):
        pos = 0
        while True:
            start = image.find(header, pos)
            if start == -1:
                break
            pos = start + 1
            if any(s <= start < e for s, e in claimed):
                continue
            if ext == "mp3" and image[start:start + 3] == b"ID3":
                # ID3v2 tag size (syncsafe) + following MPEG frames
                tag = 10 + sum((b & 0x7F) << (7 * (3 - i))
                               for i, b in enumerate(image[start + 6:start + 10]))
                end = start + tag
                while end + 4 <= len(image) and image[end] == 0xFF \
                        and image[end + 1] & 0xE0 == 0xE0:
                    # demo/simple frame walk: 417-byte frames (128kbps/44.1k)
                    end += 417
                    if end - start > max_size:
                        break
                end = min(end, len(image))
            elif footer:
                fpos = image.find(footer, start + len(header))
                if fpos == -1 or fpos - start > max_size:
                    continue
                end = fpos + len(footer)
                if ext == "zip":
                    # end-of-central-directory record + optional comment
                    if fpos + 22 > len(image):
                        continue
                    comment = struct.unpack(
                        "<H", image[fpos + 20:fpos + 22])[0]
                    end = fpos + 22 + comment
                    if end - start > max_size or end > len(image):
                        continue
            else:
                # No footer: size must come from the file structure.
                # (Carving to end-of-image here used to save huge bogus
                # BMP/RAR/7z files from random 'BM' bytes in noise.)
                size = {"bmp": _bmp_size, "rar": _rar_size,
                        "7z": _7z_size}.get(ext, lambda *_: None)(image, start)
                if not size or size > max_size:
                    continue
                end = start + size
            data = image[start:end]
            if len(data) < len(header) + 4:
                continue
            ok = validate(ext, data)
            found.append({
                "type": name, "extension": ext, "offset": start,
                "offset_hex": hex(start), "size": len(data),
                "sha256": sha256(data), "valid": ok, "data": data,
            })
            if ok:
                claimed.append((start, end))
        report_progress(stage)
    # --- structured formats: size comes from the file itself ---
    def add(name, ext, start, end):
        if end <= start or end - start > max_size:
            return
        if any(s <= start < e for s, e in claimed):
            return
        data = image[start:end]
        found.append({"type": name, "extension": ext, "offset": start,
                      "offset_hex": hex(start), "size": len(data),
                      "sha256": sha256(data), "valid": True, "data": data})
        claimed.append((start, end))

    pos = 0
    while True:  # MP4 / MOV: ....ftyp
        i = image.find(b"ftyp", pos)
        if i == -1:
            break
        pos = i + 4
        start = i - 4
        if start < 0:
            continue
        brand = image[i + 4:i + 8]
        ext = "mov" if brand.startswith(b"qt") else "mp4"
        # walk boxes to find total size
        p, total = start, 0
        while p + 8 <= len(image):
            box = struct.unpack(">I", image[p:p + 4])[0]
            if box < 8 or p + box > len(image):
                break
            total += box
            p += box
            if image[p - box + 4:p - box + 8] == b"mdat":
                break
        if total > 16:
            add("MP4/MOV video", ext, start, start + total)
    report_progress(len(SIGNATURES) + 1)

    pos = 0
    while True:  # RIFF: WebP / WAV / AVI
        i = image.find(b"RIFF", pos)
        if i == -1:
            break
        pos = i + 4
        if i + 12 > len(image):
            continue
        size = struct.unpack("<I", image[i + 4:i + 8])[0] + 8
        kind = image[i + 8:i + 12]
        ext = {b"WEBP": "webp", b"WAVE": "wav", b"AVI ": "avi"}.get(kind)
        if ext and 16 < size <= max_size:
            add(f"{ext.upper()} media", ext, i, i + size)
    report_progress(total_stages)

    found.sort(key=lambda f: f["offset"])
    seen = {}
    for i, f in enumerate(found, 1):
        f["filename"] = f"file{i:04d}.{f['extension']}"
        f["category"] = category_for(f["extension"])
        f["exif_date"] = exif_datetime(f["data"]) if f["extension"] == "jpg" else None
        f["duplicate"] = False
        f["duplicate_of"] = None
        f["saved_path"] = None
        if f["valid"]:
            if f["sha256"] in seen:
                f["duplicate"] = True
                f["duplicate_of"] = seen[f["sha256"]]
            else:
                seen[f["sha256"]] = f["filename"]
    return found


def save_recovered(found, output: str):
    """Write valid, non-duplicate files into category subfolders.

    Sets each saved file's ``saved_path`` (relative to ``output``) and
    returns (saved_count, duplicates_skipped).
    """
    saved = duplicates = 0
    for f in found:
        if not f["valid"]:
            continue
        if f.get("duplicate"):
            duplicates += 1
            continue
        folder = os.path.join(output, f.get("category") or category_for(f["extension"]))
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, f["filename"]), "wb") as fh:
            fh.write(f["data"])
        f["saved_path"] = os.path.join(
            f.get("category") or category_for(f["extension"]), f["filename"])
        saved += 1
    return saved, duplicates


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def write_reports(found, image_name: str, image_data: bytes, output: str):
    """Write report.json + report.html forensic reports; return their paths."""
    os.makedirs(output, exist_ok=True)
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds")
    valid = [f for f in found if f["valid"]]
    duplicates = [f for f in valid if f.get("duplicate")]
    recovered = [f for f in valid if not f.get("duplicate")]
    by_category = {}
    for f in recovered:
        cat = f.get("category") or category_for(f["extension"])
        by_category[cat] = by_category.get(cat, 0) + 1
    summary = {
        "candidates": len(found), "valid": len(valid),
        "recovered": len(recovered), "duplicates_skipped": len(duplicates),
        "false_positives": len(found) - len(valid),
        "recovered_bytes": sum(f["size"] for f in recovered),
        "by_category": by_category,
    }
    public = [{k: v for k, v in f.items() if k != "data"} for f in found]
    json_path = os.path.join(output, "report.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump({"tool": "MagicCarver", "version": __version__,
                   "generated_at": timestamp, "image": image_name,
                   "image_size": len(image_data),
                   "image_sha256": sha256(image_data),
                   "summary": summary, "carved": public}, fh, indent=2)

    mime = {"jpg": "image/jpeg", "png": "image/png",
            "gif": "image/gif", "webp": "image/webp"}
    rows = []
    for f in found:
        thumb = ""
        if f["valid"] and f["extension"] in mime and f["size"] <= 5 * 1024 * 1024:
            b64 = base64.b64encode(f["data"]).decode("ascii")
            thumb = (f'<img alt="" src="data:{mime[f["extension"]]};base64,{b64}">')
        status = "VALID" if f["valid"] else "false positive?"
        if f.get("duplicate"):
            status += f' (duplicate of {html.escape(str(f["duplicate_of"]))}, skipped)'
        rows.append(
            "<tr>"
            f"<td>{thumb}</td>"
            f"<td>{html.escape(f['filename'])}</td>"
            f"<td>{html.escape(f['type'])}</td>"
            f"<td>{html.escape(str(f.get('category') or category_for(f['extension'])))}</td>"
            f"<td>{f['offset_hex']}<br><small>{f['offset']:,}</small></td>"
            f"<td>{f['size']:,} B<br><small>{_human_size(f['size'])}</small></td>"
            f"<td class='hash'>{f['sha256']}</td>"
            f"<td>{html.escape(status)}</td>"
            f"<td>{html.escape(str(f.get('exif_date') or '—'))}</td>"
            f"<td>{html.escape(str(f.get('saved_path') or '—'))}</td>"
            "</tr>")
    cards = "".join(
        f"<div class='card'><b>{value}</b><span>{label}</span></div>"
        for label, value in [
            ("Candidates", summary["candidates"]), ("Valid", summary["valid"]),
            ("Recovered", summary["recovered"]),
            ("Duplicates skipped", summary["duplicates_skipped"]),
            ("False positives", summary["false_positives"]),
            ("Recovered data", _human_size(summary["recovered_bytes"]))])
    cat_line = " · ".join(f"{k}: {v}" for k, v in sorted(by_category.items())) or "none"
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MagicCarver Forensic Report</title>
<style>
body{{margin:0;background:#07070b;color:#f2f2f5;font-family:system-ui,sans-serif;padding:28px}}
h1{{color:#ff2e4d;margin-bottom:4px}} .sub{{color:#b9b9c6}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}}
.card{{background:linear-gradient(160deg,rgba(255,46,77,.14),#12121a);border:1px solid rgba(255,46,77,.4);border-radius:12px;padding:16px;text-align:center}}
.card b{{display:block;font-size:1.7rem;color:#ff5c7a}} .card span{{color:#b9b9c6}}
table{{width:100%;border-collapse:collapse;background:#0d0d14}}
th,td{{border:1px solid #2a2a3a;padding:8px;text-align:left;vertical-align:top;font-size:.92rem}}
th{{background:#1a0a10;color:#ffb3c1}} img{{max-width:96px;max-height:96px;border-radius:6px}}
.hash{{font-family:monospace;font-size:.72rem;word-break:break-all;max-width:220px}}
code{{color:#ff8fa3}}
</style></head><body>
<h1>🔪 MagicCarver Forensic Report</h1>
<p class="sub">Tool version {__version__} · Generated {html.escape(timestamp)} (UTC)</p>
<p>Image: <code>{html.escape(str(image_name))}</code> ({len(image_data):,} bytes)<br>
Image SHA-256: <code>{sha256(image_data)}</code></p>
<div class="cards">{cards}</div>
<p class="sub">Recovered by category: {html.escape(cat_line)}</p>
<table><thead><tr><th>Thumbnail</th><th>File</th><th>Type</th><th>Category</th>
<th>Offset</th><th>Size</th><th>SHA-256</th><th>Status</th><th>EXIF date</th>
<th>Saved path</th></tr></thead><tbody>
{''.join(rows) or '<tr><td colspan="10">No files carved.</td></tr>'}
</tbody></table>
<p class="sub">Delete removes the pointer, not the data. Work on an image,
never the original; validate every carved file.</p>
</body></html>
"""
    html_path = os.path.join(output, "report.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return json_path, html_path



# ---------- demo disk image (deleted files simulation) ----------

def _png(width=8, height=8, rgb=(193, 18, 31)):
    def chunk(ctype, data):
        c = struct.pack(">I", len(data)) + ctype + data
        return c + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b""))


def _jpeg():
    # A real 1x1 JPEG, so the recovered demo photo actually opens and
    # shows as a thumbnail in the HTML report.
    return base64.b64decode(
        "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////"
        "////////////////////////////////////////////////////////////"
        "2wBDAf//////////////////////////////////////////////////////"
        "////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QA"
        "FAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAU"
        "AQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwD"
        "AQACEQMRAD8AvwH/2Q==")


def _pdf():
    body = (b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n"
            b"trailer<</Root 1 0 R>>\n%%EOF")
    return body


def _gif():
    return b"GIF89a" + struct.pack("<HH", 1, 1) + b"\x80\x00\x00\x00\x00\x00\xff\xff\xff" \
        + b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x00;"


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        # Fixed date so the demo image (and its SHA-256) is the same
        # every run, instead of changing with the clock.
        info = zipfile.ZipInfo("secret.txt", date_time=(2026, 1, 1, 0, 0, 0))
        z.writestr(info, "Recovered by MagicCarver! Delete removes "
                         "the pointer, not the data.")
    return buf.getvalue()


def make_demo(path: str, seed: int = 42):
    """Build a fake disk image: deleted files hidden in random noise."""
    rng = random.Random(seed)
    mp4 = (struct.pack(">I", 24) + b"ftypisom" + struct.pack(">I", 512)
           + b"isomiso2" + struct.pack(">I", 16) + b"mdat" + b"\x00" * 8)
    # A real 16x16 WebP for the same reason as the JPEG above.
    webp = base64.b64decode(
        "UklGRjoAAABXRUJQVlA4IC4AAACQAQCdASoQABAAAUAmJaACdLoAA5gA/"
        "vSIh90bF1tLn/72C/92C/92C/1sAAAA")
    mp3 = b"ID3" + b"\x03\x00\x00\x00\x00\x00\x00" + b"\xff\xfb" + b"\x00" * 415
    files = [("photo.jpg", _jpeg()), ("evidence.png", _png()),
             ("report.pdf", _pdf()), ("animation.gif", _gif()),
             ("backup.zip", _zip()), ("video.mp4", mp4),
             ("picture.webp", webp), ("song.mp3", mp3)]
    image = bytearray()
    manifest = []
    for name, data in files:
        image += bytes(rng.randrange(256) for _ in range(rng.randint(500, 3000)))
        offset = len(image)
        image += data
        manifest.append({"original_name": name, "offset": offset,
                         "size": len(data), "sha256": sha256(data)})
    image += bytes(rng.randrange(256) for _ in range(2000))
    with open(path, "wb") as fh:
        fh.write(image)
    return {"image": path, "image_size": len(image),
            "image_sha256": sha256(bytes(image)), "deleted_files": manifest}


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="magiccarver",
        description="MagicCarver — magic-bytes file carving")
    ap.add_argument("--version", action="version",
                    version=f"MagicCarver {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("make-demo"); p.add_argument("image")
    p = sub.add_parser("carve"); p.add_argument("image")
    p.add_argument("-o", "--output", default="output")
    p.add_argument("--max-size", type=int, default=10,
                   help="largest file to carve, in MB (default 10)")
    p = sub.add_parser("identify"); p.add_argument("file")
    args = ap.parse_args(argv)

    if args.cmd == "make-demo":
        m = make_demo(args.image)
        print(f"Demo disk image: {args.image} ({m['image_size']:,} bytes)")
        print(f"SHA-256: {m['image_sha256']}")
        print(f"{len(m['deleted_files'])} 'deleted' files hidden inside. "
              f"Now recover them:  python carver.py carve {args.image}")
        return 0

    if args.cmd == "identify":
        try:
            fh = open(args.file, "rb")
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        with fh:
            data = fh.read(64)
        info = identify(data)
        print(f"{args.file}: {info['type']}  (magic bytes: {info['magic']})")
        return 0

    try:
        with open(args.image, "rb") as fh:
            image = fh.read()
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Image: {args.image} ({len(image):,} bytes)")
    print(f"SHA-256: {sha256(image)}")
    progress = None
    if len(image) > 1024 * 1024:  # only narrate scans worth waiting for
        def progress(pct):
            print(f"\rScanning... {pct}%", end="", flush=True)
    found = carve(image, max_size=args.max_size * 1024 * 1024,
                  progress=progress)
    if progress:
        print()
    saved, duplicates = save_recovered(found, args.output)
    json_path, html_path = write_reports(found, args.image, image, args.output)
    for f in found:
        status = "VALID" if f["valid"] else "false positive?"
        if f.get("duplicate"):
            status += f" (duplicate of {f['duplicate_of']}, skipped)"
        print(f"{f['filename']}  {f['type']:18} {f['category']:10} "
              f"offset {f['offset_hex']:>10}  {f['size']:>8,} bytes  {status}")
    print(f"\nRecovered {saved} file(s) -> {args.output}/ "
          f"(photos/ videos/ audio/ documents/ archives/ other/)")
    if duplicates:
        print(f"Duplicates skipped: {duplicates}")
    print(f"Reports: {html_path} · {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
