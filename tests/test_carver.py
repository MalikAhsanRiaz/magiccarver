import io
import os
import struct
import sys
import zipfile
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from carver import (__version__, carve, category_for, exif_datetime,
                    identify, make_demo, save_recovered, write_reports)


class TestMagicCarver(unittest.TestCase):
    def test_identify_by_magic_bytes(self):
        self.assertEqual(identify(b"\xff\xd8\xff\xe0....")["extension"], "jpg")
        self.assertEqual(identify(b"%PDF-1.4")["extension"], "pdf")
        self.assertEqual(identify(b"PK\x03\x04....")["extension"], "zip")
        self.assertEqual(identify(b"hello world")["type"], "Unknown")

    def test_carve_recovers_all_deleted_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "demo.img")
            manifest = make_demo(img)
            with open(img, "rb") as fh:
                found = [f for f in carve(fh.read()) if f["valid"]]
            self.assertEqual(len(found), 8)
            recovered = {f["sha256"] for f in found}
            for deleted in manifest["deleted_files"]:
                self.assertIn(deleted["sha256"], recovered)

    def test_offsets_match_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "demo.img")
            manifest = make_demo(img)
            with open(img, "rb") as fh:
                found = {f["offset"]: f for f in carve(fh.read()) if f["valid"]}
            for deleted in manifest["deleted_files"]:
                self.assertIn(deleted["offset"], found)


    def test_categories(self):
        self.assertEqual(category_for("jpg"), "photos")
        self.assertEqual(category_for("mp4"), "videos")
        self.assertEqual(category_for("mp3"), "audio")
        self.assertEqual(category_for("pdf"), "documents")
        self.assertEqual(category_for("zip"), "archives")
        self.assertEqual(category_for("xyz"), "other")

    def test_version_and_progress(self):
        self.assertEqual(__version__, "1.0.0")
        seen = []
        carve(b"\x00" * 100, progress=seen.append)
        self.assertTrue(seen)
        self.assertEqual(seen[-1], 100)
        self.assertEqual(seen, sorted(seen))

    def test_dedupe_and_category_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "demo.img")
            make_demo(img)
            with open(img, "rb") as fh:
                image = fh.read()
            # same PNG twice in one image -> second is a duplicate
            png = [f for f in carve(image) if f["extension"] == "png"][0]
            doubled = image + b"\x00" * 64 + png["data"]
            found = carve(doubled)
            dupes = [f for f in found if f.get("duplicate")]
            self.assertEqual(len(dupes), 1)
            out = os.path.join(tmp, "out")
            saved, skipped = save_recovered(found, out)
            self.assertEqual(skipped, 1)
            self.assertEqual(saved, 8)
            self.assertTrue(os.path.isdir(os.path.join(out, "photos")))
            self.assertTrue(os.path.isdir(os.path.join(out, "videos")))
            self.assertTrue(any(
                f["saved_path"] and f["saved_path"].startswith("photos")
                for f in found))

    def test_html_and_json_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "demo.img")
            make_demo(img)
            with open(img, "rb") as fh:
                image = fh.read()
            found = carve(image)
            out = os.path.join(tmp, "out")
            save_recovered(found, out)
            json_path, html_path = write_reports(found, img, image, out)
            self.assertTrue(os.path.isfile(json_path))
            self.assertTrue(os.path.isfile(html_path))
            with open(html_path, encoding="utf-8") as fh:
                doc = fh.read()
            self.assertIn("MagicCarver Forensic Report", doc)
            self.assertIn("data:image/png;base64,", doc)  # thumbnail
            self.assertIn(__version__, doc)
            for f in found:
                if f["valid"]:
                    self.assertIn(f["sha256"], doc)

    def test_exif_datetime(self):
        import struct
        # Little-endian TIFF: IFD0 -> ExifIFD -> DateTimeOriginal
        date = b"2026:12:20 02:09:05\x00"
        exif_ifd_at = 8 + 2 + 12 + 4
        date_at = exif_ifd_at + 2 + 12 + 4
        tiff = (b"II*\x00" + struct.pack("<I", 8)
                + struct.pack("<H", 1)
                + struct.pack("<HHI", 0x8769, 4, 1)
                + struct.pack("<I", exif_ifd_at) + struct.pack("<I", 0)
                + struct.pack("<H", 1)
                + struct.pack("<HHI", 0x9003, 2, len(date))
                + struct.pack("<I", date_at) + struct.pack("<I", 0)
                + date)
        app1 = b"Exif\x00\x00" + tiff
        jpeg = (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2)
                + app1 + b"\xff\xd9")
        self.assertEqual(exif_datetime(jpeg), "2026:12:20 02:09:05")
        self.assertIsNone(exif_datetime(b"not a jpeg"))

    def test_bmp_rar_7z_sized_from_structure(self):
        bmp = b"BM" + struct.pack("<IHHI", 54, 0, 0, 54) \
            + struct.pack("<I", 40) + b"\x00" * 36
        self.assertEqual(len(bmp), 54)
        # RAR5: main header block, then end-of-archive block
        rar5 = (b"Rar!\x1a\x07\x01\x00"
                + b"\x00" * 4 + bytes([2, 1, 0])    # crc, size, type, flags
                + b"\x00" * 4 + bytes([2, 5, 0]))
        # RAR4: main header, then end-of-archive header
        rar4 = (b"Rar!\x1a\x07\x00"
                + b"\x00\x00\x73\x00\x00\x07\x00"
                + b"\x00\x00\x7b\x00\x00\x07\x00")
        seven = (b"7z\xbc\xaf\x27\x1c" + b"\x00" * 26 + b"0123456789")
        # fix the 7z next-header fields: offset 0, size 10
        seven = seven[:12] + struct.pack("<QQ", 0, 10) + seven[28:]
        for blob, ext in [(bmp, "bmp"), (rar5, "rar"), (rar4, "rar"),
                          (seven, "7z")]:
            found = [f for f in carve(b"\x00" * 64 + blob + b"Z" * 999)
                     if f["extension"] == ext]
            self.assertEqual(len(found), 1, ext)
            self.assertEqual(found[0]["size"], len(blob), ext)
            self.assertTrue(found[0]["valid"], ext)

    def test_random_noise_makes_no_bogus_bmp(self):
        import random
        rng = random.Random(1)
        noise = bytes(rng.randrange(256) for _ in range(200_000))
        bogus = [f for f in carve(noise) if f["valid"]]
        self.assertEqual(bogus, [])

    def test_zip_comment_and_identify_structured(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.txt", "hi")
            z.comment = b"hello comment"
        blob = buf.getvalue()
        found = [f for f in carve(b"\x00" * 10 + blob + b"\x00" * 10)
                 if f["extension"] == "zip"]
        self.assertEqual(found[0]["size"], len(blob))
        self.assertTrue(found[0]["valid"])
        self.assertEqual(
            identify(b"\x00\x00\x00\x18ftypisom....")["extension"], "mp4")
        self.assertEqual(
            identify(b"RIFF\x10\x00\x00\x00WEBP....")["extension"], "webp")
        self.assertEqual(
            identify(b"RIFF\x10\x00\x00\x00WAVE....")["extension"], "wav")


if __name__ == "__main__":
    unittest.main()
