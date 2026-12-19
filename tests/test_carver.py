import os
import sys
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


if __name__ == "__main__":
    unittest.main()
