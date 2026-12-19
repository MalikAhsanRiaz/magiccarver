# MagicCarver

![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![License](https://img.shields.io/badge/License-MIT-green) ![Tests](https://img.shields.io/badge/Tests-8%20passing-brightgreen)

I made this tool for my Digital Forensics class presentation on deleted
file recovery. The idea is simple: when you delete a file, the data is
still sitting on the disk. Only the pointer to it is removed. So if you
scan the raw bytes and look for file signatures (magic bytes), you can
carve the files back out.

That's what MagicCarver does. It scans a disk image, finds photos,
videos, documents, audio and archives by their headers/footers, checks
that each recovered file is actually valid, and makes a report with
offsets and SHA-256 hashes.

## What it can recover

| Type | Header | Footer |
|---|---|---|
| JPEG | `FF D8 FF` | `FF D9` |
| PNG | `89 50 4E 47` | `IEND AE 42 60 82` |
| PDF | `%PDF` | `%%EOF` |
| GIF | `GIF8` | `00 3B` |
| ZIP / DOCX / XLSX | `PK 03 04` | `PK 05 06` |
| MP4 / MOV | `ftyp` box | sized from boxes |
| WebP / WAV / AVI | `RIFF` | sized from RIFF header |
| MP3 | `ID3` | tag + frames |
| RAR / 7z / BMP | `Rar!` / `7z` / `BM` | from structure |

## GUI (easy way)

If you don't like commands, just run:

```bash
python gui.py
```

Select a disk image (or memory card image), choose where to save, and
press RECOVER FILES. Recovered files are sorted into folders: photos,
videos, audio, documents and archives.

## Command line

```bash
# make a practice image with 8 hidden "deleted" files
python carver.py make-demo demo.img

# recover them
python carver.py carve demo.img

# check what a file really is (extension can lie, magic bytes don't)
python carver.py identify mystery.bin
```

On the demo image it recovers all 8 files. After carving you also get
`report.html` and `report.json` in the output folder. The HTML report
shows thumbnails of recovered photos, offsets, sizes and hashes.

## Recovering from a real USB / card

First make an image of the drive, never work on the original:

```bash
dd if=/dev/sdb of=disk.img bs=4M
python carver.py carve disk.img -o recovered
```

Note: if the data was overwritten, or the drive is an SSD with TRIM,
recovery may not be possible. That's a real limit of carving, not a bug.

## Installation

Only Python 3.9+ is needed, no extra libraries.

### Windows
1. Install Python from python.org and tick "Add Python to PATH".
2. Click the green **Code** button on this page, then **Download ZIP**, and extract it.
3. Open the folder, click the address bar, type `cmd` and press Enter.
4. Run `python gui.py` or the commands above.

### Kali / Linux
```bash
git clone https://github.com/MalikAhsanRiaz/magiccarver.git
cd magiccarver
python3 carver.py make-demo demo.img
python3 carver.py carve demo.img
python3 -m unittest discover tests
```

## Notes

- Work on an image, not the original drive.
- Hash the image before and after (SHA-256) so you can prove nothing changed.
- Some carved files can be false positives, that's why validation is included.
- Only use this on your own devices or with permission.

Made by Malik Ahsan Riaz (Group 6 leader), BS Cyber Security,
The Islamia University of Bahawalpur.
Portfolio: https://malikahsanriaz.github.io

MIT License.
