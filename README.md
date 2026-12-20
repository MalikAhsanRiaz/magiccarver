# MagicCarver

![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![License](https://img.shields.io/badge/License-MIT-green) ![Tests](https://img.shields.io/badge/Tests-11%20passing-brightgreen)

I made this tool while learning digital forensics and deleted file
recovery. The idea is simple: when you delete a file, the data is
still sitting on the disk. Only the pointer to it is removed. So if you
scan the raw bytes and look for file signatures (magic bytes), you can
carve the files back out.

That's what MagicCarver does. It scans a disk image, finds photos,
videos, documents, audio and archives by their headers/footers, checks
that each recovered file is actually valid, and makes a report with
offsets and SHA-256 hashes.

## Screenshots

![MagicCarver GUI](docs/gui.png)

![MagicCarver terminal](docs/terminal.png)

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
| RAR (v4/v5) | `Rar!` | block walk to end-of-archive |
| 7z | `7z` | size in signature header |
| BMP | `BM` | size in header (reserved bytes checked) |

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

The demo files are small practice samples. The photo, PNG, GIF, WebP
and ZIP open normally; the MP4, MP3 and PDF are minimal structure
samples for carving practice, not playable media.

Files bigger than 10 MB are skipped by default. Raise the limit if
you need to, for example `python carver.py carve disk.img --max-size 200`
(limit in MB).

## Recovering from a real USB / card

First make an image of the drive, never work on the original:

```bash
dd if=/dev/sdb of=disk.img bs=4M
python carver.py carve disk.img -o recovered
```

Note: if the data was overwritten, or the drive is an SSD with TRIM,
recovery may not be possible. That's a real limit of carving, not a bug.

## Installation

MagicCarver needs only Python 3.9 or newer. There are no extra libraries
to install.

### Windows

1. Install Python from [python.org](https://www.python.org/downloads/).
   During setup, tick **"Add Python to PATH"**.
2. On this GitHub page, click the green **Code** button, then
   **Download ZIP**.
3. Extract the ZIP file.
4. Open the extracted folder, click the address bar at the top, type
   `cmd` and press Enter. A black window will open in that folder.
5. Check Python is working:

   ```bat
   python --version
   ```

6. Run the GUI:

   ```bat
   python gui.py
   ```

   Or use the command line:

   ```bat
   python carver.py make-demo demo.img
   python carver.py carve demo.img
   ```

### Kali Linux / Linux

1. Open a terminal and clone the project:

   ```bash
   git clone https://github.com/MalikAhsanRiaz/magiccarver.git
   cd magiccarver
   ```

2. Check Python:

   ```bash
   python3 --version
   ```

3. Run the demo and recover the files:

   ```bash
   python3 carver.py make-demo demo.img
   python3 carver.py carve demo.img
   ```

4. For the GUI (needs a desktop session):

   ```bash
   python3 gui.py
   ```

5. Run the tests:

   ```bash
   python3 -m unittest discover tests
   ```

### Recovering from your own USB / memory card

Make an image first, then carve the image. Never carve the original
drive directly.

On Kali/Linux:

```bash
lsblk
sudo dd if=/dev/sdb of=disk.img bs=4M status=progress
python3 carver.py carve disk.img -o recovered
```

Replace `/dev/sdb` with your device from `lsblk`. Be careful: picking
the wrong device in `dd` can destroy data.

On Windows, make the image with a tool like FTK Imager or HDD Raw Copy
Tool, save it as `disk.img`, then run:

```bat
python carver.py carve disk.img -o recovered
```

## Honest limits

- The whole image is loaded into memory, so a very large image needs
  a lot of RAM. This is a learning/practice tool, not a replacement
  for PhotoRec or Autopsy on a full hard drive.
- Carving only finds files that are stored in one piece. A fragmented
  file, or one that was partly overwritten, will not come back whole.
- Validation is strong for PNG (chunk CRCs) and ZIP (archive test).
  For MP4/RIFF/MP3 it is structural only, so check those files
  yourself before trusting them.

## Notes

- Work on an image, not the original drive.
- Hash the image before and after (SHA-256) so you can prove nothing changed.
- Some carved files can be false positives, that's why validation is included.
- Only use this on your own devices or with permission.

Made by Malik Ahsan Riaz.
Portfolio: https://malikahsanriaz.github.io

MIT License.
