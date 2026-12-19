# Contributing to MagicCarver

Thanks for helping make deleted-file recovery better for everyone.

## Ground rules

- **Python standard library only** — no new dependencies.
- Authorized/lab use only; keep the ethics notes intact.
- Every change needs a test. Demo must stay **8/8 recovered**.

## Adding a file signature

1. Add the header/footer to `SIGNATURES` in `carver.py`
   (or a structured parser in `carve()` if size comes from the file).
2. Add a `validate()` check so false positives are caught.
3. Map the extension in `CATEGORIES` (photos/videos/audio/documents/
   archives/other).
4. Add a demo file in `make_demo()` and a test proving recovery.

## Running tests

```bash
python -m unittest discover tests -v
python carver.py make-demo demo.img
python carver.py carve demo.img -o output   # check output/report.html
```

## Pull requests

Keep PRs small and focused, describe what format/behaviour changed, and
paste the test output. Windows and Kali/Linux must both keep working.
