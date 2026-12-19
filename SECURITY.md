# Security Policy

MagicCarver is a digital-forensics education and data-recovery tool.

## Authorized use only

Use MagicCarver only on devices, disk images, and data that you own or
have explicit written permission to examine. Recovering other people's
deleted files without authorization may be illegal.

## Safe handling

- Always work on a bit-for-bit **image** of a drive, never the original.
- Treat carved files as untrusted: they may be malware. Do not execute
  recovered programs; scan recovered files before opening them.
- The HTML report embeds thumbnails of recovered images — handle the
  report with the same care as the recovered data itself.

## Reporting a vulnerability

If you find a security issue in MagicCarver itself (for example, a crafted
image that crashes the parser or writes outside the output folder), please
open a GitHub issue with a minimal reproducer, or contact the maintainer
via the portfolio site. Please do not include other people's recovered
data in reports.
