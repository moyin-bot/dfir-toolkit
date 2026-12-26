#!/usr/bin/env python3
"""
entropy_triage.py — case-wide Shannon-entropy sweep and concealment triage.

Walks a directory tree (mounted image, carved-file folder, export), computes
per-file entropy and a magic-vs-extension check, then buckets every file into
a disposition priority:

  P1  high entropy (>= 7.5 b/B) AND (no known magic OR magic/extension mismatch)
      -> treat as encrypted container / stego candidate, work first
  P2  high entropy (>= 7.5 b/B) with valid magic
      -> packed/compressed/encrypted-by-design, resolve by type
  P3  elevated entropy (6.5-7.5)
      -> review if time allows
  P4  below 6.5
      -> almost certainly ordinary content
  DONE  zero-length or unreadable-after-retry

Outputs a CSV register plus a console summary with per-priority counts.
No file content is modified; read-only throughout.

Usage:
  python3 entropy_triage.py /path/to/scan --csv triage.csv
  python3 entropy_triage.py /mnt/evidence --min-size 512 --ext-mismatch-only

Developed for MSc DFIR casework; AI-assisted development, all dispositions
verified against independent tools before reliance.
"""

import argparse
import csv
import math
import os
import sys

# Minimal magic table: signature -> implied family
MAGICS = [
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF8", "gif"),
    (b"BM", "bmp"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"MZ", "pe"),
    (b"%PDF", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"AOLVM100", "pfc"),
]

EXT_FAMILY = {
    ".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".gif": "gif",
    ".bmp": "bmp", ".zip": "zip", ".exe": "pe", ".dll": "pe",
    ".pdf": "pdf", ".doc": "ole", ".xls": "ole", ".ppt": "ole",
    ".rar": "rar", ".gz": "gzip", ".7z": "7z",
}

P1_FLOOR, P3_FLOOR = 7.5, 6.5


def shannon_entropy(buf: bytes) -> float:
    """Bits per byte; 0.0 (uniform) to 8.0 (random/encrypted)."""
    if not buf:
        return 0.0
    counts = [0] * 256
    for byte in buf:
        counts[byte] += 1
    total = len(buf)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def magic_of(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError:
        return None
    for sig, fam in MAGICS:
        if head.startswith(sig):
            return fam
    return None


def file_entropy(path: str, cap: int = 32 * 1024 * 1024) -> float:
    """Entropy of the file (first `cap` bytes for large files)."""
    with open(path, "rb") as fh:
        return shannon_entropy(fh.read(cap))


def classify(ent: float, magic: str | None, ext_fam: str | None) -> str:
    if ent >= P1_FLOOR:
        if magic is None or (ext_fam and magic != ext_fam):
            return "P1"
        return "P2"
    if ent >= P3_FLOOR:
        return "P3"
    return "P4"


def main() -> int:
    ap = argparse.ArgumentParser(description="Entropy sweep and concealment triage")
    ap.add_argument("root", help="directory tree to scan")
    ap.add_argument("--csv", default="entropy_triage.csv", help="output register")
    ap.add_argument("--min-size", type=int, default=1, help="skip smaller files")
    args = ap.parse_args()

    rows, counts = [], {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "DONE": 0}
    for dirpath, _dirs, files in os.walk(args.root):
        for name in sorted(files):
            path = os.path.join(dirpath, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size < args.min_size:
                counts["DONE"] += 1
                continue
            try:
                ent = file_entropy(path)
                magic = magic_of(path)
            except OSError:
                counts["DONE"] += 1
                continue
            ext = os.path.splitext(name)[1].lower()
            ext_fam = EXT_FAMILY.get(ext)
            prio = classify(ent, magic, ext_fam)
            counts[prio] += 1
            rows.append({
                "path": os.path.relpath(path, args.root),
                "size": size,
                "entropy": f"{ent:.3f}",
                "magic": magic or "none",
                "ext": ext or "none",
                "mismatch": "yes" if (ext_fam and magic and magic != ext_fam) else "no",
                "priority": prio,
            })

    rows.sort(key=lambda r: (r["priority"], -float(r["entropy"])))
    with open(args.csv, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else
                                ["path", "size", "entropy", "magic", "ext", "mismatch", "priority"])
        writer.writeheader()
        writer.writerows(rows)

    total = sum(counts.values())
    print(f"Scanned {total} files under {args.root}")
    for prio in ("P1", "P2", "P3", "P4", "DONE"):
        print(f"  {prio:4s}: {counts[prio]}")
    print(f"Register written to {args.csv}")
    print("Reminder: 'encrypted' is a property to be resolved, not a finding — "
          "work every P1 to a disposition.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
