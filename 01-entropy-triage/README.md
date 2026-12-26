# entropy-triage

Shannon-entropy sweep that triages a directory tree of carved or extracted files
into priority buckets, so examination effort goes to the files that actually
need it. Built for dead-forensics casework where a single image can yield
thousands of recovered files and "look at everything" is not a plan.

## What it does

- Walks a directory tree and computes whole-file Shannon entropy.
- Identifies each file by magic bytes (not by extension) using a built-in
  signature table.
- Flags extension/magic mismatches — the classic hidden-file tell.
- Assigns a triage priority and writes a CSV register suitable for an
  examination log.

## Priority model

| Priority | Rule | Meaning |
|----------|------|---------|
| P1 | entropy ≥ 7.5 and (no magic **or** magic/extension mismatch) | encrypted/compressed blob or disguised file — work these first |
| P2 | entropy ≥ 7.5 with valid, matching magic | legitimately compressed/encrypted container (zip, png, …) |
| P3 | 6.5 ≤ entropy < 7.5 | mixed content — review if time allows |
| P4 | entropy < 6.5 | ordinary content |
| DONE | disposition recorded | resolved |

A finding of high entropy is a *property to be resolved*, not a conclusion —
every P1 must be worked to a disposition (identified container, recovered
plaintext, or genuinely unknown).

## Usage

```bash
python3 entropy_triage.py <root_directory> --csv register.csv [--min-size 64]
```

Sample output:

```
Scanned 5 files under /case/carved
  P1  : 2
  P2  : 1
  P3  : 0
  P4  : 2
Register written to register.csv
```

The register records `path,size,entropy,magic,ext,mismatch,priority` per file.

## Requirements

Python 3.8+, standard library only.

## Notes

Developed for MSc Digital Forensics casework. AI-assisted development; all
outputs verified against independent tools (entropy values cross-checked with
`binwalk -E` / `ent`, magic typing against `file`).
