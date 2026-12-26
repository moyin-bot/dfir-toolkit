# vt-url-sweep (PowerShell)

Bulk, **read-only** VirusTotal v3 reputation sweep for URLs extracted during an
examination. Produces a CSV register of vendor verdicts with capture
timestamps, suitable for an examination log.

## Why read-only matters

Submitting a URL or file to a scanning service can tip off an operator and
uploads case data to a third party. This script only ever issues `GET`
requests against `/api/v3/urls/{id}` — nothing is submitted, uploaded or
re-analysed. If a URL is unknown to VirusTotal it is recorded as
`not-in-vt` and left alone.

## Features

- Correct VT v3 URL addressing (base64url of the URL, padding stripped).
- Input from a plain text file (one URL per line) or a CSV column.
- Free-key friendly: paces requests (`-DelaySeconds 16` ≈ 4/min quota) and
  retries HTTP 429 once after a 65-second pause.
- Every outcome logged to the register — `ok`, `ok-after-retry`, `not-in-vt`,
  or the HTTP error — because a gap in the register is itself information.
- Records capture time: reputation data is point-in-time and must be cited
  with its date.

## Usage

```powershell
$env:VT_API_KEY = "your-key"
.\Invoke-VtUrlSweep.ps1 -ApiKey $env:VT_API_KEY -InputFile urls.txt
.\Invoke-VtUrlSweep.ps1 -ApiKey $env:VT_API_KEY -InputFile export.csv -UrlColumn url -OutputCsv url_reputation.csv
```

Output columns: `url, captured_utc, harmless, malicious, suspicious,
undetected, reputation, last_analysis_date, status`.

## Requirements

Windows PowerShell 5.1+ or PowerShell 7+. No modules beyond the box.

## Notes

Developed for MSc Digital Forensics casework; register results reconciled
against the VirusTotal web interface before reliance. AI-assisted development,
all outputs verified against independent tools.
