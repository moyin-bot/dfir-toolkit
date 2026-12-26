<#
.SYNOPSIS
    Invoke-VtUrlSweep.ps1 — bulk, read-only VirusTotal v3 reputation sweep for URLs
    extracted during an examination.

.DESCRIPTION
    Reads URLs (one per line, or a CSV column) and queries the VirusTotal v3
    /urls/{id} endpoint for each, writing a CSV register of vendor verdicts.

    Design rules for evidential use:
      * READ-ONLY: only GET requests. Nothing is submitted for analysis;
        no URLs, files or personal data are uploaded.
      * Every request and error is logged; the register records capture time
        because reputation data is point-in-time.
      * Free API keys are rate-limited (4 requests/minute); -DelaySeconds
        paces the sweep and HTTP 429 responses are retried once after a pause.

.PARAMETER ApiKey
    VirusTotal v3 API key (passed as x-apikey header).

.PARAMETER InputFile
    Text file with one URL per line, or CSV — see -UrlColumn.

.PARAMETER UrlColumn
    Optional CSV column name containing the URLs.

.PARAMETER OutputCsv
    Destination register (default url_reputation.csv).

.PARAMETER DelaySeconds
    Pause between requests (default 16, keeps a free key inside its quota).

.EXAMPLE
    .\Invoke-VtUrlSweep.ps1 -ApiKey $env:VT_API_KEY -InputFile urls.txt
    .\Invoke-VtUrlSweep.ps1 -ApiKey $env:VT_API_KEY -InputFile export.csv -UrlColumn url

    Developed for MSc DFIR casework; results reconciled against the web
    interface before reliance.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$ApiKey,
    [Parameter(Mandatory = $true)] [string]$InputFile,
    [string]$UrlColumn,
    [string]$OutputCsv = "url_reputation.csv",
    [int]$DelaySeconds = 16
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-VtUrlId([string]$Url) {
    # VT v3 addresses a URL by the base64url encoding of the URL string
    # itself, with padding stripped.
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Url))
    return $b64.TrimEnd("=").Replace("+", "-").Replace("/", "_")
}

# --- read inputs -------------------------------------------------------------
$urls = @()
if ($UrlColumn) {
    $urls = (Import-Csv $InputFile) | ForEach-Object { $_.$UrlColumn } |
            Where-Object { $_ -match '^https?://' }
}
else {
    $urls = Get-Content $InputFile | ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '^https?://' }
}
$urls = $urls | Select-Object -Unique
Write-Host "[+] $($urls.Count) unique URLs queued from $InputFile"

$headers = @{ "x-apikey" = $ApiKey; "Accept" = "application/json" }
$rows = New-Object System.Collections.Generic.List[object]
$capture = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

foreach ($url in $urls) {
    $id = Get-VtUrlId $url
    $record = [ordered]@{
        url = $url; captured_utc = $capture
        harmless = $null; malicious = $null; suspicious = $null
        undetected = $null; reputation = $null; last_analysis_date = $null
        status = ""
    }
    try {
        $resp = Invoke-RestMethod -Method Get -Headers $headers `
                  -Uri "https://www.virustotal.com/api/v3/urls/$id" -TimeoutSec 30
        $stats = $resp.data.attributes.last_analysis_stats
        $record.harmless   = $stats.harmless
        $record.malicious  = $stats.malicious
        $record.suspicious = $stats.suspicious
        $record.undetected = $stats.undetected
        $record.reputation = $resp.data.attributes.reputation
        if ($resp.data.attributes.last_analysis_date) {
            $record.last_analysis_date = (Get-Date "1970-01-01Z").AddSeconds(
                $resp.data.attributes.last_analysis_date).ToString("yyyy-MM-dd")
        }
        $record.status = "ok"
        Write-Host ("[ok] {0}  mal={1} sus={2}" -f $url, $stats.malicious, $stats.suspicious)
    }
    catch {
        $code = $null
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($code -eq 429) {
            Write-Warning "[429] quota hit — pausing 65s then retrying once: $url"
            Start-Sleep -Seconds 65
            try {
                $resp = Invoke-RestMethod -Method Get -Headers $headers `
                          -Uri "https://www.virustotal.com/api/v3/urls/$id" -TimeoutSec 30
                $stats = $resp.data.attributes.last_analysis_stats
                $record.harmless = $stats.harmless; $record.malicious = $stats.malicious
                $record.suspicious = $stats.suspicious; $record.undetected = $stats.undetected
                $record.status = "ok-after-retry"
            }
            catch { $record.status = "error-after-retry: $code" }
        }
        elseif ($code -eq 404) { $record.status = "not-in-vt" }
        else { $record.status = "error: $code" }
        if ($record.status -ne "ok-after-retry") {
            Write-Host ("[{0}] {1}" -f $record.status, $url)
        }
    }
    $rows.Add([pscustomobject]$record)
    Start-Sleep -Seconds $DelaySeconds
}

$rows | Export-Csv -NoTypeInformation -Path $OutputCsv
$flagged = ($rows | Where-Object { $_.malicious -gt 0 -or $_.suspicious -gt 0 }).Count
Write-Host "[+] $($rows.Count) results -> $OutputCsv ($flagged with vendor flags)"
Write-Host "[i] Point-in-time data: record the capture date when citing this register."
