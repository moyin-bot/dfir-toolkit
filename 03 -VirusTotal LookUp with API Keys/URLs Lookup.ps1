[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$UrlCsv = "$env:USERPROFILE\Desktop\Test\urls.csv"
$OutCsv = "$env:USERPROFILE\Desktop\Test\url_reputation.csv"

$sec    = Read-Host -Prompt 'Paste your NEW VT API key (input hidden)' -AsSecureString
$ApiKey = [System.Net.NetworkCredential]::new('', $sec).Password
Remove-Variable sec

# Reads a CSV of URLs (either with a header like "URL" or a single column of URLs)
$rawRows = Import-Csv -LiteralPath $UrlCsv
$urls = @()

foreach ($row in $rawRows) {
    $val = ($row.PSObject.Properties.Value | Select-Object -First 1)
    if ($val) {
        $clean = $val.ToString().Trim()
        if ($clean -match '^https?://') {
            $urls += $clean
        }
    }
}

$urls = $urls | Select-Object -Unique

Write-Host "Loaded $($urls.Count) unique URLs." -ForegroundColor Cyan
if ($urls.Count -eq 0) { Write-Host "Nothing to do — check the URL CSV file." -ForegroundColor Red; return }

$results = @()
$i = 0

foreach ($u in $urls) {
    $i++
    Write-Progress -Activity "Querying VirusTotal URLs" -Status "$i / $($urls.Count)"

    # VirusTotal v3 /urls/{id} uses unpadded Base64URL-encoded UTF-8 URL
    $bytes  = [System.Text.Encoding]::UTF8.GetBytes($u)
    $urlId  = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    try {
        $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/urls/$urlId" `
            -Headers @{ 'x-apikey' = $ApiKey } -Method Get -ErrorAction Stop
        $a = $r.data.attributes
        $s = $a.last_analysis_stats
        $results += [PSCustomObject]@{
            Reputation = $a.reputation
            URL        = $u
            Malicious  = $s.malicious
            Suspicious = $s.suspicious
            Undetected = $s.undetected
            Harmless   = $s.harmless
            FinalURL   = $a.last_final_url
            Title      = $a.title
            Status     = 'Found'
        }
    }
    catch {
        $code = $_.Exception.Response.StatusCode.value__
        Write-Host "  [$code] $u" -ForegroundColor Yellow
        $results += [PSCustomObject]@{
            Reputation = $null
            URL        = $u
            Malicious  = $null
            Suspicious = $null
            Undetected = $null
            Harmless   = $null
            FinalURL   = $null
            Title      = $null
            Status     = if ($code -eq 404) {'NotFound'} elseif ($code -eq 429) {'RateLimited'} else {"Error $code"}
        }
    }

    Start-Sleep -Seconds 16
}

$results | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "Rows written: $($results.Count)" -ForegroundColor Green
Write-Host "Saved: $OutCsv" -ForegroundColor Green
$results | Format-Table -AutoSize
