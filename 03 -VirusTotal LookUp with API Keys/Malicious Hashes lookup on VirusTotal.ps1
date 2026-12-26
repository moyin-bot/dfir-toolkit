[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$HashFile = "$env:USERPROFILE\Desktop\Test\peovm.txt"
$OutCsv   = "$env:USERPROFILE\Desktop\Test\hash_reputation.csv"

$sec    = Read-Host -Prompt 'Paste your NEW VT API key (input hidden)' -AsSecureString
$ApiKey = [System.Net.NetworkCredential]::new('', $sec).Password
Remove-Variable sec

$hashes = Get-Content -LiteralPath $HashFile |
    Where-Object { $_ -match '^[a-fA-F0-9]{64}$' } |
    ForEach-Object { $_.ToLower() } |
    Select-Object -Unique

Write-Host "Loaded $($hashes.Count) unique SHA256 hashes." -ForegroundColor Cyan
if ($hashes.Count -eq 0) { Write-Host "Nothing to do — fix the hash file." -ForegroundColor Red; return }

$results = @()
$i = 0

foreach ($h in $hashes) {
    $i++
    Write-Progress -Activity "Querying VirusTotal" -Status "$i / $($hashes.Count)"

    try {
        $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$h" `
            -Headers @{ 'x-apikey' = $ApiKey } -Method Get -ErrorAction Stop
        $a = $r.data.attributes
        $s = $a.last_analysis_stats
        $results += [PSCustomObject]@{
            SHA256=$h; Malicious=$s.malicious; Suspicious=$s.suspicious
            Undetected=$s.undetected; Harmless=$s.harmless; Reputation=$a.reputation
            ThreatName=$a.popular_threat_classification.suggested_threat_label
            MeaningfulName=$a.meaningful_name
            Status='Found'
        }
    }
    catch {
        $code = $_.Exception.Response.StatusCode.value__
        Write-Host "  [$code] $h" -ForegroundColor Yellow
        $results += [PSCustomObject]@{
            SHA256=$h; Malicious=$null; Suspicious=$null; Undetected=$null
            Harmless=$null; Reputation=$null; ThreatName=$null
            MeaningfulName=$null
            Status = if ($code -eq 404) {'NotFound'} elseif ($code -eq 429) {'RateLimited'} else {"Error $code"}
        }
    }

    Start-Sleep -Seconds 16
}

$results | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "Rows written: $($results.Count)" -ForegroundColor Green
Write-Host "Saved: $OutCsv" -ForegroundColor Green
$results | Format-Table -AutoSize