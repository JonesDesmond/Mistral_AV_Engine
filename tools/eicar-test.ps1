# Creates the standard EICAR test file (68 bytes, harmless, detected by every antivirus).
# Use it to check AegisAV end to end: Scan -> Scan files -> pick this file.
# Expected: "Win.Test.EICAR_HDB-1" (ClamAV's name for it) is found and AegisAV asks what to do.
# Note: Windows Defender may remove the file before AegisAV sees it; add a temporary exclusion if needed.
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$path = Join-Path (Get-Location) 'eicar-test.txt'
[System.IO.File]::WriteAllText($path, $eicar, [System.Text.Encoding]::ASCII)
Write-Host "EICAR test file written to $path ($((Get-Item $path).Length) bytes)."
