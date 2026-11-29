# Creates the standard EICAR test file (68 bytes, harmless, detected by every AV engine).
# Use it to verify AegisAV end-to-end: run a Custom scan on the folder containing this file.
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$path = Join-Path (Get-Location) 'eicar-test.txt'
[System.IO.File]::WriteAllText($path, $eicar, [System.Text.Encoding]::ASCII)
Write-Host "EICAR test file written to $path ($((Get-Item $path).Length) bytes)."
Write-Host "Now run AegisAV -> Scan File / Folder and select this file. Expected: 'Eicar.Test-File' is detected and quarantined."
