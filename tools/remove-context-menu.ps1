# Removes the per-user "Scan with AegisAV" Explorer context menu entries.
foreach ($key in @("*\shell\AegisAV", "Directory\shell\AegisAV", "Directory\Background\shell\AegisAV", "Drive\shell\AegisAV")) {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree("Software\Classes\$key", $false)
}
Write-Host "Removed 'Scan with AegisAV' context menu entries."
