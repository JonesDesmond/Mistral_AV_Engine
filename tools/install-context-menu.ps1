# Adds a per-user "Scan with AegisAV" entry to the Windows Explorer right-click menu
# (files, folders, drives and folder background). Uses HKCU, so no admin needed.
param(
    [string]$ExePath = "$PSScriptRoot\..\src\AegisAV.App\bin\Release\net11.0-windows\AegisAV.exe"
)

if (-not (Test-Path $ExePath)) {
    Write-Error "Exe not found: $ExePath - build first (dotnet build AegisAV.sln -c Release) or pass -ExePath <path-to-AegisAV.exe>"
    exit 1
}
$exe = (Resolve-Path $ExePath).Path
$keys = @(
    "*\shell\AegisAV",
    "Directory\shell\AegisAV",
    "Directory\Background\shell\AegisAV",
    "Drive\shell\AegisAV"
)

foreach ($key in $keys) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Software\Classes\$key")
    $k.SetValue("", "Scan with AegisAV")
    $k.SetValue("Icon", $exe)
    $arg = if ($key -eq "Directory\Background\shell\AegisAV") { '"%V"' } else { '"%1"' }
    $k.CreateSubKey("command").SetValue("", "`"$exe`" --scan $arg")
}

Write-Host "Installed 'Scan with AegisAV' context menu for: files, folders, drives, folder background."
Write-Host "Target exe: $exe"
Write-Host "Right-click any file/folder in Explorer to test. Remove with tools\remove-context-menu.ps1"
