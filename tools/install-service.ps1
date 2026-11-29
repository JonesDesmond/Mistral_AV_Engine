# Installs AegisAV.Service as a Windows service (run as Administrator).
# Default path assumes a Release publish to C:\AegisAV.
param(
    [string]$ExePath = "C:\AegisAV\AegisAV.Service.exe"
)

if (-not (Test-Path $ExePath)) {
    Write-Error "Service executable not found at $ExePath. Publish first: dotnet publish src/AegisAV.Service -c Release -o C:\AegisAV"
    exit 1
}

$svc = Get-Service -Name AegisAV -ErrorAction SilentlyContinue
if ($svc) {
    Stop-Service AegisAV -Force -ErrorAction SilentlyContinue
    & sc.exe delete AegisAV | Out-Null
    Start-Sleep -Seconds 2
}
& sc.exe create AegisAV binPath= "`"$ExePath`"" start= auto DisplayName= "AegisAV Real-Time Protection"
& sc.exe description AegisAV "AegisAV user-mode real-time protection (file system guard + process monitor)"
& sc.exe start AegisAV
Get-Service AegisAV | Format-Table Name, Status, StartType
