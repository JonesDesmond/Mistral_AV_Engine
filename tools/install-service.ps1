# Developer helper: installs AegisAV.Service as a Windows service from a local publish folder.
# End users don't need this - the installer (installer\build-installer.ps1) does it.
# Run as Administrator. ClamAV (clamd.exe / freshclam.exe) must be in <PublishDir>\clamav
# or in C:\Program Files\ClamAV.
param(
    [string]$PublishDir = "C:\AegisAV"
)

$exe = Join-Path $PublishDir "AegisAV.Service.exe"
if (-not (Test-Path $exe)) {
    Write-Error "Not found: $exe. Publish first: dotnet publish src/AegisAV.Service -c Release -r win-x64 --self-contained -o $PublishDir"
    exit 1
}

if (Get-Service -Name AegisAV -ErrorAction SilentlyContinue) {
    Stop-Service AegisAV -Force -ErrorAction SilentlyContinue
    & sc.exe delete AegisAV | Out-Null
    Start-Sleep -Seconds 2
}
& sc.exe create AegisAV binPath= "`"$exe`"" start= auto DisplayName= "AegisAV Protection"
& sc.exe description AegisAV "Real-time protection, automatic virus definition updates and scheduled scans for AegisAV."
& sc.exe failure AegisAV reset= 86400 actions= restart/60000/restart/60000/restart/300000
& sc.exe start AegisAV
Get-Service AegisAV | Format-Table Name, Status, StartType
