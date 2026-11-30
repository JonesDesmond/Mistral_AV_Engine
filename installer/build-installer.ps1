<#
.SYNOPSIS
  Builds the AegisAV installer (AegisAV-Setup-<version>.exe).

.DESCRIPTION
  1. Publishes the app and the service self-contained for win-x64 (no .NET install needed).
  2. Downloads the official ClamAV Windows build and the Microsoft VC++ runtime.
  3. Compiles installer\AegisAV.iss with Inno Setup 6 (ISCC.exe).

  Requirements: .NET 11 SDK, Inno Setup 6 (https://jrsoftware.org/isinfo.php or `choco install innosetup`).

.EXAMPLE
  .\installer\build-installer.ps1
  .\installer\build-installer.ps1 -ClamAvVersion 1.4.3 -ClamAvSha256 <hash from clamav.net>
#>
param(
    [string]$Version = "",
    [string]$ClamAvVersion = "1.4.3",
    # SHA-256 of clamav-<ver>.win.x64.zip. Strongly recommended: copy it from the ClamAV
    # downloads page (or verify the .sig) so a tampered download is rejected.
    [string]$ClamAvSha256 = "",
    [string]$ClamAvUrl = ""
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$out = Join-Path $root "out"
$downloads = Join-Path $PSScriptRoot "downloads"
New-Item -ItemType Directory -Force -Path $out, $downloads | Out-Null

if (-not $Version) {
    [xml]$props = Get-Content (Join-Path $root "Directory.Build.props")
    $Version = ($props.Project.PropertyGroup | Where-Object { $_.Version } | Select-Object -First 1).Version
}
Write-Host "Building AegisAV $Version" -ForegroundColor Cyan

# 1. publish app + service into one self-contained folder
$publish = Join-Path $out "publish"
if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
foreach ($proj in "src\AegisAV.App\AegisAV.App.csproj", "src\AegisAV.Service\AegisAV.Service.csproj") {
    dotnet publish (Join-Path $root $proj) -c Release -r win-x64 --self-contained true `
        -p:Version=$Version -p:PublishReadyToRun=true -o $publish
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $proj" }
}

# 2a. ClamAV
if (-not $ClamAvUrl) { $ClamAvUrl = "https://www.clamav.net/downloads/production/clamav-$ClamAvVersion.win.x64.zip" }
$clamZip = Join-Path $downloads "clamav-$ClamAvVersion.win.x64.zip"
if (-not (Test-Path $clamZip)) {
    Write-Host "Downloading $ClamAvUrl"
    Invoke-WebRequest -Uri $ClamAvUrl -OutFile $clamZip -UserAgent "AegisAV-build"
}
$actual = (Get-FileHash $clamZip -Algorithm SHA256).Hash
Write-Host "ClamAV zip SHA-256: $actual"
if ($ClamAvSha256) {
    if ($actual -ne $ClamAvSha256.ToUpperInvariant()) { throw "ClamAV download hash mismatch! Expected $ClamAvSha256" }
} else {
    Write-Warning "No -ClamAvSha256 given: compare the hash above with the one published on clamav.net before shipping."
}
$clamDir = Join-Path $out "clamav"
if (Test-Path $clamDir) { Remove-Item $clamDir -Recurse -Force }
$extract = Join-Path $downloads "clamav-extract"
if (Test-Path $extract) { Remove-Item $extract -Recurse -Force }
Expand-Archive $clamZip -DestinationPath $extract
# the zip contains a single top-level folder; flatten it so clamd.exe is at clamav\clamd.exe
$inner = Get-ChildItem $extract -Directory | Select-Object -First 1
$src = if ($inner -and -not (Test-Path (Join-Path $extract "clamd.exe"))) { $inner.FullName } else { $extract }
Copy-Item $src $clamDir -Recurse
foreach ($exe in "clamd.exe", "freshclam.exe") {
    if (-not (Test-Path (Join-Path $clamDir $exe))) { throw "$exe not found in the ClamAV package" }
}
# sample configs are not used (AegisAV generates its own)
Get-ChildItem $clamDir -Filter "*.conf.sample" -Recurse | Remove-Item -Force

# 2b. Visual C++ runtime required by ClamAV
$redist = Join-Path $out "redist"
New-Item -ItemType Directory -Force -Path $redist | Out-Null
$vc = Join-Path $redist "vc_redist.x64.exe"
if (-not (Test-Path $vc)) {
    Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vc_redist.x64.exe" -OutFile $vc -UserAgent "AegisAV-build"
}
$sig = Get-AuthenticodeSignature $vc
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Microsoft") { throw "vc_redist.x64.exe signature is not valid" }

# 3. compile the installer
$iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 not found. Install it from https://jrsoftware.org/isinfo.php (or: choco install innosetup)" }

& $iscc "/DAppVersion=$Version" "/DSourceDir=$out" (Join-Path $PSScriptRoot "AegisAV.iss")
if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }
Write-Host "Installer ready: $(Join-Path $out "installer\AegisAV-Setup-$Version.exe")" -ForegroundColor Green
