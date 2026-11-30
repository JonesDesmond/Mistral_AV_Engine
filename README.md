# AegisAV

**A simple, friendly antivirus for Windows, built on the open-source [ClamAV®](https://www.clamav.net/) engine.**
Made for people who don't want to touch a command line: install it, and it keeps your PC protected.

- **Real-time protection**: new downloads, files on your desktop and newly started programs are checked automatically.
- **One-click scans**: Quick scan, Full scan, or pick a file/folder/USB stick. You can also right-click anything in File Explorer and choose *Scan with AegisAV*.
- **You stay in control**: when something is found, AegisAV explains it in plain language and asks what to do: *Quarantine*, *It's safe* or *Dismiss*. Windows files and signed programs are never removed without your explicit confirmation.
- **Safe quarantine**: quarantined files are encrypted so they can't run, and can be restored with one click.
- **Automatic updates**: virus definitions update themselves every few hours (via ClamAV's own `freshclam`, which verifies their digital signatures). An optional weekly scan runs in the background.
- **Modern Windows look**: light/dark theme that follows Windows, tray icon, native notifications.

## Install (users)

1. Download `AegisAV-Setup-x.y.z.exe` from the [Releases](https://github.com/JonesDesmond/Mistral_AV_Engine/releases) page.
2. Run it and click *Next* a few times. The installer sets up everything, including ClamAV and the background service.
3. AegisAV opens and downloads the virus definitions (about 200 MB, only the first time). When the status says **You're protected**, you're done.

AegisAV lives in the tray next to the clock: closing the window keeps protection running. Right-click the shield icon to exit.

> No antivirus catches everything. Keep Windows and your apps updated and keep backups of important files.

## How it works

```
 ┌──────────────── AegisAV.exe (WPF app, runs as you) ────────────────┐
 │ Home · Scan · Quarantine · History · Settings      tray + alerts   │
 └───────┬───────────────────────────────┬──────────────────────────┬─┘
         │ scans (clamd INSTREAM)         │ named pipe (status,      │ shared data
         ▼                                │ threats, shield on/off)   │ %ProgramData%\AegisAV
 ┌───────────────┐   supervises   ┌──────┴──────────────────────┐    │ (settings, history,
 │ clamd.exe     │◄───────────────│ AegisAV.Service (SYSTEM)    │◄───┘  quarantine, defs)
 │ ClamAV engine │                │ real-time guard · scheduler │
 └───────────────┘                │ freshclam.exe updates       │
                                  └─────────────────────────────┘
```

- **Detection** is done by ClamAV's `clamd` (archives, documents, PE files, PUA, bytecode signatures, false-positive lists: the real engine, not a re-implementation). AegisAV talks to it over `127.0.0.1` using the documented `IDSESSION`/`INSTREAM` protocol.
- **Updates** are done by ClamAV's `freshclam` with a generated config (incremental `.cdiff` downloads, signature verification, CDN rate-limit handling).
- **The service** keeps `clamd` running, watches every user's Downloads/Desktop/Temp/Startup folders, blocks known-malicious programs at launch, updates definitions and runs the scheduled scan. Without the service (portable/dev use) the app does the same while it is open.
- Optional extras: your own **YARA** rules (`%ProgramData%\AegisAV\rules\*.yar`, needs `libyara.dll`) and a **low-confidence PE heuristic** (off by default; never acts automatically).

## Project layout

```
AegisAV.sln
├── src/AegisAV.Shared    settings, shared state, models, pipe protocol, friendly error messages
├── src/AegisAV.Engine    ClamAV integration (clamd client/host, freshclam runner, config, CVD headers),
│                         scanner + scan policy, threat handling, quarantine vault (AES-GCM, chunked),
│                         allow list, detection history, real-time guard, scheduler, Authenticode check
├── src/AegisAV.Service   Windows service: engine supervision, real-time protection, schedule, secured pipe
├── src/AegisAV.App       WPF app (WPF-UI Fluent design, MVVM), tray icon, single instance
├── tests/AegisAV.Tests   xUnit tests, including a fake clamd that speaks the real protocol
├── installer/            Inno Setup script + build script (bundles ClamAV and the VC++ runtime)
└── tools/                developer helpers (service install, EICAR test file, context menu)
```

## Build (developers)

Requirements: Windows 10/11 x64, [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0).

```powershell
dotnet build AegisAV.sln -c Release
dotnet test tests/AegisAV.Tests -c Release
```

To run the app from source you need ClamAV binaries: either install ClamAV to `C:\Program Files\ClamAV`, or put `clamd.exe`/`freshclam.exe` (and their DLLs) in `src\AegisAV.App\bin\Release\net11.0-windows\clamav\`. Then:

```powershell
dotnet run --project src/AegisAV.App -c Release
```

Without the service, the app hosts `clamd` itself and runs real-time protection while it's open. To test the service locally see `tools/install-service.ps1`.

### Build the installer

```powershell
choco install innosetup        # once
.\installer\build-installer.ps1
```

The script publishes self-contained builds (no .NET install needed on users' PCs), downloads the official ClamAV Windows package from ClamAV's GitHub releases (rejecting it unless its SHA-256 matches the pinned value) and the Microsoft VC++ runtime (Authenticode-checked), and produces `out\installer\AegisAV-Setup-<version>.exe`.
Every push to `main` builds the installer in CI (see the run's *Artifacts*); pushing a tag like `v2.1.0` also attaches it to a GitHub release.

### Other SDK versions

All projects take their target framework from `Directory.Build.props`. To compile-check with an older SDK:
`dotnet build -p:AegisTfm=net10.0 -p:AegisExtVersion=10.0.0`.

## Data and privacy

Everything stays on your PC in `%ProgramData%\AegisAV` (`db\` definitions, `Quarantine\`, `aegis.db` history/allow list, `settings.json`, `debug.log`). The only network traffic is the definitions download from the ClamAV mirror and (optional, once a day) a check of this project's GitHub releases for a new version. The debug log (Settings → *Open debug log*) records technical details to attach to bug reports.

## Licenses

AegisAV bundles ClamAV (GPLv2, © Cisco Systems, Inc.; ClamAV is a registered trademark of Cisco Systems, Inc. AegisAV is not affiliated with or endorsed by Cisco), [WPF-UI](https://github.com/lepoco/wpfui) (MIT) and [CommunityToolkit.Mvvm](https://github.com/CommunityToolkit/dotnet) (MIT).
