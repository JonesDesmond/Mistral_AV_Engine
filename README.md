# Mistral_AV_Engine

AegisAV — a modular, defensive Windows antivirus / antimalware desktop application in C# (.NET 11, WPF).
It combines official ClamAV signature databases, a static PE heuristic analyzer, optional YARA rules,
user-mode real-time protection, and an encrypted quarantine vault.

> Defensive-use tool for protecting your own endpoints. Run it only on machines you own or are authorized to administer.

## Architecture

```
AegisAV.sln
├── src/
│   ├── AegisAV.Shared/     Shared models + named-pipe IPC protocol (net11.0)
│   ├── AegisAV.Engine/     Scanning engine (net11.0-windows)
│   │   ├── Crypto/           streaming MD5/SHA-1/SHA-256 hashing
│   │   ├── Signatures/       .hdb/.hsb hash sets + .ndb/.ldb hex-pattern matcher, built-in EICAR sigs
│   │   ├── Pe/               PE header parser: entropy, sections, imports, extension masquerading
│   │   ├── Yara/             YARA integration via P/Invoke into native libyara.dll, graceful fallback
│   │   ├── Scanning/         Quick / Full / Custom multi-threaded scanner, exclusions, locked-file handling
│   │   ├── Quarantine/       AES-256-GCM encrypted vault + SQLite metadata (restore / delete)
│   │   ├── Audit/            SQLite detection history
│   │   └── Watch/            FileSystemWatcher guard, WMI process monitor, persistence audit
│   ├── AegisAV.Updater/    ClamAV CVD downloader (User-Agent CVDUPDATE/1.0) + 512-byte-header/tar.gz unpacker
│   ├── AegisAV.Service/    Windows background service: real-time protection + pipe server for the GUI
│   └── AegisAV.App/        WPF dark-mode dashboard + system tray icon and balloon notifications
├── tests/AegisAV.Tests/    xUnit tests (hex matcher, CVD parse/extract, EICAR end-to-end, PE, quarantine)
└── tools/                  eicar-test.ps1, install-service.ps1
```

Data lives in `%ProgramData%\AegisAV\` (`db\`, `Quarantine\`, `rules\`, `aegis.db`).
The GUI talks to the background service over the named pipe `AegisAV.Service.Pipe`
(JSON-lines: `subscribe`, `setShield`, `scan`, `threat`, `status`, `scanProgress`, `scanDone`).
If the service is not running, the GUI runs the same engine in-process.

## Build & run (Windows 10/11, x64)

1. Install the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0) (the Windows Desktop workload is included with the SDK for WPF).
2. Clone and build:
   ```powershell
   git clone https://github.com/JonesDesmond/Mistral_AV_Engine.git
   cd Mistral_AV_Engine
   dotnet build AegisAV.sln -c Release
   dotnet run --project src/AegisAV.App -c Release
   ```
   (or open `AegisAV.sln` in Visual Studio 2022 and press F5)
3. Run the tests:
   ```powershell
   dotnet test tests/AegisAV.Tests -c Release
   ```
4. Optional — install the background service (admin):
   ```powershell
   dotnet publish src/AegisAV.Service -c Release -o C:\AegisAV
   powershell -ExecutionPolicy Bypass -File tools\install-service.ps1
   ```

## Using the app

- **Dashboard** — protection status (Protected / At Risk), Real-Time Shield toggle, quick/full/custom scans with live progress.
- **Updates** — *Update Database* downloads `main.cvd`, `daily.cvd` (falls back to `daily.cld`), `bytecode.cvd`
  from `https://database.clamav.net` (or any custom mirror URL) with a `CVDUPDATE/1.0` User-Agent, shows a progress
  bar, verifies the `ClamAV-VDB` header, strips the 512-byte CVD header, decompresses the internal `.tar.gz`, and
  installs the raw signature files. Last-updated timestamp and total signature count are shown.
- **Quarantine** — detected files are AES-256-GCM encrypted (per-file key, DPAPI-protected), moved to
  `%ProgramData%\AegisAV\Quarantine` with a locked-down ACL, the original is deleted, and metadata
  (original path, threat name, SHA-256, timestamp) is stored in SQLite. Restore or permanently delete from the UI.
- **Detection History** — every detection with kind (Signature / Heuristic / Yara) and action taken.
- **System tray** — icon with Open / Toggle Shield / Exit; balloon toast when a threat is blocked.

### Scan modes
- **Quick** — running process executables, persistence entries (Run keys, Startup folders, services, scheduled tasks), Downloads/Desktop/Temp.
- **Full** — all fixed drives, multi-threaded, with exclusion list and locked-file tolerance.
- **Custom** — drag-and-drop style folder picker (Ctrl for multiple).

### Real-time protection (off by default)
Nothing is scanned automatically: the shield starts OFF and scans run only when you click Quick/Full/Custom Scan (or explicitly enable the Real-Time Shield toggle).
- File-system guard watches Downloads, Desktop, Temp, and Startup folders (`FileSystemWatcher` / `ReadDirectoryChangesW`) and scans new/changed files automatically.
- Process monitor uses WMI `Win32_ProcessStartTrace`; matching processes are hashed and terminated (requires the service/GUI to run elevated).
- Persistence scanner audits `HKCU/HKLM ...\CurrentVersion\Run`, Startup folders, auto-start services, and scheduled tasks.

### Explorer right-click: "Scan with AegisAV"
```powershell
dotnet build AegisAV.sln -c Release
powershell -ExecutionPolicy Bypass -File tools\install-context-menu.ps1
# right-click any file/folder/drive in Explorer -> "Scan with AegisAV"
# remove again with: tools\remove-context-menu.ps1
```
Installs a per-user (HKCU, no admin) context-menu entry that launches `AegisAV.exe --scan <path>`, which opens the dashboard and immediately runs a Custom scan on the selected item. On Windows 11 the entry appears under **Show more options** in the right-click menu. You can also install/remove it from the app: **Settings -> Integrations & debugging**. If the menu entry seems missing, check the debug log (Settings -> Open debug log) - it records the exe path and startup args.

### YARA
Drop custom rules as `*.yar` files into `%ProgramData%\AegisAV\rules\`. They are compiled at startup and applied to every scanned file. YARA uses the native `libyara.dll` (x64) placed next to the executable or on PATH via P/Invoke; if it is not found, YARA scanning is disabled automatically.

## Safe testing with EICAR

The [EICAR test string](https://www.eicar.org/download-anti-malware-testfile/) is a harmless 68-byte file that every AV engine detects. **First add the Defender exclusion below** (otherwise Defender blocks access to the EICAR file itself). The automated unit tests use a synthetic hash instead of the EICAR content so they run without any exclusion:

```powershell
powershell -ExecutionPolicy Bypass -File tools\eicar-test.ps1
# then in the app: Scan File / Folder... -> select eicar-test.txt
# expected: "Eicar.Test-File" detected and quarantined
```

AegisAV also ships the EICAR MD5/SHA-1/SHA-256 hashes as built-in signatures, so detection works even before the first database update.

## Windows Defender exclusions during development

Defender will flag the EICAR test file and possibly the dev folder. Add exclusions (admin):

```powershell
Add-MpPreference -ExclusionPath "C:\dev\Mistral_AV_Engine"
Add-MpPreference -ExclusionPath "$env:TEMP"
Add-MpPreference -ExclusionProcess "C:\dev\Mistral_AV_Engine\src\AegisAV.App\bin\Release\net11.0-windows\AegisAV.exe"
```

Remove them after testing: `Remove-MpPreference -ExclusionPath ...`

## Settings & debug log
The **Settings** page (sidebar) controls the mirror URL, scan limits (max file size, throttle, threads), heuristic threshold, exclusions, auto-quarantine and YARA toggles - persisted to `settings.json` in the data folder. **Open debug log** reveals `<dataDir>\debug.log`, a timestamped log of startup, updates, scans, threats and errors; attach it when reporting a problem.

## Security notes

- The quarantine encryption key is wrapped with Windows DPAPI (`DataProtectionScope.CurrentUser`); only the same user on the same machine can restore.
- The WMI process monitor and service installation require elevation; the file-system guard works for the user's own folders without admin.
- All scanning is local; the only network traffic is the signature download to the configured ClamAV mirror.
