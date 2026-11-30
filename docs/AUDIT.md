# Audit of v1 and what changed in v2

v1 tried to *re-implement* ClamAV: it downloaded ClamAV's signature files and matched a small
subset of them with its own engine. That caused most of the problems below. v2 uses the real
ClamAV engine (`clamd` + `freshclam`) and keeps AegisAV's value: the UI, safety rules, quarantine,
history, tray and service.

## 1. Everything was detected as a threat

| v1 problem | v2 |
|---|---|
| `.ldb` logical signatures split into sub-patterns, each matched on its own (4-byte fragments matched normal files) | ClamAV evaluates its own signatures (logical expressions, offsets, target types, alternatives, negations, bytecode) |
| `.ndb` offsets (`EP+n`, `EOF-n`, ...) and target types ignored; unknown hex syntax silently dropped | same as above |
| `.fp/.sfp/.ign/.ign2` false-positive lists not loaded | handled by ClamAV |
| PE heuristic flagged installers and ordinary programs (common APIs, compressed resources) | heuristic rewritten: only rare injection APIs, entropy only on executable sections, correct import table (`OriginalFirstThunk`); **off by default**, results are low-confidence and never acted on automatically |
| YARA matches from parallel scans shared one list | per-scan match list via callback `userData` |

## 2. Dangerous behaviour

| v1 problem | v2 |
|---|---|
| auto-quarantine on by default, deleting user and system files | default is **Ask me**; settings from v1 are migrated to the safe defaults once |
| Windows / Program Files / signed files could be removed | never quarantined automatically; explicit "Quarantine anyway" confirmation |
| downloaded databases not verified | `freshclam` verifies digital signatures |
| failed delete still reported as "quarantined" | quarantine is rolled back and the reason is explained unless the original is really gone |
| restored files re-detected immediately | restore adds the file's hash to the allow list; "It's safe" button + Allowed files page |
| permanent delete without confirmation | confirmation dialogs for every destructive action |

## 3. Real-time protection / service

| v1 problem | v2 |
|---|---|
| shield off→on broke the watcher (cancelled token reused) | guard restartable; watcher errors recreate the watcher; tests cover it |
| service watched SYSTEM's own profile folders | watches every user profile's Downloads/Desktop/Temp/Startup |
| service-quarantined items unrestorable from the app (DPAPI CurrentUser) | DPAPI LocalMachine (v1 items still restorable) |
| app could not write files created by the service | installer/service grant Users modify on the data folder; real write probe before choosing it |
| service ignored user settings; shield state always "off"/"At Risk" | settings shared and reloaded; shield state persisted; real status pushed to the app |
| pipe open to everyone, interleaved writes | pipe ACL (SYSTEM, Administrators, interactive users; network denied), one write lock per client |

## 4. Scanner / updater

| v1 problem | v2 |
|---|---|
| exclusions with capital letters never matched | case-insensitive; folder prefix, `*.ext` and text exclusions; tests |
| linear pattern search with exponential backtracking | ClamAV's Aho-Corasick engine |
| multi-GB memory (signature strings, whole files in RAM ×4) | streaming everywhere (INSTREAM chunks, chunked AES-GCM vault) |
| no archive scanning | ZIP/RAR/7z/Office/PDF handled by ClamAV |
| "up to date" check broken → main.cvd re-downloaded every time → CDN bans | `freshclam` incremental updates; failures back off for an hour |
| impersonated the `cvdupdate` User-Agent | `freshclam` identifies itself |
| skipped files without reason | per-reason counts (in use, access denied, too large, cloud-only, ...) shown after each scan |
| junction loops / OneDrive files downloaded during scans | reparse-point folders not followed; online-only files skipped |

## 5. App

| v1 problem | v2 |
|---|---|
| Explorer "Scan with AegisAV" did nothing (`MainWindow` null at startup) | window created explicitly; arguments handled |
| every right-click started a new copy | single instance; arguments forwarded to the running copy |
| UI froze while loading signatures | no in-process signature loading; engine starts in the background with visible status |
| no cancel, progress bar never moved | pause/resume/stop; real percentage + time left once the file count is known |
| quarantine page empty until "Refresh" | lists refresh automatically |
| closing hid the window silently | one-time tray notification explaining it |
| stack traces and exception names shown to users | plain-language messages; details go to `debug.log` (rotated) |
| raw bytes / True/False / mislabelled UTC times, hashes in the UI | friendly sizes and dates; technical details behind an expander |
| status "Protected" with no definitions | status considers definitions, engine, real-time state and pending threats, with a one-click fix |

## 6. Hygiene

- tests rewritten around the new design, incl. a protocol-accurate fake `clamd`, clean-files-produce-zero-detections, migrations, quarantine rollback;
- the scanner was also verified against a real ClamAV 1.5.4 `clamd` started with AegisAV's generated config;
- installer (Inno Setup) bundling ClamAV, the VC++ runtime and the service; tagged releases build it in CI;
- `.gitignore`, shared `Directory.Build.props`, app manifest (per-monitor DPI, long paths), app icon.
