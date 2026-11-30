; AegisAV installer (Inno Setup 6).  Build with installer\build-installer.ps1, which publishes
; the app + service, downloads ClamAV and the VC++ runtime, then runs ISCC with these defines:
;   /DAppVersion=2.0.0  /DSourceDir=<repo>\out
#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\out"
#endif

[Setup]
AppId={{6C1F7F2E-6E3B-4C55-9C0B-AE61D5A0A7B1}
AppName=AegisAV
AppVersion={#AppVersion}
AppVerName=AegisAV {#AppVersion}
AppPublisher=AegisAV
AppPublisherURL=https://github.com/JonesDesmond/Mistral_AV_Engine
DefaultDirName={autopf}\AegisAV
DefaultGroupName=AegisAV
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
WizardStyle=modern
SetupIconFile=..\src\AegisAV.App\Assets\aegis.ico
UninstallDisplayIcon={app}\AegisAV.exe
UninstallDisplayName=AegisAV
OutputDir={#SourceDir}\installer
OutputBaseFilename=AegisAV-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
LicenseFile=license.txt

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "contextmenu"; Description: "Add ""Scan with AegisAV"" to the File Explorer right-click menu"; GroupDescription: "Integration:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Dirs]
; shared data folder: the service runs as SYSTEM, the app as the signed-in user
Name: "{commonappdata}\AegisAV"; Permissions: users-modify

[Files]
Source: "{#SourceDir}\publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\clamav\*"; DestDir: "{app}\clamav"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\redist\vc_redist.x64.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\AegisAV"; Filename: "{app}\AegisAV.exe"
Name: "{autodesktop}\AegisAV"; Filename: "{app}\AegisAV.exe"; Tasks: desktopicon

[Registry]
; machine-wide Explorer menu (the app can also add a per-user one from Settings)
Root: HKA; Subkey: "Software\Classes\*\shell\AegisAV"; ValueType: string; ValueName: ""; ValueData: "Scan with AegisAV"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AegisAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\AegisAV.exe"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\AegisAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\AegisAV.exe"" --scan ""%1"""; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisAV"; ValueType: string; ValueName: ""; ValueData: "Scan with AegisAV"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\AegisAV.exe"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\AegisAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\AegisAV.exe"" --scan ""%1"""; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Drive\shell\AegisAV"; ValueType: string; ValueName: ""; ValueData: "Scan with AegisAV"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Drive\shell\AegisAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\AegisAV.exe"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Drive\shell\AegisAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\AegisAV.exe"" --scan ""%1"""; Tasks: contextmenu

[Run]
Filename: "{tmp}\vc_redist.x64.exe"; Parameters: "/install /quiet /norestart"; StatusMsg: "Installing the Microsoft Visual C++ runtime..."; Flags: waituntilterminated; Check: VCRedistNeeded
Filename: "{sys}\sc.exe"; Parameters: "create AegisAV binPath= ""\""{app}\AegisAV.Service.exe\"""" start= auto DisplayName= ""AegisAV Protection"""; Flags: runhidden waituntilterminated; StatusMsg: "Installing the protection service..."
Filename: "{sys}\sc.exe"; Parameters: "description AegisAV ""Real-time protection, automatic virus definition updates and scheduled scans for AegisAV."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure AegisAV reset= 86400 actions= restart/60000/restart/60000/restart/300000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start AegisAV"; Flags: runhidden waituntilterminated; StatusMsg: "Starting protection..."
Filename: "{app}\AegisAV.exe"; Description: "Open AegisAV"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "stop AegisAV"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete AegisAV"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"
Filename: "{app}\AegisAV.exe"; Parameters: "--cleanup"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "UserCleanup"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\clamav"

[Code]
function VCRedistNeeded: Boolean;
var
  Installed: Cardinal;
begin
  Result := not (RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', Installed) and (Installed = 1));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // upgrading: stop the old service (and its clamd) so files can be replaced
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop AegisAV', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(3000);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete AegisAV', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM clamd.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if MsgBox('Also delete AegisAV''s data (quarantined files, history, virus definitions and settings)?',
              mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{commonappdata}\AegisAV'), True, True, True);
  end;
end;
