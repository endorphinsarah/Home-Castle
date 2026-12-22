; Inno Setup 6 skeleton for the Home Castle PoC. Compile with:  ISCC.exe installer.iss
; Per-user install, no admin needed. It installs ONLY the app folder produced by PyInstaller.
; It does not install nmap, Npcap, WebView2 or the model, and it changes no network settings.
#define MyAppName "Home Castle"
; Fallback version for local builds. CI passes /DMyAppVersion from app/main.py APP_VERSION.
#ifndef MyAppVersion
  #define MyAppVersion "0.1.2"
#endif
#define MyAppExe "HomeCastle.exe"

[Setup]
AppId={{9ABCFF2D-F9A4-48B4-B766-473EC8068267}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Sarah (personal build)
; {localappdata}\Programs stays per-user. {autopf} can land in Program Files and ask for admin.
DefaultDirName={localappdata}\Programs\HomeCastle
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=dist-installer
OutputBaseFilename=HomeCastle-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExe}
; Close a running HomeCastle.exe during install/uninstall so files are not locked.
CloseApplications=force
AppMutex=HomeCastleAppMutex

[Files]
Source: "dist\HomeCastle\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\{#MyAppExe}"; Description: "Start Home Castle"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Runs, results and the model live in %LOCALAPPDATA%\HomeCastle and are NOT deleted on uninstall (they are your data).

[Code]
const WebView2Guid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function WebView2Installed(): Boolean;
var v: String;
begin
  Result := RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', v)
         or RegQueryStringValue(HKLM64, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', v)
         or RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', v);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if not WebView2Installed() then
    MsgBox('Microsoft Edge WebView2 Runtime was not found. Windows 11 normally has it. ' +
           'If the app window stays blank, install it from https://developer.microsoft.com/microsoft-edge/webview2/',
           mbInformation, MB_OK);
end;

procedure MakeUninstallQuiet();
var
  UninstallKey, UninstallString, QuietFlags: String;
begin
  { Per-user install: Apps & Features reads the HKCU uninstall key. }
  UninstallKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#SetupSetting("AppId")}_is1';
  QuietFlags := ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART';
  if not RegQueryStringValue(HKCU, UninstallKey, 'UninstallString', UninstallString) then
    RaiseException('Could not read the Home Castle uninstall command.');
  if Pos('/VERYSILENT', Uppercase(UninstallString)) = 0 then
    UninstallString := UninstallString + QuietFlags;
  if not RegWriteStringValue(HKCU, UninstallKey, 'UninstallString', UninstallString) then
    RaiseException('Could not save the quiet uninstall command.');
  if not RegWriteStringValue(HKCU, UninstallKey, 'QuietUninstallString', UninstallString) then
    RaiseException('Could not save the quiet uninstall command for Windows Settings.');
  if (not RegQueryStringValue(HKCU, UninstallKey, 'UninstallString', UninstallString)) or
     (Pos('/VERYSILENT', Uppercase(UninstallString)) = 0) or
     (Pos('/SUPPRESSMSGBOXES', Uppercase(UninstallString)) = 0) or
     (Pos('/NORESTART', Uppercase(UninstallString)) = 0) then
    RaiseException('Quiet uninstall flags were not stored.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    MakeUninstallQuiet();
end;
