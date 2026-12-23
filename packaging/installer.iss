; Inno Setup 6 script for Home Castle. Compile with:  ISCC.exe installer.iss
; Per-user install, no admin needed. It installs ONLY the app folder produced by PyInstaller.
; It does not install extra scan tools, WebView2 or the model, and it changes no network settings.
#define MyAppName "Home Castle"
; Fallback version for local builds. CI passes /DMyAppVersion from app/main.py APP_VERSION.
#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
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
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableReadyMemo=yes
DisableFinishedPage=yes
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
; AppMutex is intentionally omitted: Inno Setup checks AppMutex BEFORE InitializeUninstall,
; and /SUPPRESSMSGBOXES would hide the "please close the app" dialog and abort silently.
CloseApplications=force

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
; Remove leftover files created after install, such as selftest.log, so the install folder can disappear.
Type: filesandordirs; Name: "{app}"

[Code]
const WebView2Guid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function WebView2Installed(): Boolean;
var v: String;
begin
  Result := RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', v)
         or RegQueryStringValue(HKLM64, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', v)
         or RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2Guid, 'pv', v);
end;

function HomeCastleStillRunning(): Boolean;
begin
  Result := CheckForMutexes('HomeCastleAppMutex');
end;

function CloseHomeCastle(): Boolean;
var
  ResultCode: Integer;
begin
  { Hidden taskkill, then wait so file handles and the app mutex can drop. }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM HomeCastle.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if ResultCode = 0 then
    Sleep(500);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM HomeCastle.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM HomeCastle.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  { 128 = no such process. Anything else means Home Castle is still running or could not be closed. }
  Result := (ResultCode = 128) and (not HomeCastleStillRunning());
end;

function EnsureHomeCastleClosed(): Boolean;
begin
  Result := True;
  if CloseHomeCastle() then
    Exit;
  MsgBox('Home Castle is still running. Please close Home Castle and try uninstalling again.', mbError, MB_OK);
  Result := False;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if not EnsureHomeCastleClosed() then
  begin
    Result := False;
    Exit;
  end;
  if not WebView2Installed() then
    MsgBox('Microsoft Edge WebView2 Runtime was not found. Windows 11 normally has it. ' +
           'If the app window stays blank, install it from https://developer.microsoft.com/microsoft-edge/webview2/',
           mbInformation, MB_OK);
end;

function InitializeUninstall(): Boolean;
begin
  Result := EnsureHomeCastleClosed();
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  { Desktop shortcut stays optional and off by default; skip the extra wizard click. }
  Result := (PageID = wpSelectTasks);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  { Inno Setup keeps the Ready page when it would otherwise be the first visible page.
    Auto-continue so a double-click install needs no wizard clicks. Silent CI is unchanged. }
  if (CurPageID = wpReady) and (not WizardSilent) then
    WizardForm.NextButton.OnClick(WizardForm.NextButton);
end;

function UninstallRegKey(): String;
begin
  { SetupSetting AppId keeps the doubled leading brace from Setup. ExpandConstant collapses that to one brace. }
  Result := ExpandConstant('Software\Microsoft\Windows\CurrentVersion\Uninstall\{#SetupSetting("AppId")}_is1');
end;

function FindUninstallRoot(const UninstallKey: String; var RootKey: Integer): Boolean;
begin
  if RegKeyExists(HKCU, UninstallKey) then
  begin
    RootKey := HKCU;
    Result := True;
  end
  else if RegKeyExists(HKCU64, UninstallKey) then
  begin
    RootKey := HKCU64;
    Result := True;
  end
  else if RegKeyExists(HKCU32, UninstallKey) then
  begin
    RootKey := HKCU32;
    Result := True;
  end
  else
    Result := False;
end;

procedure MakeUninstallQuiet();
var
  UninstallKey, QuietCmd, Stored: String;
  RootKey: Integer;
begin
  { Per-user install: Apps & Features reads the HKCU uninstall key.
    Inno Setup writes that key after [Registry], near the end of install, so this
    runs from ssPostInstall / ssDone. A miss here must never abort Setup. }
  UninstallKey := UninstallRegKey();
  QuietCmd := '"' + ExpandConstant('{uninstallexe}') + '" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART';
  if not FindUninstallRoot(UninstallKey, RootKey) then
  begin
    Log('Home Castle uninstall registry key was not found at ' + UninstallKey);
    Exit;
  end;
  if not RegWriteStringValue(RootKey, UninstallKey, 'UninstallString', QuietCmd) then
    Log('Could not save the quiet uninstall command.');
  if not RegWriteStringValue(RootKey, UninstallKey, 'QuietUninstallString', QuietCmd) then
    Log('Could not save the quiet uninstall command for Windows Settings.');
  if RegQueryStringValue(RootKey, UninstallKey, 'UninstallString', Stored) then
    Log('Quiet uninstall command: ' + Stored)
  else
    Log('Quiet uninstall command was written, but could not be read back.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  { ssPostInstall runs after Inno Setup creates the uninstall registry entry.
    ssDone is a second chance if the key was not visible yet. }
  if (CurStep = ssPostInstall) or (CurStep = ssDone) then
    MakeUninstallQuiet();
end;
