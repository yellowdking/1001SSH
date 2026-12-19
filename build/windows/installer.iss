#ifndef MyAppVersion
  #define MyAppVersion "2.8.5"
#endif

[Setup]
AppId={{8F6B1001-5548-4C3A-9E21-100153534800}
AppName=1001SSH
AppVersion={#MyAppVersion}
AppVerName=1001SSH v{#MyAppVersion}
AppPublisher=1001SSH
AppPublisherURL=https://github.com/yellowdking/1001SSH
AppSupportURL=https://github.com/yellowdking/1001SSH/releases
AppUpdatesURL=https://github.com/yellowdking/1001SSH/releases
DefaultDirName={autopf}\1001SSH
DefaultGroupName=1001SSH
DisableProgramGroupPage=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\..\dist-release
OutputBaseFilename=1001SSH-v{#MyAppVersion}-windows-amd64-setup
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\1001SSH.exe
UninstallDisplayName=1001SSH
Compression=zip
SolidCompression=no
WizardStyle=modern
CloseApplications=force
CloseApplicationsFilter=1001SSH.exe
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany=1001SSH
VersionInfoDescription=1001SSH Setup
VersionInfoProductName=1001SSH
VersionInfoProductVersion={#MyAppVersion}

[Languages]
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\bin\1001SSH.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\1001SSH"; Filename: "{app}\1001SSH.exe"
Name: "{autodesktop}\1001SSH"; Filename: "{app}\1001SSH.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\1001SSH.exe"; Description: "{cm:LaunchProgram,1001SSH}"; Flags: nowait postinstall skipifsilent

[Code]
procedure StopRunningApp();
var
  TrayWnd: HWND;
  Attempts: Integer;
  ResultCode: Integer;
begin
  TrayWnd := FindWindowByClassName('1001SSHTrayWindow');
  if TrayWnd <> 0 then
  begin
    PostMessage(TrayWnd, $0010, 0, 0);
    for Attempts := 1 to 15 do
    begin
      Sleep(100);
      if FindWindowByClassName('1001SSHTrayWindow') = 0 then
        break;
    end;
  end;
  Exec('taskkill.exe', '/F /IM 1001SSH.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
end;

function GetUninstallString(): String;
var
  UninstKey: String;
  UninstStr: String;
begin
  UninstKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8F6B1001-5548-4C3A-9E21-100153534800}_is1';
  UninstStr := '';
  if not RegQueryStringValue(HKLM, UninstKey, 'UninstallString', UninstStr) then
    RegQueryStringValue(HKCU, UninstKey, 'UninstallString', UninstStr);
  Result := UninstStr;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  UninstStr: String;
  ResultCode: Integer;
begin
  Result := '';
  StopRunningApp();
  UninstStr := RemoveQuotes(GetUninstallString());
  if (UninstStr <> '') and FileExists(UninstStr) then
  begin
    Exec(UninstStr, '/VERYSILENT /NORESTART /SUPPRESSMSGBOXES', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(300);
  end;
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningApp();
  Result := True;
end;
