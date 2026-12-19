#ifndef MyAppVersion
  #define MyAppVersion "2.8.0"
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
CloseApplications=yes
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
