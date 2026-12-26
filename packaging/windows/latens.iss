; Installer per Windows (Inno Setup 6), per l'utente corrente: non servono diritti di
; amministratore. Compilato da .github/workflows/release.yml con:
;   iscc /DVersion=0.1.0 /DSrc=<cartella con gli exe> packaging\windows\latens.iss
#ifndef Version
  #define Version "0.0.0"
#endif
#ifndef Src
  #define Src "..\..\target\release"
#endif

[Setup]
AppId={{6B7C3E52-9D4F-4C1A-9E0B-4A2F6C1D8E73}
AppName=Latens
AppVersion={#Version}
AppPublisher=Latens
AppPublisherURL=https://github.com/latens-network/latens
DefaultDirName={localappdata}\Programs\Latens
DefaultGroupName=Latens
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputBaseFilename=Latens-{#Version}-windows-x64-setup
OutputDir=.
SetupIconFile=..\..\crates\latens-node\assets\latens.ico
UninstallDisplayIcon={app}\latens-app.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Languages]
Name: "it"; MessagesFile: "compiler:Languages\Italian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl"
Name: "pt"; MessagesFile: "compiler:Languages\Portuguese.isl"
Name: "nl"; MessagesFile: "compiler:Languages\Dutch.isl"
Name: "pl"; MessagesFile: "compiler:Languages\Polish.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "uk"; MessagesFile: "compiler:Languages\Ukrainian.isl"
Name: "ja"; MessagesFile: "compiler:Languages\Japanese.isl"

[CustomMessages]
it.AutoStart=Avvia Latens all'accesso a Windows
en.AutoStart=Start Latens when you sign in to Windows
es.AutoStart=Iniciar Latens al iniciar sesión en Windows
fr.AutoStart=Lancer Latens à l'ouverture de session Windows
de.AutoStart=Latens bei der Windows-Anmeldung starten
pt.AutoStart=Iniciar o Latens ao iniciar sessão no Windows
nl.AutoStart=Latens starten bij aanmelden bij Windows
pl.AutoStart=Uruchamiaj Latens po zalogowaniu do Windows
ru.AutoStart=Запускать Latens при входе в Windows
uk.AutoStart=Запускати Latens під час входу в Windows
ja.AutoStart=Windows へのサインイン時に Latens を起動する

[Tasks]
Name: "autostart"; Description: "{cm:AutoStart}"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#Src}\latens-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Src}\latens.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Latens"; Filename: "{app}\latens-app.exe"
Name: "{autodesktop}\Latens"; Filename: "{app}\latens-app.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Latens"; ValueData: """{app}\latens-app.exe"""; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\latens-app.exe"; Description: "{cm:LaunchProgram,Latens}"; Flags: nowait postinstall

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM latens-app.exe /F"; Flags: runhidden; RunOnceId: "StopLatens"
Filename: "{sys}\reg.exe"; Parameters: "delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Latens /f"; Flags: runhidden; RunOnceId: "NoAutoStart"

[UninstallDelete]
Type: files; Name: "{app}\*.log"
