<#
  Latens - apre l'interfaccia web di un nodo Latens su un server (VPS o macchina headless)
  attraverso un tunnel SSH. L'interfaccia resta in ascolto solo su 127.0.0.1 del server.

  Uso:
    powershell -ExecutionPolicy Bypass -File latens-remote.ps1            server predefinito
    powershell -ExecutionPolicy Bypass -File latens-remote.ps1 vps2       un altro server salvato
    powershell -ExecutionPolicy Bypass -File latens-remote.ps1 -Reset     ripete la configurazione

  Al primo avvio chiede indirizzo, utente e porta SSH e li salva in
  %APPDATA%\Latens\remote\<nome>.txt. Serve il client OpenSSH (incluso in Windows 10/11).
  Chiudendo la finestra del tunnel l'interfaccia non e' piu' raggiungibile.
#>
param(
  [string]$Name = 'default',
  [switch]$Reset
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
  Write-Host 'Client SSH non trovato. Installalo da Impostazioni > App > Funzionalita facoltative > Client OpenSSH.'
  exit 1
}

$dir = Join-Path $env:APPDATA 'Latens\remote'
$file = Join-Path $dir "$Name.txt"

if ($Reset -or -not (Test-Path $file)) {
  Write-Host "Configurazione del server '$Name'"
  $h = Read-Host 'Indirizzo IP o nome del server'
  $u = Read-Host 'Utente SSH'
  $p = Read-Host 'Porta SSH [22]'
  if (-not $p) { $p = '22' }
  if (-not $h -or -not $u) { Write-Host 'Indirizzo e utente sono obbligatori.'; exit 1 }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Set-Content -Path $file -Value @("host=$h", "user=$u", "port=$p") -Encoding ASCII
  Write-Host "Salvato in $file"
}

$cfg = @{}
foreach ($line in Get-Content $file) {
  $k, $v = $line -split '=', 2
  if ($k) { $cfg[$k.Trim()] = "$v".Trim() }
}
$target = "$($cfg.user)@$($cfg.host)"
$sshPort = $cfg.port

# Il file con l'indirizzo dell'interfaccia: installazione con il pacchetto, con
# server-setup.sh, o avvio a mano.
$remote = 'cat /var/lib/latens/interfaccia.txt 2>/dev/null || cat ~/latens-app/interfaccia.txt 2>/dev/null || cat ~/.local/share/latens/interfaccia.txt 2>/dev/null'
Write-Host "Leggo l'indirizzo dell'interfaccia da $target..."
$url = "$(ssh -p $sshPort $target $remote)".Trim()
if (-not $url) {
  Write-Host "Indirizzo dell'interfaccia non trovato sul server. Controlla che Latens sia avviato"
  Write-Host "e che l'utente $($cfg.user) possa leggere la cartella dati (con il pacchetto: gruppo latens)."
  exit 1
}
$remotePort = ([uri]$url).Port

# Porta locale libera: qui potrebbe esserci gia' un'altra interfaccia di Latens.
$l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$l.Start(); $localPort = $l.LocalEndpoint.Port; $l.Stop()
$localUrl = $url -replace "^http://127\.0\.0\.1:$remotePort", "http://127.0.0.1:$localPort"

Write-Host "Apro il tunnel (porta locale $localPort). Chiudi la sua finestra per terminarlo."
Start-Process ssh -ArgumentList '-N', '-o', 'ExitOnForwardFailure=yes', '-p', $sshPort, '-L', "${localPort}:127.0.0.1:$remotePort", $target

$ok = $false
for ($i = 0; $i -lt 240 -and -not $ok; $i++) {
  Start-Sleep -Milliseconds 500
  try {
    $c = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $localPort)
    $c.Close(); $ok = $true
  } catch { }
}
if (-not $ok) { Write-Host 'Il tunnel non risponde: controlla la sua finestra (password, chiave SSH).'; exit 1 }
Start-Process $localUrl
