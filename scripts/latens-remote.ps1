<#
  Latens - apre l'interfaccia web di un nodo Latens su un server (VPS o macchina headless)
  attraverso un tunnel SSH. L'interfaccia resta in ascolto solo su 127.0.0.1 del server.

  Uso:
    powershell -ExecutionPolicy Bypass -File latens-remote.ps1          menu dei server salvati
    powershell -ExecutionPolicy Bypass -File latens-remote.ps1 vps2     apre (o configura) "vps2"
    powershell -ExecutionPolicy Bypass -File latens-remote.ps1 vps2 -Reset   riconfigura "vps2"

  Dal menu: il numero apre quel server, "t" li apre tutti, "n" aggiunge un server,
  "c" seguito dal numero (es. c2) lo cancella. I server sono salvati in
  %APPDATA%\Latens\remote\<nome>.txt. Serve il client OpenSSH (incluso in Windows 10/11).
  Ogni tunnel ha la sua finestra: chiudendola l'interfaccia non e' piu' raggiungibile.
#>
param(
  [string]$Name = '',
  [switch]$Reset
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
  Write-Host 'Client SSH non trovato. Installalo da Impostazioni > App > Funzionalita facoltative > Client OpenSSH.'
  exit 1
}

$dir = Join-Path $env:APPDATA 'Latens\remote'
New-Item -ItemType Directory -Force -Path $dir | Out-Null

function New-Server([string]$n) {
  if (-not $n) {
    $n = Read-Host 'Nome per questo server (es. vps1)'
    if (-not $n) { $n = 'default' }
  }
  if ($n -notmatch '^[A-Za-z0-9._-]+$') { Write-Host 'Nome non valido: lettere, numeri, . _ -'; return $null }
  Write-Host "Configurazione del server '$n'"
  $h = Read-Host 'Indirizzo IP o nome del server'
  $u = Read-Host 'Utente SSH'
  $p = Read-Host 'Porta SSH [22]'
  if (-not $p) { $p = '22' }
  if (-not $h -or -not $u) { Write-Host 'Indirizzo e utente sono obbligatori.'; return $null }
  if ($h -notmatch '^[A-Za-z0-9][A-Za-z0-9.:_-]*$' -or $u -notmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*$' -or $p -notmatch '^\d{1,5}$') {
    Write-Host 'Indirizzo, utente o porta non validi.'; return $null
  }
  Set-Content -Path (Join-Path $dir "$n.txt") -Value @("host=$h", "user=$u", "port=$p") -Encoding ASCII
  Write-Host 'Salvato.'
  return $n
}

function Read-Server([string]$n) {
  $cfg = @{ name = $n }
  foreach ($line in Get-Content (Join-Path $dir "$n.txt")) {
    $k, $v = $line -split '=', 2
    if ($k) { $cfg[$k.Trim()] = "$v".Trim() }
  }
  return $cfg
}

function Get-Servers {
  @(Get-ChildItem -Path $dir -Filter '*.txt' | Sort-Object Name | ForEach-Object { $_.BaseName })
}

function Open-Server([string]$n) {
  $cfg = Read-Server $n
  $target = "$($cfg.user)@$($cfg.host)"
  $sshPort = $cfg.port
  # Il file con l'indirizzo dell'interfaccia: installazione con il pacchetto, con
  # server-setup.sh, o avvio a mano.
  $remote = 'cat /var/lib/latens/interfaccia.txt 2>/dev/null || cat ~/latens-app/interfaccia.txt 2>/dev/null || cat ~/.local/share/latens/interfaccia.txt 2>/dev/null || (grep -qs latens.bootstrap /etc/systemd/system/latens.service && echo BOOTSTRAP)'
  Write-Host "[$n] Leggo l'indirizzo dell'interfaccia da $target..."
  $url = "$(ssh -o ConnectTimeout=15 -p $sshPort $target $remote)".Trim()
  if ($url -eq 'BOOTSTRAP') {
    Write-Host "[$n] Questo server fa solo da nodo di bootstrap (latens bootstrap): non ha un'interfaccia web."
    return
  }
  if (-not $url) {
    Write-Host "[$n] Indirizzo dell'interfaccia non trovato. Controlla che Latens sia avviato"
    Write-Host "     e che l'utente $($cfg.user) possa leggere la cartella dati (con il pacchetto: gruppo latens)."
    return
  }
  # Si apre solo un indirizzo locale con il token: il file sul server potrebbe essere stato
  # alterato, e Start-Process aprirebbe qualsiasi cosa (anche un eseguibile).
  if ($url -notmatch '^http://127\.0\.0\.1:(\d{1,5})/#t=[0-9a-f]{64}$') {
    Write-Host "[$n] Indirizzo inatteso, non lo apro: $url"
    return
  }
  $remotePort = [int]$Matches[1]
  # Porta locale libera: qui potrebbe esserci gia' un'altra interfaccia di Latens.
  $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $l.Start(); $localPort = $l.LocalEndpoint.Port; $l.Stop()
  $localUrl = $url -replace "^http://127\.0\.0\.1:$remotePort", "http://127.0.0.1:$localPort"

  Write-Host "[$n] Apro il tunnel (porta locale $localPort). Chiudi la sua finestra per terminarlo."
  Start-Process ssh -ArgumentList '-N', '-o', 'ExitOnForwardFailure=yes', '-p', $sshPort, '-L', "${localPort}:127.0.0.1:$remotePort", $target
  $ok = $false
  for ($i = 0; $i -lt 240 -and -not $ok; $i++) {
    Start-Sleep -Milliseconds 500
    try {
      $c = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $localPort)
      $c.Close(); $ok = $true
    } catch { }
  }
  if (-not $ok) { Write-Host "[$n] Il tunnel non risponde: controlla la sua finestra (password, chiave SSH)."; return }
  Start-Process $localUrl
}

if ($Name) {
  if ($Reset -or -not (Test-Path (Join-Path $dir "$Name.txt"))) {
    if (-not (New-Server $Name)) { exit 1 }
  }
  Open-Server $Name
  exit 0
}

while ($true) {
  $list = @(Get-Servers)
  if ($list.Count -eq 0) {
    Write-Host 'Nessun server salvato.'
    $n = New-Server ''
    if ($n) { Open-Server $n }
    exit 0
  }
  Write-Host ''
  Write-Host 'Server salvati:'
  for ($i = 0; $i -lt $list.Count; $i++) {
    $c = Read-Server $list[$i]
    Write-Host ('  {0}) {1}  ({2}@{3}, porta {4})' -f ($i + 1), $list[$i], $c.user, $c.host, $c.port)
  }
  Write-Host '  t) tutti   n) nuovo server   c<numero>) cancella   q) esci'
  $choice = "$(Read-Host 'Scelta')".Trim().ToLower()
  if ($choice -eq 'q' -or $choice -eq '') { exit 0 }
  if ($choice -eq 'n') { $n = New-Server ''; if ($n) { Open-Server $n; exit 0 }; continue }
  if ($choice -eq 't') { foreach ($s in $list) { Open-Server $s }; exit 0 }
  if ($choice -match '^c(\d+)$') {
    $k = [int]$Matches[1] - 1
    if ($k -ge 0 -and $k -lt $list.Count) {
      Remove-Item (Join-Path $dir "$($list[$k]).txt")
      Write-Host "Cancellato $($list[$k])."
    }
    continue
  }
  if ($choice -match '^\d+$') {
    $k = [int]$choice - 1
    if ($k -ge 0 -and $k -lt $list.Count) { Open-Server $list[$k]; exit 0 }
  }
  Write-Host 'Scelta non valida.'
}
