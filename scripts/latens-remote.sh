#!/usr/bin/env bash
# Latens - apre l'interfaccia web di un nodo Latens su un server (VPS o macchina headless)
# attraverso un tunnel SSH. L'interfaccia resta in ascolto solo su 127.0.0.1 del server.
#
# Uso:
#   bash latens-remote.sh              server predefinito
#   bash latens-remote.sh vps2         un altro server salvato
#   bash latens-remote.sh --reset      ripete la configurazione (anche: --reset vps2)
#
# Al primo avvio chiede indirizzo, utente e porta SSH e li salva in
# ~/.config/latens/remote/<nome>.conf. Funziona su Linux e macOS.
# Il tunnel resta aperto finché lo script è in esecuzione: Ctrl+C per chiuderlo.
set -eu

reset=0
name=default
for a in "$@"; do
  case "$a" in
    --reset|-r) reset=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) name=$a ;;
  esac
done

command -v ssh >/dev/null 2>&1 || { echo "Client SSH non trovato (installa openssh-client)."; exit 1; }

dir="${XDG_CONFIG_HOME:-$HOME/.config}/latens/remote"
file="$dir/$name.conf"

if [ "$reset" = 1 ] || [ ! -f "$file" ]; then
  echo "Configurazione del server '$name'"
  printf 'Indirizzo IP o nome del server: '; read -r host
  printf 'Utente SSH: '; read -r user
  printf 'Porta SSH [22]: '; read -r port
  port=${port:-22}
  if [ -z "$host" ] || [ -z "$user" ]; then echo "Indirizzo e utente sono obbligatori."; exit 1; fi
  mkdir -p "$dir"
  printf 'host=%s\nuser=%s\nport=%s\n' "$host" "$user" "$port" > "$file"
  echo "Salvato in $file"
fi

host=$(sed -n 's/^host=//p' "$file")
user=$(sed -n 's/^user=//p' "$file")
port=$(sed -n 's/^port=//p' "$file")
target="$user@$host"

# Il file con l'indirizzo dell'interfaccia: installazione con il pacchetto, con
# server-setup.sh, o avvio a mano.
remote='cat /var/lib/latens/interfaccia.txt 2>/dev/null || cat ~/latens-app/interfaccia.txt 2>/dev/null || cat ~/.local/share/latens/interfaccia.txt 2>/dev/null'
echo "Leggo l'indirizzo dell'interfaccia da $target..."
url=$(ssh -p "$port" "$target" "$remote" | tr -d '\r\n' || true)
if [ -z "$url" ]; then
  echo "Indirizzo dell'interfaccia non trovato sul server. Controlla che Latens sia avviato"
  echo "e che l'utente $user possa leggere la cartella dati (con il pacchetto: gruppo latens)."
  exit 1
fi
rport=$(printf '%s' "$url" | sed -n 's|^http://127\.0\.0\.1:\([0-9]*\)/.*|\1|p')
[ -n "$rport" ] || { echo "Indirizzo inatteso: $url"; exit 1; }

# Porta locale libera: qui potrebbe esserci già un'altra interfaccia di Latens.
busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
lport=$rport
while busy "$lport"; do lport=$((lport + 1)); done
lurl=$(printf '%s' "$url" | sed "s|^http://127\.0\.0\.1:$rport|http://127.0.0.1:$lport|")

echo "Apro il tunnel (porta locale $lport)."
ssh -N -o ExitOnForwardFailure=yes -p "$port" -L "$lport:127.0.0.1:$rport" "$target" &
tunnel=$!
trap 'kill "$tunnel" 2>/dev/null || true' EXIT INT TERM

i=0
until busy "$lport"; do
  i=$((i + 1))
  if [ "$i" -gt 240 ] || ! kill -0 "$tunnel" 2>/dev/null; then
    echo "Il tunnel non si è aperto (password, chiave SSH?)."; exit 1
  fi
  sleep 0.5
done

echo "Interfaccia: $lurl"
if command -v xdg-open >/dev/null 2>&1; then xdg-open "$lurl" >/dev/null 2>&1 || true
elif command -v open >/dev/null 2>&1; then open "$lurl" || true
fi
echo "Tunnel aperto. Ctrl+C per chiuderlo."
wait "$tunnel"
