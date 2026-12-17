#!/usr/bin/env bash
# Latens - apre l'interfaccia web di un nodo Latens su un server (VPS o macchina headless)
# attraverso un tunnel SSH. L'interfaccia resta in ascolto solo su 127.0.0.1 del server.
#
# Uso:
#   bash latens-remote.sh                 menu dei server salvati
#   bash latens-remote.sh vps2            apre (o configura) "vps2"
#   bash latens-remote.sh --reset vps2    riconfigura "vps2"
#
# Dal menu: il numero apre quel server, "t" li apre tutti, "n" aggiunge un server,
# "c" seguito dal numero (es. c2) lo cancella. I server sono salvati in
# ~/.config/latens/remote/<nome>.conf. Funziona su Linux e macOS.
# I tunnel restano aperti finché lo script è in esecuzione: Ctrl+C per chiuderli.
set -u

reset=0
name=
for a in "$@"; do
  case "$a" in
    --reset|-r) reset=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) name=$a ;;
  esac
done

command -v ssh >/dev/null 2>&1 || { echo "Client SSH non trovato (installa openssh-client)."; exit 1; }

dir="${XDG_CONFIG_HOME:-$HOME/.config}/latens/remote"
mkdir -p "$dir"
tunnels=()
cleanup() { for t in ${tunnels[@]+"${tunnels[@]}"}; do kill "$t" 2>/dev/null; done; }
trap cleanup EXIT
trap 'exit 0' INT TERM

# Chiede i dati di un server e li salva; scrive il nome su stdout (i messaggi su stderr).
new_server() {
  local n=$1 host user port
  if [ -z "$n" ]; then
    printf 'Nome per questo server (es. vps1): ' >&2; read -r n
    n=${n:-default}
  fi
  case "$n" in *[!A-Za-z0-9._-]*) echo "Nome non valido: lettere, numeri, . _ -" >&2; return 1 ;; esac
  echo "Configurazione del server '$n'" >&2
  printf 'Indirizzo IP o nome del server: ' >&2; read -r host
  printf 'Utente SSH: ' >&2; read -r user
  printf 'Porta SSH [22]: ' >&2; read -r port
  port=${port:-22}
  if [ -z "$host" ] || [ -z "$user" ]; then echo "Indirizzo e utente sono obbligatori." >&2; return 1; fi
  case "$host$user" in -*) echo "Indirizzo o utente non validi." >&2; return 1 ;; esac
  case "$host" in *[!A-Za-z0-9.:_-]*) echo "Indirizzo non valido." >&2; return 1 ;; esac
  case "$user" in *[!A-Za-z0-9._-]*) echo "Utente non valido." >&2; return 1 ;; esac
  case "$port" in *[!0-9]*) echo "Porta non valida." >&2; return 1 ;; esac
  printf 'host=%s\nuser=%s\nport=%s\n' "$host" "$user" "$port" > "$dir/$n.conf"
  echo "Salvato." >&2
  echo "$n"
}

field() { sed -n "s/^$2=//p" "$dir/$1.conf"; }

busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

open_server() {
  local n=$1 host user port target url rport lport lurl tunnel i
  host=$(field "$n" host); user=$(field "$n" user); port=$(field "$n" port)
  target="$user@$host"
  # Il file con l'indirizzo dell'interfaccia: installazione con il pacchetto, con
  # server-setup.sh, o avvio a mano.
  local remote='cat /var/lib/latens/interfaccia.txt 2>/dev/null || cat ~/latens-app/interfaccia.txt 2>/dev/null || cat ~/.local/share/latens/interfaccia.txt 2>/dev/null || (grep -qs latens.bootstrap /etc/systemd/system/latens.service && echo BOOTSTRAP)'
  echo "[$n] Leggo l'indirizzo dell'interfaccia da $target..."
  url=$(ssh -o ConnectTimeout=15 -p "$port" "$target" "$remote" | tr -d '\r\n')
  if [ "$url" = BOOTSTRAP ]; then
    echo "[$n] Questo server fa solo da nodo di bootstrap (latens bootstrap): non ha un'interfaccia web."
    return 1
  fi
  if [ -z "$url" ]; then
    echo "[$n] Indirizzo dell'interfaccia non trovato. Controlla che Latens sia avviato"
    echo "     e che l'utente $user possa leggere la cartella dati (con il pacchetto: gruppo latens)."
    return 1
  fi
  rport=$(printf '%s' "$url" | sed -n 's|^http://127\.0\.0\.1:\([0-9]\{1,5\}\)/#t=[0-9a-f]\{64\}$|\1|p')
  [ -n "$rport" ] || { echo "[$n] Indirizzo inatteso: $url"; return 1; }
  # Porta locale libera: qui potrebbe esserci già un'altra interfaccia di Latens.
  lport=$rport
  while busy "$lport"; do lport=$((lport + 1)); done
  lurl=$(printf '%s' "$url" | sed "s|^http://127\.0\.0\.1:$rport|http://127.0.0.1:$lport|")

  echo "[$n] Apro il tunnel (porta locale $lport)."
  ssh -N -o ExitOnForwardFailure=yes -p "$port" -L "$lport:127.0.0.1:$rport" "$target" &
  tunnel=$!
  tunnels+=("$tunnel")
  i=0
  until busy "$lport"; do
    i=$((i + 1))
    if [ "$i" -gt 240 ] || ! kill -0 "$tunnel" 2>/dev/null; then
      echo "[$n] Il tunnel non si è aperto (password, chiave SSH?)."; return 1
    fi
    sleep 0.5
  done
  echo "[$n] Interfaccia: $lurl"
  if command -v xdg-open >/dev/null 2>&1; then xdg-open "$lurl" >/dev/null 2>&1 || true
  elif command -v open >/dev/null 2>&1; then open "$lurl" || true
  fi
}

finish() {
  [ "${#tunnels[@]}" -gt 0 ] || exit 1
  echo "Tunnel aperti: ${#tunnels[@]}. Ctrl+C per chiuderli."
  wait
  exit 0
}

if [ -n "$name" ]; then
  if [ "$reset" = 1 ] || [ ! -f "$dir/$name.conf" ]; then
    new_server "$name" >/dev/null || exit 1
  fi
  open_server "$name"
  finish
fi

while true; do
  list=()
  for f in "$dir"/*.conf; do [ -e "$f" ] && list+=("$(basename "$f" .conf)"); done
  if [ "${#list[@]}" -eq 0 ]; then
    echo "Nessun server salvato."
    n=$(new_server "") || exit 1
    open_server "$n"
    finish
  fi
  echo
  echo "Server salvati:"
  for i in "${!list[@]}"; do
    s=${list[$i]}
    printf '  %d) %s  (%s@%s, porta %s)\n' $((i + 1)) "$s" "$(field "$s" user)" "$(field "$s" host)" "$(field "$s" port)"
  done
  echo "  t) tutti   n) nuovo server   c<numero>) cancella   q) esci"
  printf 'Scelta: '; read -r choice || exit 0
  choice=$(printf '%s' "$choice" | tr 'A-Z' 'a-z' | tr -d ' ')
  case "$choice" in
    q|'') exit 0 ;;
    n) if n=$(new_server ""); then open_server "$n"; finish; fi ;;
    t) for s in "${list[@]}"; do open_server "$s"; done; finish ;;
    c[0-9]*)
      k=$((${choice#c} - 1))
      if [ "$k" -ge 0 ] && [ "$k" -lt "${#list[@]}" ]; then
        rm -f "$dir/${list[$k]}.conf"; echo "Cancellato ${list[$k]}."
      fi ;;
    *[!0-9]*) echo "Scelta non valida." ;;
    *)
      k=$((choice - 1))
      if [ "$k" -ge 0 ] && [ "$k" -lt "${#list[@]}" ]; then open_server "${list[$k]}"; finish; fi
      echo "Scelta non valida." ;;
  esac
done
