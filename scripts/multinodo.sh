#!/usr/bin/env bash
# Più nodi Latens sulla stessa macchina, uno per indirizzo IPv6 della propria subnet,
# tutti sulle stesse porte (3340 relay, 5150 Veilid): il firewall non va toccato.
#
#   multinodo.sh avvia PREFISSO DA A RETE BOOTSTRAP [INTERFACCIA]
#       PREFISSO   es. 2a02:2479:6f:d00::   (i nodi prendono PREFISSO+DA ... PREFISSO+A)
#       RETE       chiave della rete Veilid privata di prova
#       BOOTSTRAP  indirizzo IPv6 del nodo di bootstrap (se è uno dei nostri, fa da server)
#   multinodo.sh ferma
#   multinodo.sh stato
#
# Il relay principale (in ascolto su tutti gli indirizzi) va fermato prima: occupa le
# stesse porte su ogni indirizzo.
set -u
BIN="$HOME/latens"
BASE="$HOME/multinodo"

case "${1:-}" in
avvia)
    PREFIX=$2 FROM=$3 TO=$4 NET=$5 BOOT=$6 IFACE=${7:-ens6}
    mkdir -p "$BASE"
    declare -A pids
    for i in $(seq "$FROM" "$TO"); do
        ip="${PREFIX}${i}"
        sudo ip -6 addr replace "$ip/128" dev "$IFACE"
    done
    sleep 2
    for i in $(seq "$FROM" "$TO"); do
        ip="${PREFIX}${i}"
        extra=()
        [ "$ip" = "$BOOT" ] && extra=(--bootstrap-server)
        nohup "$BIN" relay --announce --bind "[$ip]:3340" --public-url "http://[$ip]:3340" \
            --veilid-port 5150 --veilid-ip "$ip" --network-key "$NET" \
            --bootstrap "udp://[$BOOT]:5150" --test-stessa-macchina "${extra[@]}" \
            --data "$BASE/nodo-$i" > "$BASE/nodo-$i.log" 2>&1 < /dev/null &
        pids[$i]=$!
        echo "nodo $i su $ip avviato (pid $!)"
        # Il bootstrap parte per primo e ha qualche secondo di vantaggio.
        [ "$ip" = "$BOOT" ] && sleep 5
    done
    sleep 5
    for i in $(seq "$FROM" "$TO"); do
        if ! kill -0 "${pids[$i]}" 2>/dev/null; then
            echo "!! nodo $i terminato subito:"
            tail -n 5 "$BASE/nodo-$i.log" 2>&1
        fi
    done
    ls -la "$BASE" | grep nodo- | head -n 20
    ;;
ferma)
    pkill -f "^$BIN relay --announce --bind \[" && echo "nodi fermati" || echo "nessun nodo attivo"
    ;;
stato)
    for f in "$BASE"/nodo-*.log; do
        [ -e "$f" ] || { echo "nessun nodo"; exit 0; }
        echo "== $(basename "$f" .log)"
        grep -E "pronta|annunciato|fallit|Error|errore|nodi" "$f" | tail -n 3
        [ -s "$f" ] || echo "(log vuoto)"
    done
    free -m | head -n 2
    ;;
*)
    sed -n 2,14p "$0"
    exit 1
    ;;
esac
