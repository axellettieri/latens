#!/bin/bash
# Installa Latens come servizio systemd su un server (uso dell'autore sui propri VPS; gli
# installer per tutti non toccano la rete del sistema) e, se richiesto, una coda tc che
# mette il traffico di Latens dietro a tutto il resto e ne limita la banda in uscita.
#
#   sudo bash server-setup.sh MODO UTENTE BINARIO [LIMITE_MBIT] [LINK_MBIT] [IP_PUBBLICO]
#
#   MODO         app (nodo completo) | bootstrap (solo bootstrap)
#   UTENTE       utente con cui gira il servizio (la cartella dati sta nella sua home)
#   BINARIO      percorso del binario latens da installare in /usr/local/bin/latens
#   LIMITE_MBIT  tetto del traffico di Latens in uscita; 0 = nessun tetto né coda
#   LINK_MBIT    banda reale del server in uscita (per la priorità), es. 1000
#   IP_PUBBLICO  solo per MODO=bootstrap: IP scritto nel record di bootstrap
set -euo pipefail
MODE=$1; USR=$2; BIN=$3; LIMIT=${4:-0}; LINK=${5:-1000}; HOST=${6:-}
HOME_DIR=$(getent passwd "$USR" | cut -d: -f6)

# Controlli sugli argomenti: finiscono nel file del servizio e in uno script eseguito da root.
case "$MODE" in app|bootstrap) ;; *) echo "MODO deve essere app o bootstrap"; exit 1 ;; esac
[[ "$USR" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "UTENTE non valido"; exit 1; }
[ "$USR" != root ] || { echo "Latens non deve girare come root: usa un utente normale"; exit 1; }
[ -n "$HOME_DIR" ] || { echo "UTENTE inesistente"; exit 1; }
[[ "$LIMIT" =~ ^[0-9]+$ && "$LINK" =~ ^[0-9]+$ ]] || { echo "LIMITE_MBIT e LINK_MBIT devono essere numeri"; exit 1; }
[ -z "$HOST" ] || [[ "$HOST" =~ ^[0-9A-Fa-f.:]+$ ]] || { echo "IP_PUBBLICO non valido"; exit 1; }

install -m 0755 "$BIN" /usr/local/bin/latens

if [ "$MODE" = bootstrap ]; then
  [ -n "$HOST" ] || { echo "manca IP_PUBBLICO"; exit 1; }
  EXEC="/usr/local/bin/latens bootstrap --public-host $HOST --data $HOME_DIR/latens-boot"
  LOG="$HOME_DIR/latens-boot.log"
else
  EXEC="/usr/local/bin/latens app --headless --data $HOME_DIR/latens-app"
  LOG="$HOME_DIR/latens-app.log"
  # Dalla 0.2.0 un'installazione nuova sceglie le porte a caso: sui server restano quelle note
  # (firewall e coda tc qui sotto usano 3340 e 5150).
  if [ ! -f "$HOME_DIR/latens-app/config.json" ]; then
    install -d -m 0700 -o "$USR" -g "$(id -gn "$USR")" "$HOME_DIR/latens-app"
    printf '{"relay_port":3340,"veilid_port":5150}\n' > "$HOME_DIR/latens-app/config.json"
    chown "$USR:$(id -gn "$USR")" "$HOME_DIR/latens-app/config.json"
    chmod 0600 "$HOME_DIR/latens-app/config.json"
  fi
fi

cat > /etc/systemd/system/latens.service <<EOF
[Unit]
Description=Latens ($MODE)
After=network-online.target latens-qos.service
Wants=network-online.target

[Service]
User=$USR
WorkingDirectory=$HOME_DIR
ExecStart=$EXEC
StandardOutput=append:$LOG
StandardError=append:$LOG
Restart=always
RestartSec=10
TimeoutStopSec=45
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
UMask=0077

[Install]
WantedBy=multi-user.target
EOF

if [ "$LIMIT" != 0 ]; then
  cat > /usr/local/sbin/latens-qos.sh <<EOF
#!/bin/bash
# Coda in uscita: classe 1:10 per tutto il resto (priorità alta), 1:20 per Latens
# (porte 3340 e 5150, priorità bassa, al massimo ${LIMIT} Mbit/s).
DEV=\$(ip route show default | awk '{print \$5; exit}')
tc qdisc del dev \$DEV root 2>/dev/null || true
[ "\$1" = stop ] && exit 0
tc qdisc add dev \$DEV root handle 1: htb default 10
tc class add dev \$DEV parent 1: classid 1:1 htb rate ${LINK}mbit
tc class add dev \$DEV parent 1:1 classid 1:10 htb rate $((LINK - 1))mbit ceil ${LINK}mbit prio 0
tc class add dev \$DEV parent 1:1 classid 1:20 htb rate 1mbit ceil ${LIMIT}mbit prio 7
tc qdisc add dev \$DEV parent 1:10 fq_codel
tc qdisc add dev \$DEV parent 1:20 fq_codel
for P in 3340 5150; do
  for D in sport dport; do
    tc filter add dev \$DEV parent 1: protocol ip prio 1 u32 match ip \$D \$P 0xffff flowid 1:20
    tc filter add dev \$DEV parent 1: protocol ipv6 prio 2 u32 match ip6 \$D \$P 0xffff flowid 1:20
  done
done
EOF
  chmod 0755 /usr/local/sbin/latens-qos.sh
  cat > /etc/systemd/system/latens-qos.service <<EOF
[Unit]
Description=Coda tc per il traffico di Latens
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/latens-qos.sh
ExecStop=/usr/local/sbin/latens-qos.sh stop

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable latens-qos.service
  systemctl restart latens-qos.service
else
  if [ -f /etc/systemd/system/latens-qos.service ]; then
    systemctl disable --now latens-qos.service || true
    rm -f /etc/systemd/system/latens-qos.service /usr/local/sbin/latens-qos.sh
  fi
fi

# Ferma i processi avviati a mano (nohup) prima di passare al servizio.
pkill -f "^$HOME_DIR/latens" || true
for i in $(seq 30); do pgrep -f "^$HOME_DIR/latens" >/dev/null || break; sleep 1; done
pkill -9 -f "^$HOME_DIR/latens" || true

systemctl daemon-reload
systemctl enable latens.service
systemctl restart latens.service
sleep 3
systemctl --no-pager --lines=0 status latens.service | head -n 3
[ "$LIMIT" != 0 ] && tc -s class show dev "$(ip route show default | awk '{print $5; exit}')" | grep -A1 "class htb 1:20" || true
