#!/usr/bin/env bash
# Diagnostica del banco di prova su una macchina Linux (ai-one): compila Latens dal ramo
# fase-12, prova un nodo nuovo sulla rete vera e fa una prova breve con i log di Veilid.
#
# Uso: bash diag.sh [--solo-sintesi] [--spenti] [--memoria] [--cartella DIR] [--senza-rete-vera] [--minuti N]
# La password di sudo la chiede una volta sola, all'inizio: poi lo script gira da root e
# torna all'utente normale solo per compilare. Si può lasciare andare senza guardarlo.
set -u
if [ "$(id -u)" -ne 0 ]; then
  exec sudo -E env HOME_UTENTE="$HOME" UTENTE="$USER" bash "$0" "$@"
fi
H=${HOME_UTENTE:-/home/axel}
U=${UTENTE:-axel}
TB=$H/latens-tb
SRC=$H/latens-src
OUT=$TB/diag1
SOLO_SINTESI=0
RETE_VERA=1
MINUTI=15
while [ $# -gt 0 ]; do
  case "$1" in
    --solo-sintesi) SOLO_SINTESI=1 ;;
    --spenti) SOLO_SPENTI=1 ;;
    --memoria) SOLO_MEMORIA=1 ;;
    --senza-rete-vera) RETE_VERA=0 ;;
    --minuti) MINUTI=$2; shift ;;
    --cartella) OUT=$2; shift ;;
  esac
  shift
done
cd "$TB" || exit 1
come_utente() { sudo -u "$U" -H bash -c "$1"; }

sintesi() {
  echo "=== sintesi dei log ==="
  for f in "$OUT"/nodo*/nodo.log; do
    echo "--- $(basename "$(dirname "$f")") ---"
    grep -E 'Attempting bootstrap|Bootstrap peers|suitable|payload|Bootstrap error|WARN|ERROR|stage:|Bootstrap with|own bootstrap|only bootstrap|Published new|bootstrap peers|Bootstrap error|Address filter|BOOT|B02T|not ready|ready in|record not available|relay|Not publishing|confirmation|capabilities' "$f" \
      | sed -E 's/^[0-9T:.-]+Z +//; s/ __VEILID_LOG_KEY.*//; s/VLD0:[A-Za-z0-9_-]+/K/g; s/[0-9]+\.[0-9]+(ms|s)/X/g; s/:[0-9]{4,5}\b/:P/g' \
      | cut -c1-220 | sort | uniq -c | sort -rn | head -30
  done
}

spenti() {
  echo "=== quando si è spento ogni nodo ==="
  awk -F, 'NR>1 && $4==1 {last[$2]=$1} NR>1 && $4==0 && !($2 in morto) && ($2 in last) {morto[$2]=$1}
           END {for (n in last) printf "nodo %s: acceso fino a %s s, spento a %s s\n", n, last[n], (n in morto ? morto[n] : "mai")}' \
    "$OUT/traffico.csv" | sort -t' ' -k2 -n
  echo "=== ultime righe di ogni nodo (errori, panic, uscita) ==="
  for f in "$OUT"/nodo*/nodo.log; do
    echo "--- $(basename "$(dirname "$f")") ---"
    grep -aE 'panic|PANIC|thread .* panicked|fatal|FATAL|ERROR|killed|exiting|shutting|stopp' "$f" | grep -v 'iroh_relay::server::client' | tail -4 | cut -c1-240
    tail -2 "$f" | cut -c1-240
  done
  echo "=== kernel (memoria esaurita, processi uccisi) ==="
  echo "=== CPU usata dai nodi (secondi di CPU per secondo, media sull'ultima ora) ==="
  awk -F, 'NR>1 && $8!="" {if(!($2 in t0)){t0[$2]=$1;c0[$2]=$8} t1[$2]=$1;c1[$2]=$8}
           END {s=0; for(n in t1) if(t1[n]>t0[n]) s+=(c1[n]-c0[n])/(t1[n]-t0[n]); printf "totale: %.1f core\n", s}' "$OUT/traffico.csv"
  nproc
  dmesg -T 2>/dev/null | grep -iE 'oom|killed process|segfault|latens' | tail -10
  journalctl -k --since '-4 hours' 2>/dev/null | grep -iE 'oom|killed process|segfault' | tail -5
}

memoria() {
  echo "=== memoria dei nodi accesi nel tempo (MB): mediana, 90%, massimo; e traffico mediano ==="
  python3 - "$OUT/traffico.csv" <<'PY'
import csv, statistics as st, sys
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r["acceso"] == "1"]
for ruolo in ("bootstrap", "passivo", "condivide"):
    by = {}
    for r in rows:
        if r["ruolo"] == ruolo:
            by.setdefault(int(float(r["t"])) // 600 * 600, []).append(int(r["rss_kb"]) / 1024)
    if not by:
        continue
    print(f"--- {ruolo} ---")
    print(f"{'min':>5} {'campioni':>8} {'RAM med':>8} {'RAM max':>8}")
    for t in sorted(by):
        v = sorted(by[t])
        print(f"{t // 60:>5} {len(v):>8} {st.median(v):>8.0f} {v[-1]:>8.0f}")
PY
  free -m | head -2
}

if [ "${SOLO_MEMORIA:-0}" = 1 ]; then
  memoria
  exit 0
fi

if [ "${SOLO_SPENTI:-0}" = 1 ]; then
  spenti
  exit 0
fi

if [ "$SOLO_SINTESI" = 1 ]; then
  sintesi
  exit 0
fi

echo "=== 1. ferma la prova in corso ==="
python3 testbed.py clean

echo "=== 2. compilazione di fase-12 ==="
if ! command -v cc >/dev/null || ! command -v cmake >/dev/null || ! command -v pkg-config >/dev/null; then
  apt-get update -q && apt-get install -y -q build-essential cmake pkg-config git curl
fi
come_utente '[ -x ~/.cargo/bin/cargo ] || curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal'
come_utente "if [ -d $SRC/.git ]; then git -C $SRC fetch -q origin fase-12 && git -C $SRC checkout -q -B fase-12 origin/fase-12; else git clone -q -b fase-12 https://github.com/axellettieri/latens.git $SRC; fi"
come_utente ". ~/.cargo/env; cd $SRC && cargo build --release -q -p latens-node --bin latens --features diagnostica 2>&1 | grep -E '^(error|warning: unused)' ; test -x target/release/latens" \
  || { echo "COMPILAZIONE FALLITA"; exit 1; }
BIN=$SRC/target/release/latens
git -C "$SRC" log -1 --format='commit %h %s'

if [ "$RETE_VERA" = 1 ]; then
  echo "=== 3. nodo nuovo sulla rete vera (versione corretta, max 5 min) ==="
  rm -rf /tmp/latens-nuovo
  LATENS_LOG='warn,rtab=info' timeout 300 "$BIN" heads --data /tmp/latens-nuovo > /tmp/latens-nuovo.log 2>&1
  grep -vE '^\s*$' /tmp/latens-nuovo.log | sed -E 's/^[0-9T:.-]+Z +//; s/ __VEILID_LOG_KEY.*//' | sort | uniq -c | sort -rn | head -20
  rm -rf /tmp/latens-nuovo
fi

echo "=== 4. prova breve nel banco di prova, $MINUTI min, con i log di Veilid ==="
rm -rf "$OUT"
# Lo script del banco di prova dalla stessa copia appena compilata (niente cache di GitHub).
cp "$SRC/sim/testbed/testbed.py" testbed.py
ORE=$(python3 -c "print($MINUTI/60)")
LATENS_LOG='warn,rtab=debug,attach=info,stor=info,net=info' \
  python3 testbed.py run --bin "$BIN" --nodes 5 --hours "$ORE" --out "$OUT" > "$OUT.log" 2>&1
tail -6 "$OUT/stato.csv"

sintesi
spenti
tar czf "$TB/diag1.tgz" -C "$TB" diag1 diag1.log 2>/dev/null
chown "$U" "$TB/diag1.tgz"
echo "log completi: $TB/diag1.tgz"
