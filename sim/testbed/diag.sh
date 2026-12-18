#!/usr/bin/env bash
# Diagnostica del banco di prova su una macchina Linux (ai-one): compila Latens dal ramo
# fase-12, prova un nodo nuovo sulla rete vera e fa una prova breve con i log di Veilid.
# Uso: bash diag.sh   (chiede la password di sudo)
set -u
TB=~/latens-tb
SRC=~/latens-src
OUT=$TB/diag1
cd "$TB" || exit 1

echo "=== 1. ferma la prova in corso ==="
sudo python3 testbed.py clean

echo "=== 2. compilazione di fase-12 ==="
if ! command -v cc >/dev/null || ! command -v cmake >/dev/null || ! command -v pkg-config >/dev/null; then
  sudo apt-get update -q && sudo apt-get install -y -q build-essential cmake pkg-config git curl
fi
if [ ! -x ~/.cargo/bin/cargo ]; then
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
. ~/.cargo/env
if [ -d "$SRC/.git" ]; then
  git -C "$SRC" fetch -q origin fase-12 && git -C "$SRC" checkout -q -B fase-12 origin/fase-12
else
  git clone -q -b fase-12 https://github.com/axellettieri/latens.git "$SRC"
fi
(cd "$SRC" && cargo build --release -q -p latens-node --bin latens) || { echo "COMPILAZIONE FALLITA"; exit 1; }
BIN=$SRC/target/release/latens
git -C "$SRC" log -1 --format='commit %h %s'

echo "=== 3. nodo nuovo sulla rete vera (versione corretta, max 5 min) ==="
rm -rf /tmp/latens-nuovo
timeout 300 "$BIN" heads --data /tmp/latens-nuovo 2>&1 | tail -15
rm -rf /tmp/latens-nuovo

echo "=== 4. prova breve nel banco di prova, 15 min, con i log di Veilid ==="
sudo rm -rf "$OUT"
curl -fsSL -o testbed.py https://raw.githubusercontent.com/axellettieri/latens/fase-12/sim/testbed/testbed.py
sudo env LATENS_LOG='warn,rtab=debug,attach=info,stor=info,dht=info' \
  python3 testbed.py run --bin "$BIN" --nodes 5 --hours 0.25 --out "$OUT" > "$OUT.log" 2>&1
tail -6 "$OUT/stato.csv"

echo "=== 5. sintesi dei log ==="
for n in 0000 0003; do
  f=$OUT/nodo$n/nodo.log
  echo "--- nodo$n ---"
  sudo grep -E 'stage:|Bootstrap with|own bootstrap|only bootstrap|Published new|bootstrap peers|not ready|ready in|record not available|head|relay' "$f" \
    | sed -E 's/^[0-9T:.-]+Z +//; s/ __VEILID_LOG_KEY.*//; s/VLD0:[A-Za-z0-9_-]+/K/g; s/[0-9]+\.[0-9]+(ms|s)/X/g' \
    | sort | uniq -c | sort -rn | head -25
done
sudo tar czf "$TB/diag1.tgz" -C "$TB" diag1 diag1.log 2>/dev/null
sudo chown "$USER" "$TB/diag1.tgz"
echo "log completi: $TB/diag1.tgz"
