#!/usr/bin/env bash
# Prove a scala crescente nel banco di prova (ai-one): compila il ramo di sviluppo se serve, poi fa girare
# reti di 20, 50 e 100 nodi app una dopo l'altra e alla fine stampa un confronto.
#
# Uso: bash scala.sh [--dimensioni 20,50,100] [--ore 1] [--arene N] [--modi app,idle]
# --modi: app = nodi Latens completi; idle = solo Veilid con le capacità di un nodo app.
# --varianti nome~VAR=val@VAR2=val+nome2~VAR=val : una prova per variante, con quelle variabili
#   d'ambiente per i nodi (niente spazi né virgolette; "base" senza variabili).
# --misto F: rete mista, la frazione F dei nodi app gira la release --vecchia (predefinita
#   v0.2.3, scaricata da GitHub); nei riassunti hanno il ruolo "<ruolo>-vecchio".
# --ramo R: ramo da compilare (predefinito fase-13).
# --churn: i nodi si spengono e si riaccendono come nel modello.
# --solo-analisi: rifà solo i riassunti (passi 4-7) sui risultati dell'ultima prova;
#   --passi 6,7 ne stampa solo alcuni; --commit dice quale testbed.py usare.
# --rivedi: prima di cominciare ristampa il passo 7 della prova precedente (i suoi risultati
#   vengono cancellati dalla prova nuova).
# --semi N: relay di avvio (i primi N nodi app, sempre accesi; predefinito 3, 0 = nessuno).
# Anzianità dei relay: 30 minuti invece di 3 giorni (LATENS_RELAY_PROBATION_SECS), altrimenti
# in una prova di poche ore nessun relay diventerebbe anziano.
# --arene N: MALLOC_ARENA_MAX=N per i nodi (prova della frammentazione della memoria di glibc).
# La password di sudo la chiede una volta sola, all'inizio. Poi si può lasciare andare.
set -u
if [ "$(id -u)" -ne 0 ]; then
  exec sudo env HOME_UTENTE="$HOME" UTENTE="$USER" bash "$0" "$@"
fi
H=${HOME_UTENTE:-/home/axel}
U=${UTENTE:-axel}
TB=$H/latens-tb
SRC=$H/latens-src
OUT=$TB/scala
DIM=20,50,100
MODI=app
VARIANTI=
ORE=1
MISTO=
VECCHIA=v0.2.3
EXTRA=
SOLO_ANALISI=
RIVEDI=
PASSI=
COMMIT=
RAMO=fase-13
while [ $# -gt 0 ]; do
  case "$1" in
    --dimensioni) DIM=$2; shift ;;
    --ore) ORE=$2; shift ;;
    --arene) export MALLOC_ARENA_MAX=$2; shift ;;
    --modi) MODI=$2; shift ;;
    --varianti) VARIANTI=$2; shift ;;
    --misto) MISTO=$2; shift ;;   # frazione dei nodi con la release 0.2.3 (rete mista)
    --vecchia) VECCHIA=$2; shift ;;  # versione per --misto (predefinita v0.2.3)
    --churn) EXTRA="$EXTRA --churn" ;;
    --semi) EXTRA="$EXTRA --relay-seeds $2"; shift ;;
    --solo-analisi) SOLO_ANALISI=1 ;;  # rifà solo i passi 4-6 sui risultati dell'ultima prova
    --commit) COMMIT=$2; shift ;;      # con --solo-analisi: versione di testbed.py per i riassunti
    --ramo) RAMO=$2; shift ;;
    --passi) PASSI=$2; shift ;;        # passi da stampare (4,5,6,7); predefinito tutti
    --rivedi) RIVEDI=1 ;;              # prima di cominciare stampa le liste dei relay della prova precedente
  esac
  shift
done
COMMIT=${COMMIT:-$RAMO}
export LATENS_RELAY_PROBATION_SECS=${LATENS_RELAY_PROBATION_SECS:-1800}
cd "$TB" || exit 1
come_utente() { sudo -u "$U" -H bash -c "$1"; }
passo() { [ -z "$PASSI" ] && return 0; case ",$PASSI," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
# Lista di lavoro dei relay secondo da quanto è acceso il nodo, a fine prova: dice se le liste
# diverse sono solo di chi è entrato da poco.
liste_per_eta() {
  python3 - "$OUT" <<'PY'
import glob, json, os, sys
for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "relay.json"), recursive=True)):
    try: books = json.load(open(f))
    except ValueError: continue
    print("---", os.path.relpath(os.path.dirname(f), sys.argv[1]), "---")
    print("  minuti acceso  nodi  lista med (min-max)  anziani med (min-max)")
    for a, b in ((0,15),(15,30),(30,45),(45,60),(60,90),(90,1e9)):
        g = [x for x in books.values() if a*60 <= x.get("acceso_da", 0) < b*60]
        if not g: continue
        q = lambda v: "%5d (%d-%d)" % (sorted(v)[len(v)//2], min(v), max(v))
        print("  %5d-%-6s %6d  %19s  %s" % (a, "" if b > 1e6 else b, len(g), q([len(x["working"]) for x in g]), q([x.get("seniors", 0) for x in g])))
PY
}
# Statistiche interne di Veilid (passo 7) per ogni prova trovata in "$OUT".
statistiche_veilid() {
for d in $(find "$OUT" -mindepth 1 -maxdepth 2 -type d -name '*_[0-9]*' | sort); do
  echo "######## ${d#$OUT/} ########"
  python3 - "$d" <<'PY'
import csv, glob, json, os, re, statistics as st, sys
d = sys.argv[1]
roles = {}
tp = os.path.join(d, "traffico.csv")
if os.path.exists(tp):
    roles = {int(r["nodo"]): r["ruolo"] for r in csv.DictReader(open(tp))}
def flat(v, pre=""):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from flat(x, f"{pre}.{k}" if pre else k)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            # Le voci degli elenchi hanno un nome (tipo di RPC, operazione...): si usa quello,
            # perché la posizione cambia da nodo a nodo.
            label = i
            if isinstance(x, dict):
                label = next((val for val in x.values() if isinstance(val, str)), i)
            yield from flat(x, f"{pre}[{label}]")
    elif isinstance(v, (int, float)) and not isinstance(v, bool):
        yield pre, float(v)
groups = {}
for f in glob.glob(os.path.join(d, "nodo*", "nodo.log")):
    i = int(re.search(r"nodo(\d+)", f).group(1))
    segs, cur = [], []
    for l in open(f, errors="replace"):
        m = re.match(r"veilid rpc t=(\d+) (\{.*\})\s*$", l)
        if not m:
            continue
        try:
            # Contatori soltanto: le latenze non si sommano né si dividono per minuto.
            vals = {k: x for k, x in flat(json.loads(m.group(2)))
                    if "ts" not in k.split(".")[-1] and "latency" not in k}
        except ValueError:
            continue
        t = int(m.group(1))
        if cur and t < cur[-1][0]:
            segs.append(cur); cur = []
        cur.append((t, vals))
    if cur:
        segs.append(cur)
    tot, mins = {}, 0.0
    for sg in segs:
        (t1, b) = sg[-1]
        mins += t1 / 60
        for k, x in b.items():
            tot[k] = tot.get(k, 0.0) + x
    if mins <= 0:
        continue
    g = groups.setdefault(roles.get(i, "bootstrap"), {})
    for k, x in tot.items():
        g.setdefault(k, []).append(x / mins)
if not groups:
    print("  (nessuna statistica: binario senza la voce stats di Veilid)")
for g, rates in sorted(groups.items()):
    print(f"--- {g} ({len(next(iter(rates.values())))} nodi) ---")
    top = sorted(rates.items(), key=lambda kv: -st.median(kv[1]))[:30]
    for k, v in top:
        print(f"  {st.median(v):>12.1f} {max(v):>12.1f}  {k}")
PY
done
}

if [ -n "$SOLO_ANALISI" ]; then
  # Riassunti ricalcolati con il testbed.py indicato (correzioni del conto dei MB/giorno).
  curl -fsSL "https://raw.githubusercontent.com/axellettieri/latens/$COMMIT/sim/testbed/testbed.py" -o testbed.py \
    && for d in $(find "$OUT" -name traffico.csv -printf '%h\n'); do python3 testbed.py summary "$d" >/dev/null 2>&1; done
fi
if [ -z "$SOLO_ANALISI" ]; then
if [ -n "$RIVEDI" ] && [ -d "$OUT" ]; then
  echo "=== 0. prova precedente: liste dei relay secondo da quanto è acceso il nodo ==="
  liste_per_eta
fi
echo "=== 1. compilazione di $RAMO ==="
come_utente "git -C $SRC fetch -q origin $RAMO && git -C $SRC checkout -q -B $RAMO origin/$RAMO" \
  || { echo "SCARICAMENTO DI $RAMO FALLITO"; exit 1; }
come_utente ". ~/.cargo/env; cd $SRC && cargo build --release -q -p latens-node --bin latens --features diagnostica 2>&1 | grep -E '^error'; test -x target/release/latens" \
  || { echo "COMPILAZIONE FALLITA"; exit 1; }
git -C "$SRC" log -1 --format='commit %h %s'
cp "$SRC/sim/testbed/testbed.py" testbed.py
if [ -n "$MISTO" ]; then
  mkdir -p "$TB/vecchia"
  curl -fsSL "https://github.com/axellettieri/latens/releases/download/$VECCHIA/latens-linux-x86_64.tar.gz" | tar xz -C "$TB/vecchia" \
    || { echo "SCARICAMENTO DI $VECCHIA FALLITO"; exit 1; }
  OLDBIN=$(find "$TB/vecchia" -path "*${VECCHIA#v}*" -name latens -type f | head -1)
  [ -x "$OLDBIN" ] || { echo "BINARIO $VECCHIA NON TROVATO"; exit 1; }
  echo "rete mista: $MISTO dei nodi con $("$OLDBIN" --version 2>/dev/null || echo "$VECCHIA")"
  EXTRA="$EXTRA --bin-old $OLDBIN --old-frac $MISTO"
fi

echo "=== 2. limiti del sistema per molti nodi ==="
sysctl -qw net.ipv4.neigh.default.gc_thresh1=4096 net.ipv4.neigh.default.gc_thresh2=8192 net.ipv4.neigh.default.gc_thresh3=16384
sysctl -qw net.ipv6.neigh.default.gc_thresh1=4096 net.ipv6.neigh.default.gc_thresh2=8192 net.ipv6.neigh.default.gc_thresh3=16384
sysctl -qw fs.inotify.max_user_instances=8192 fs.inotify.max_user_watches=1048576
ulimit -n 1048576
free -g | head -2

echo "=== 3. prove: $DIM nodi, $ORE ore ciascuna (MALLOC_ARENA_MAX=${MALLOC_ARENA_MAX:-predefinito}) ==="
rm -rf "$OUT" "$OUT.log"
python3 testbed.py clean
if [ -z "$VARIANTI" ]; then
  LATENS_VEILID_STATS=300 python3 testbed.py sweep --bin "$SRC/target/release/latens" --sizes "$DIM" --modes "$MODI" --hours "$ORE" $EXTRA --out "$OUT" >> "$OUT.log" 2>&1
else
  IFS='+' read -ra VV <<< "$VARIANTI"
  for v in "${VV[@]}"; do
    nome=${v%%~*}; vars=""; [ "$v" != "$nome" ] && vars=${v#*~}
    echo "--- variante $nome: ${vars:-nessuna variabile} ---"
    (
      IFS='@' read -ra EE <<< "$vars"
      for e in "${EE[@]}"; do [ -n "$e" ] && export "$e"; done
      LATENS_VEILID_STATS=300 python3 testbed.py sweep --bin "$SRC/target/release/latens" --sizes "$DIM" --modes "$MODI" --hours "$ORE" $EXTRA --out "$OUT/$nome" >> "$OUT.log" 2>&1
    )
  done
fi
tail -3 "$OUT.log"

fi
if passo 4; then
echo "=== 4. confronto ==="
python3 - "$OUT" <<'PY'
import csv, glob, json, os, statistics as st, sys
root = sys.argv[1]
print(f"{'nodi':>5} {'teste viste':>12} {'release':>8} {'vicini':>7} {'Veilid giu KB/s':>16} {'su KB/s':>8} {'RAM max MB':>11} {'spenti':>7}")
for d in sorted(glob.glob(os.path.join(root, "*_[0-9]*")) + glob.glob(os.path.join(root, "*", "*_[0-9]*"))):
    if not os.path.isdir(d):
        continue
    n = int(d.rsplit("_", 1)[1])
    print(f"--- {os.path.relpath(d, root)} ---")
    sp = os.path.join(d, "stato.csv")
    rows = list(csv.DictReader(open(sp))) if os.path.exists(sp) else []
    if not rows:
        print(f"{n:>5}  (nessuno stato Latens: nodi solo Veilid)")
    last_t = max((float(r["t"]) for r in rows), default=0)
    last = [r for r in rows if float(r["t"]) >= last_t - 1]
    num = lambda k: [float(r[k]) for r in last if r[k] not in ("", None)]
    med = lambda v: st.median(v) if v else float("nan")
    tr = list(csv.DictReader(open(os.path.join(d, "traffico.csv"))))
    rss = max((int(r["rss_kb"]) for r in tr), default=0) / 1024
    t_end = max(float(r["t"]) for r in tr)
    off = len({r["nodo"] for r in tr if float(r["t"]) >= t_end - 1 and r["acceso"] == "0"})
    if rows: print(f"{n:>5} {med(num('teste_viste')):>12.0f} {med(num('release_disponibili')):>8.0f} {med(num('pari')):>7.0f} "
          f"{med(num('veilid_giu_bps'))/1000:>16.1f} {med(num('veilid_su_bps'))/1000:>8.1f} {rss:>11.0f} {off:>7}")
    else: print(f"        RAM max {rss:.0f} MB, nodi spenti {off}")
    # Catalogo per ruolo all'ultima lettura (nella rete mista: nuovi e vecchi a parte).
    tr_role = {r["nodo"]: r["ruolo"] for r in tr}
    by_role = {}
    for r in last:
        by_role.setdefault(tr_role.get(r["nodo"], "?"), []).append(r)
    if len(by_role) > 1:
        for role, rr in sorted(by_role.items()):
            g = lambda k: med([float(x[k]) for x in rr if x[k] not in ("", None)])
            print(f"        {role}: teste {g('teste_viste'):.0f}, registri copiati {g('registri_copiati'):.0f}, release {g('release_disponibili'):.0f} ({len(rr)} nodi)")
    s = os.path.join(d, "riassunto.json")
    if os.path.exists(s):
        rj = json.load(open(s))
        if rj.get("download") or rj.get("ricerche"):
            print(f"        ricerche: {rj.get('ricerche')}  download a fine prova: {rj.get('download')}")
        for role, v in rj.get("per_ruolo", {}).items():
            print(f"        {role}: {v['nodi']} nodi, mediana {v['mb_giorno_mediana']:.0f} MB/giorno (p95 {v['mb_giorno_p95']:.0f})")
        rl = rj.get("relay")
        if rl:
            print(f"        relay: lista di lavoro mediana {rl['lista_mediana']} (min {rl['lista_min']}, max {rl['lista_max']}, vuote {rl['liste_vuote']}), "
                  f"anziani {rl['anziani_mediana']}, in attesa al massimo {rl['in_attesa_max']}, verificati {rl['verificati_mediana']}, "
                  f"in memoria {rl['in_memoria_mediana']}, relay di avvio {rl['relay_di_avvio']}")
            print(f"        liste compatibili: {rl['coppie_compatibili_pct']}% di {rl['coppie']} coppie di nodi; "
                  f"copertura mediana {rl['copertura_mediana_pct']}%, minima {rl['copertura_min_pct']}% "
                  f"({rl['nodi_accesi_da_poco']} nodi accesi da meno di 15 minuti non contati)")
PY
liste_per_eta
fi
if passo 5; then
echo "=== 5. memoria per ruolo e contenuto di Veilid ==="
for d in $(find "$OUT" -mindepth 1 -maxdepth 2 -type d -name '*_[0-9]*' | sort); do
  echo "######## ${d#$OUT/} ########"
  bash "$SRC/sim/testbed/diag.sh" --memoria --cartella "$d" 2>/dev/null | grep -v '^=== memoria'
  for n in nodo0000 nodo0003; do
    f=$d/$n/nodo.log
    [ -f "$f" ] || continue
    echo "--- $n: Veilid all'inizio e alla fine ---"
    grep -a 'veilid stats' "$f" | grep -v '|' | head -4 | cut -c1-120
    grep -a 'veilid stats' "$f" | grep -v '|' | tail -4 | cut -c1-120
    grep -a 'veilid stats.*remote |' "$f" | tail -1 | cut -c1-300
  done
done
fi
if passo 6; then
echo "=== 6. operazioni chieste da Latens a Veilid (al minuto per nodo, mediana e massimo) ==="
for d in $(find "$OUT" -mindepth 1 -maxdepth 2 -type d -name '*_[0-9]*' | sort); do
  echo "######## ${d#$OUT/} ########"
  python3 - "$d" <<'PY'
import glob, os, re, statistics as st, sys
import csv
d = sys.argv[1]
roles = {}
tp = os.path.join(d, "traffico.csv")
if os.path.exists(tp):
    roles = {int(r["nodo"]): r["ruolo"] for r in csv.DictReader(open(tp))}
groups = {}
for f in glob.glob(os.path.join(d, "nodo*", "nodo.log")):
    i = int(re.search(r"nodo(\d+)", f).group(1))
    g = roles.get(i, "?")  # per ruolo (nella rete mista anche per versione)
    def parse(l):
        m = re.search(r"t=(\d+)", l)
        if not m:
            return None
        return int(m.group(1)), {m[0]: (int(m[1]), int(m[2])) for m in re.findall(r"([\w@]+)=(\d+)/(\d+)B", l)}
    lines = [p for p in (parse(l) for l in open(f, errors="replace") if l.startswith("latens ops")) if p]
    # Con il churn il nodo.log contiene più avvii: t e contatori ripartono da zero. Si somma
    # ogni avvio per conto suo (saltando la prima riga, che contiene l'avvio stesso).
    segs, cur = [], []
    for p in lines:
        if cur and p[0] < cur[-1][0]:
            segs.append(cur); cur = []
        cur.append(p)
    if cur:
        segs.append(cur)
    tot, mins = {}, 0.0
    for sg in segs:
        # I contatori partono da zero all'avvio: si conta dall'avvio (t=0), avvio compreso,
        # così il costo dei riavvii non si perde.
        (t0, a), (t1, b) = (0, {}), sg[-1]
        mins += (t1 - t0) / 60
        for k in b:
            a0 = a.get(k, (0, 0))
            c = tot.setdefault(k, [0, 0])
            c[0] += b[k][0] - a0[0]; c[1] += b[k][1] - a0[1]
    if mins <= 0:
        continue
    rates = groups.setdefault(g, {})
    for k, (n_, b_) in tot.items():
        rates.setdefault(k, []).append((n_ / mins, b_ / mins, i))
for g, rates in sorted(groups.items()):
    if len(groups) > 1:
        print(f"--- {g} ---")
    print(f"{'operazione':>26} {'n/min med':>10} {'n/min media':>11} {'n/min max':>10} {'KB/min med':>11}")
    for k, v in sorted(rates.items()):
        n = [x[0] for x in v]; kb = [x[1] / 1024 for x in v]
        if max(n) > 0:
            top = max(v, key=lambda x: x[0])[2]
            print(f"{k:>26} {st.median(n):>10.1f} {st.mean(n):>11.1f} {max(n):>10.1f} {st.median(kb):>11.1f}   max: nodo{top:04d}")
PY
done
fi
if passo 7; then
echo "=== 7. statistiche interne di Veilid (al minuto per nodo, per ruolo: le 30 voci maggiori) ==="
statistiche_veilid
fi
tar czf "$TB/scala.tgz" -C "$TB" scala scala.log 2>/dev/null
chown "$U" "$TB/scala.tgz"
echo "log completi: $TB/scala.tgz"
