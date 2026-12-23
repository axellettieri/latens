#!/usr/bin/env python3
"""Guarda dentro l'ultima prova del banco: nodi più carichi, download non finiti, liste dei
relay troppo corte. Legge soltanto.  Uso: python3 sospetti.py CARTELLA_DELLA_PROVA"""
import collections, csv, glob, json, os, re, sys

d = sys.argv[1]
rows = collections.defaultdict(list)
role = {}
for r in csv.DictReader(open(os.path.join(d, "traffico.csv"))):
    i = int(r["nodo"])
    role[i] = r["ruolo"]
    rows[i].append((float(r["t"]), int(r["acceso"]), int(r["inviati"]), int(r["ricevuti"])))
events = collections.defaultdict(list)
for l in open(os.path.join(d, "eventi.csv")).read().splitlines()[1:]:
    t, i, ev, det = (l.split(",") + ["", ""])[:4]
    events[int(i)].append((float(t), ev, det))
end = max(x[-1][0] for x in rows.values())


def rate(i, a, b):
    """GB/giorno inviati, ricevuti e minuti da acceso tra a e b."""
    on = s = r = 0
    for p, q in zip(sorted(rows[i]), sorted(rows[i])[1:]):
        if a <= p[0] and q[0] <= b and p[1] and q[1] and q[2] >= p[2] and q[3] >= p[3]:
            on += q[0] - p[0]; s += q[2] - p[2]; r += q[3] - p[3]
    k = 86400 / on / 1e9 if on else 0
    return s * k, r * k, on / 60


def alive(i):
    return bool(sorted(rows[i])[-1][1])


def story(i):
    return " ".join(f"{e}@{t/60:.0f}" for t, e, _ in events[i] if e in ("acceso", "spento")) or "sempre acceso"


def ops(i):
    """Operazioni al minuto dell'avvio più lungo."""
    best = (0, "")
    for l in open(os.path.join(d, f"nodo{i:04d}", "nodo.log"), errors="replace"):
        m = re.match(r"latens ops t=(\d+) (.*)", l)
        if m and int(m[1]) >= best[0]:
            best = (int(m[1]), m[2])
    if not best[0]:
        return "-"
    v = sorted(((int(n) * 60 / best[0], k) for k, n in re.findall(r"([\w@]+)=(\d+)/", best[1])), reverse=True)
    return ", ".join(f"{k} {n:.1f}" for n, k in v[:8])


print("=== A. nodi più carichi (GB/giorno, dopo i primi 15 minuti) ===")
tot = sorted(((sum(rate(i, 900, end)[:2]), i) for i in rows if rate(i, 900, end)[2] >= 10), reverse=True)
print("distribuzione:", " ".join(f"{g:.0f}" for g, _ in tot))
for g, i in tot[:8]:
    s, r, m = rate(i, 900, end)
    print(f"nodo{i:04d} {role[i]}: {g:.0f} (invia {s:.0f}, riceve {r:.0f}) in {m:.0f} min; {story(i)}")
    print("   ogni 10 min:", " ".join(
        "-" if not rate(i, a, a + 600)[2] else f"{sum(rate(i, a, a + 600)[:2]):.0f}" for a in range(0, int(end), 600)))
    print("   operazioni/min:", ops(i))

print("=== B. download non finiti ===")
owner = {}
for f in glob.glob(os.path.join(d, "nodo*", "condivisi", "*")):
    owner.setdefault(os.path.basename(f), int(re.search(r"nodo(\d+)", f)[1]))
for f in sorted(glob.glob(os.path.join(d, "nodo*", "downloads.json"))):
    i = int(re.search(r"nodo(\d+)", f)[1])
    for x in json.load(open(f)):
        if x["done"]:
            continue
        o = owner.get(x["name"])
        asked = [t for t, e, h in events[i] if e == "download" and x["hash"].startswith(h)]
        print(f"nodo{i:04d} ({'acceso' if alive(i) else 'spento'}) chiesto al minuto "
              f"{'/'.join(f'{t/60:.0f}' for t in asked)}: fonte " +
              ("ignota" if o is None else f"nodo{o:04d} {'acceso' if alive(o) else 'spento'} a fine prova; {story(o)}"))

print("=== C. liste dei relay corte ===")
books = json.load(open(os.path.join(d, "relay.json")))
for i, b in books.items():
    i = int(i)
    if len(b["working"]) < 50:
        info = {k: v for k, v in b.items() if isinstance(v, (int, float, str)) or v is None}
        print(f"nodo{i:04d} {role[i]}: lista {len(b['working'])}, acceso da {b.get('acceso_da', 0)/60:.0f} min; {story(i)}")
        print("  ", json.dumps(info)[:600])
        print("   operazioni/min:", ops(i))
