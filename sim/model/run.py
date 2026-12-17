#!/usr/bin/env python3
"""Esegue gli scenari del modello e salva i risultati.

Esempi:
  python3 run.py --scenari piccola,media --semi 3
  python3 run.py --scenari tutti --semi 5 --processi 30
  python3 run.py --sensibilita 200 --processi 30 --giorni 10
  python3 run.py --scenari grande --imposta veilid_base_bps=120000 --imposta veilid_base_scaling=pari

Uscite in --uscita (predefinito: ../../docs/simulazione/risultati):
  <scenario>__s<seme>.csv    una riga ogni 10 minuti simulati
  riassunto.csv              una riga per esecuzione, con le medie dell'ultimo giorno
  parametri.json             i parametri di ogni esecuzione
Poi `python3 report.py` fa grafici e rapporto.
"""

import argparse
import csv
import json
import math
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import asdict, fields

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from params import SCENARI, SENSIBILITA, Params  # noqa: E402
from model import Model, Stats  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.normpath(os.path.join(HERE, "..", "..", "docs", "simulazione", "risultati"))


def parse_value(raw, current):
    if isinstance(current, bool):
        return raw.lower() in ("1", "true", "si", "sì", "yes")
    if isinstance(current, int):
        return int(float(raw))
    if isinstance(current, float):
        return float(raw)
    if isinstance(current, (dict, list)):
        return json.loads(raw)
    return raw


def one(job):
    name, seed, overrides, out = job
    p = Params(seed=seed).scaled(**overrides)
    t0 = time.time()
    rows = Model(p).run()
    path = os.path.join(out, f"{name}__s{seed}.csv")
    cols = [f.name for f in fields(Stats)]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in rows:
            w.writerow([getattr(r, c) for c in cols])
    # Riassunto: media dell'ultimo giorno simulato (o di tutto, se più corto).
    last = [r for r in rows if r.t >= max(0.0, p.days - 1)] or rows
    summary = {"scenario": name, "seme": seed, "secondi": round(time.time() - t0, 1)}
    for c in cols:
        vals = [getattr(r, c) for r in last]
        vals = [v for v in vals if not (isinstance(v, float) and math.isnan(v))]
        summary[c] = float(np.mean(vals)) if vals else float("nan")
    # Massimi su tutto il periodo per le grandezze di picco.
    for c in ("byte_controllo_nodo_giorno_max", "carico_record_max_rps", "gruppi_pieni", "relay_byte_giorno_max"):
        summary[c + "_picco"] = float(max(getattr(r, c) for r in rows))
    summary["teste_perse_totale"] = int(sum(r.teste_perse_giro for r in rows))
    return summary, {"scenario": name, "seme": seed, **asdict(p)}


def latin_hypercube(n, rng):
    """n punti nello spazio di SENSIBILITA, uno per fascia su ogni variabile."""
    k = len(SENSIBILITA)
    u = (rng.permuted(np.tile(np.arange(n), (k, 1)), axis=1).T + rng.random((n, k))) / n
    pts = []
    for row in u:
        d = {}
        for (name, lo, hi, log), x in zip(SENSIBILITA, row):
            v = math.exp(math.log(lo) + x * (math.log(hi) - math.log(lo))) if log else lo + x * (hi - lo)
            d[name] = int(round(v)) if isinstance(getattr(Params(), name), int) else v
        pts.append(d)
    return pts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenari", default="piccola", help="nomi separati da virgola, o 'tutti'")
    ap.add_argument("--semi", type=int, default=1, help="ripetizioni con semi diversi")
    ap.add_argument("--sensibilita", type=int, default=0, help="punti dell'ipercubo latino")
    ap.add_argument("--giorni", type=float, default=None, help="sostituisce la durata degli scenari")
    ap.add_argument("--imposta", action="append", default=[], help="parametro=valore (ripetibile)")
    ap.add_argument("--processi", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--uscita", default=DEFAULT_OUT)
    a = ap.parse_args()

    os.makedirs(a.uscita, exist_ok=True)
    base = Params()
    common = {}
    for kv in a.imposta:
        k, v = kv.split("=", 1)
        if not hasattr(base, k):
            sys.exit(f"parametro sconosciuto: {k}")
        common[k] = parse_value(v, getattr(base, k))
    if a.giorni is not None:
        common["days"] = a.giorni

    jobs = []
    names = list(SCENARI) if a.scenari == "tutti" else [s for s in a.scenari.split(",") if s]
    for name in names:
        if name not in SCENARI:
            sys.exit(f"scenario sconosciuto: {name} (noti: {', '.join(SCENARI)})")
        for s in range(1, a.semi + 1):
            jobs.append((name, s, {**SCENARI[name], **common}, a.uscita))
    if a.sensibilita:
        rng = np.random.default_rng(12345)
        for i, pt in enumerate(latin_hypercube(a.sensibilita, rng)):
            jobs.append((f"sens{i:04d}", 1, {**pt, **common}, a.uscita))
    if not jobs:
        sys.exit("niente da eseguire")

    print(f"{len(jobs)} esecuzioni su {a.processi} processi, uscita in {a.uscita}")
    summaries, params = [], []
    with ProcessPoolExecutor(max_workers=a.processi) as ex:
        futs = {ex.submit(one, j): j for j in jobs}
        for i, f in enumerate(as_completed(futs), 1):
            j = futs[f]
            try:
                s, p = f.result()
            except Exception as e:  # una esecuzione fallita non ferma le altre
                print(f"[{i}/{len(jobs)}] {j[0]} seme {j[1]}: ERRORE {e}")
                continue
            summaries.append(s)
            params.append(p)
            print(f"[{i}/{len(jobs)}] {s['scenario']} seme {s['seme']}: {s['secondi']} s, "
                  f"controllo p50 {s['byte_controllo_nodo_giorno_p50'] / 1e6:.0f} MB/giorno, "
                  f"teste presenti {s['teste_utenti_presenti']:.0%}, download ok {s['download_ok']:.0%}")
    summaries.sort(key=lambda s: (s["scenario"], s["seme"]))
    path = os.path.join(a.uscita, "riassunto.csv")
    old = []
    if os.path.exists(path):
        with open(path) as f:
            old = [r for r in csv.DictReader(f)
                   if (r["scenario"], int(r["seme"])) not in {(s["scenario"], s["seme"]) for s in summaries}]
    cols = list(summaries[0].keys()) if summaries else []
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in old + summaries:
            w.writerow(r)
    ppath = os.path.join(a.uscita, "parametri.json")
    allp = []
    if os.path.exists(ppath):
        with open(ppath) as f:
            allp = [x for x in json.load(f)
                    if (x["scenario"], x["seme"]) not in {(p["scenario"], p["seme"]) for p in params}]
    with open(ppath, "w") as f:
        json.dump(allp + params, f, indent=1, ensure_ascii=False)
    print(f"riassunto: {path}")


if __name__ == "__main__":
    main()
