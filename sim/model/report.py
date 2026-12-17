#!/usr/bin/env python3
"""Grafici e rapporto dai risultati di run.py.

  python3 report.py [--risultati DIR]

Scrive in DIR/../ (docs/simulazione): grafici/*.png e RAPPORTO.md.
"""

import argparse
import csv
import glob
import math
import os
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.normpath(os.path.join(HERE, "..", "..", "docs", "simulazione", "risultati"))

SERIE = [
    ("byte_controllo_nodo_giorno_p50", "Traffico di controllo per nodo (mediana)", 1e6, "MB al giorno"),
    ("byte_controllo_nodo_giorno_p95", "Traffico di controllo per nodo (95° percentile)", 1e6, "MB al giorno"),
    ("teste_utenti_presenti", "Utenti attivi con la testa nella directory", 0.01, "%"),
    ("pubblicatori_visibili", "Pubblicatori vivi visibili a un lettore", 0.01, "%"),
    ("letture_teste_giro", "Operazioni DHT per giro e per nodo (teste)", 1, "operazioni"),
    ("carico_record_max_rps", "Richieste al secondo sul nodo che ospita il record più caldo", 1, "richieste/s"),
    ("ricerche_ok", "Ricerche con almeno una fonte accesa", 0.01, "%"),
    ("download_ok", "Download con almeno una fonte accesa", 0.01, "%"),
    ("catalogo_nuovi", "Completezza del catalogo dei nodi entrati da meno di 1 giorno", 0.01, "%"),
]


def load(dirpath):
    runs = defaultdict(list)
    for path in sorted(glob.glob(os.path.join(dirpath, "*__s*.csv"))):
        name = os.path.basename(path).split("__s")[0]
        with open(path) as f:
            rows = list(csv.DictReader(f))
        runs[name].append({k: np.array([float(r[k]) if r[k] not in ("", "nan") else np.nan for r in rows])
                           for k in rows[0]})
    return runs


def mean_band(series):
    """Media e banda tra minimo e massimo dei semi, sulla lunghezza comune."""
    n = min(len(s) for s in series)
    m = np.vstack([s[:n] for s in series])
    with np.errstate(all="ignore"):
        return np.nanmean(m, axis=0), np.nanmin(m, axis=0), np.nanmax(m, axis=0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--risultati", default=DEFAULT)
    a = ap.parse_args()
    runs = load(a.risultati)
    if not runs:
        raise SystemExit(f"nessun risultato in {a.risultati}")
    outdir = os.path.dirname(a.risultati.rstrip("/"))
    gdir = os.path.join(outdir, "grafici")
    os.makedirs(gdir, exist_ok=True)

    named = {k: v for k, v in runs.items() if not k.startswith("sens")}
    for key, title, scale, unit in SERIE:
        fig, ax = plt.subplots(figsize=(9, 4.5))
        for name, series in sorted(named.items()):
            t = series[0]["t"][: min(len(s["t"]) for s in series)]
            m, lo, hi = mean_band([s[key] for s in series])
            ax.plot(t, m / scale, label=name, lw=1.4)
            if len(series) > 1:
                ax.fill_between(t, lo / scale, hi / scale, alpha=0.15)
        ax.set_title(title)
        ax.set_xlabel("giorni simulati")
        ax.set_ylabel(unit)
        if key.startswith("byte") or key.startswith("carico") or key.startswith("letture"):
            ax.set_yscale("log")
        ax.grid(alpha=0.3)
        ax.legend(fontsize=7, ncol=2)
        fig.tight_layout()
        fig.savefig(os.path.join(gdir, f"{key}.png"), dpi=110)
        plt.close(fig)

    # Riassunto per scenario: media sui semi del riassunto.csv.
    summ = defaultdict(list)
    with open(os.path.join(a.risultati, "riassunto.csv")) as f:
        for r in csv.DictReader(f):
            summ[r["scenario"]].append(r)

    def avg(rows, k):
        v = [float(r[k]) for r in rows if r.get(k) not in (None, "", "nan")]
        v = [x for x in v if not math.isnan(x)]
        return (np.mean(v), np.min(v), np.max(v)) if v else (math.nan, math.nan, math.nan)

    lines = ["# Simulazione della rete Latens: risultati", "",
             "Generato da `sim/model/report.py`. Valori dell'ultimo giorno simulato, media sui semi "
             "(tra parentesi minimo e massimo). Il modello e i suoi limiti sono in [MODELLO.md](MODELLO.md), "
             "le fonti dei parametri in [FONTI.md](FONTI.md).", "",
             "| scenario | semi | utenti | accesi | controllo MB/giorno p50 | p95 | teste presenti | visibili | carico record max (rich./s) | ricerche ok | download ok | DB catalogo MB p50 |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]

    def fmt(t, scale=1, pct=False):
        m, lo, hi = t
        if math.isnan(m):
            return "–"
        if pct:
            return f"{m:.0%}" if lo == hi else f"{m:.0%} ({lo:.0%}–{hi:.0%})"
        return f"{m / scale:,.0f}" if lo == hi else f"{m / scale:,.0f} ({lo / scale:,.0f}–{hi / scale:,.0f})"

    for name in sorted(summ, key=lambda n: (n.startswith("sens"), n)):
        if name.startswith("sens"):
            continue
        rows = summ[name]
        lines.append("| " + " | ".join([
            name, str(len(rows)), fmt(avg(rows, "utenti")), fmt(avg(rows, "accesi")),
            fmt(avg(rows, "byte_controllo_nodo_giorno_p50"), 1e6), fmt(avg(rows, "byte_controllo_nodo_giorno_p95"), 1e6),
            fmt(avg(rows, "teste_utenti_presenti"), pct=True), fmt(avg(rows, "pubblicatori_visibili"), pct=True),
            fmt(avg(rows, "carico_record_max_rps_picco")), fmt(avg(rows, "ricerche_ok"), pct=True),
            fmt(avg(rows, "download_ok"), pct=True), fmt(avg(rows, "db_catalogo_mb_p50")),
        ]) + " |")

    sens = [r for n, rr in summ.items() if n.startswith("sens") for r in rr]
    if sens:
        lines += ["", "## Analisi di sensibilità", "",
                  f"{len(sens)} punti dell'ipercubo latino. Correlazione di rango (Spearman) tra ogni "
                  "parametro e i risultati principali: vicino a ±1 il parametro decide, vicino a 0 conta poco.", ""]
        import json
        with open(os.path.join(a.risultati, "parametri.json")) as f:
            pmap = {(p["scenario"], int(p["seme"])): p for p in json.load(f)}
        from params import SENSIBILITA
        outs = ["byte_controllo_nodo_giorno_p50", "teste_utenti_presenti", "download_ok", "carico_record_max_rps_picco"]
        lines.append("| parametro | " + " | ".join(outs) + " |")
        lines.append("|---|" + "---|" * len(outs))

        def rank(x):
            return np.argsort(np.argsort(x)).astype(float)
        for pname, *_ in SENSIBILITA:
            xs = np.array([float(pmap[(r["scenario"], int(r["seme"]))][pname]) for r in sens])
            cells = []
            for o in outs:
                ys = np.array([float(r[o]) for r in sens])
                ok = ~np.isnan(ys)
                if ok.sum() < 3 or np.std(xs[ok]) == 0:
                    cells.append("–")
                    continue
                cells.append(f"{np.corrcoef(rank(xs[ok]), rank(ys[ok]))[0, 1]:+.2f}")
            lines.append(f"| {pname} | " + " | ".join(cells) + " |")

    lines += ["", "## Grafici", ""]
    for key, title, *_ in SERIE:
        lines.append(f"![{title}](grafici/{key}.png)")
    path = os.path.join(outdir, "RAPPORTO.md")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"rapporto: {path}")


if __name__ == "__main__":
    main()
