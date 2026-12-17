# Simulazione della rete Latens: risultati

> **Risultati preliminari, modello non ancora tarato** (17/12/2026): il traffico di base di Veilid è escluso (`veilid_base_bps = 0`) finché il banco di prova non lo misura. Servono a vedere dove sono i problemi, non a quantificarli.

Generato da `sim/model/report.py`. Valori dell'ultimo giorno simulato, media sui semi (tra parentesi minimo e massimo). Il modello e i suoi limiti sono in [MODELLO.md](MODELLO.md), le fonti dei parametri in [FONTI.md](FONTI.md).

| scenario | semi | utenti | accesi | controllo MB/giorno p50 | p95 | teste presenti | visibili | carico record max (rich./s) | ricerche ok | download ok | DB catalogo MB p50 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| crescita | 2 | 20,000 | 3,552 (3,534–3,569) | 1,166 (1,165–1,166) | 2,005 (1,998–2,012) | 100% | 100% | 25 (24–25) | 55% (54%–55%) | 54% (54%–55%) | 103 (101–105) |
| eclissi | 2 | 10,000 | 1,739 (1,737–1,740) | 734 (733–735) | 1,441 (1,438–1,444) | 100% | 87% (87%–87%) | 16 (15–16) | 52% (52%–52%) | 51% (51%–51%) | 44 (43–45) |
| enorme | 2 | 1,000,000 | 181,264 (181,231–181,297) | 15,641 (15,636–15,646) | 16,647 (16,641–16,654) | 3% (3%–3%) | 11% (11%–11%) | 1,576 (1,575–1,578) | 31% (31%–31%) | 31% (31%–31%) | 229 (229–230) |
| fantasmi | 2 | 10,000 | 1,731 (1,729–1,733) | 735 (734–736) | 1,436 (1,435–1,437) | 100% | 100% | 15 (15–16) | 54% (53%–54%) | 54% (53%–54%) | 85 (83–86) |
| grande | 2 | 10,000 | 1,731 (1,729–1,733) | 735 (734–736) | 1,436 (1,435–1,437) | 100% | 100% | 15 (15–16) | 54% (53%–54%) | 54% (53%–54%) | 51 (50–52) |
| media | 2 | 1,000 | 179 (171–187) | 322 (315–328) | 1,070 (1,060–1,080) | 100% | 100% | 2 (2–2) | 50% (48%–51%) | 49% (47%–51%) | 5 (5–5) |
| molti_attivi | 2 | 10,000 | 2,358 (2,344–2,373) | 835 (834–837) | 1,518 (1,518–1,519) | 100% | 100% | 26 (25–26) | 60% (60%–60%) | 60% (60%–60%) | 60 (58–62) |
| molto_grande | 2 | 100,000 | 17,611 (17,493–17,728) | 2,750 (2,750–2,750) | 3,935 (3,924–3,946) | 34% (34%–34%) | 97% (97%–98%) | 156 (156–157) | 55% (55%–55%) | 55% (55%–55%) | 199 (198–200) |
| ondata | 2 | 25,000 | 4,372 (4,340–4,404) | 1,468 (1,466–1,471) | 2,254 (2,250–2,259) | 100% | 100% | 49 (49–49) | 55% (55%–55%) | 55% (55%–55%) | 127 (125–128) |
| piccola | 2 | 100 | 16 (14–19) | 264 (243–285) | 1,023 (990–1,056) | 100% | 100% | 0 (0–0) | 39% (34%–45%) | 21% (18%–25%) | 1 (0–1) |
| pochi_attivi | 2 | 10,000 | 1,550 (1,547–1,553) | 641 (640–642) | 1,350 (1,349–1,351) | 100% | 100% | 12 (12–12) | 51% (51%–51%) | 52% (52%–52%) | 48 (46–49) |
| rete_attuale | 2 | 7 | 6 (5–7) | 729 (714–744) | 997 (850–1,144) | 100% | 100% | 0 (0–0) | 54% (47%–60%) | 19% (17%–22%) | 0 (0–0) |
| sybil | 2 | 10,000 | 1,725 (1,716–1,735) | 10,840 (10,833–10,847) | 11,526 (11,520–11,531) | 18% (18%–18%) | 60% (60%–60%) | 15 (15–16) | 45% (45%–45%) | 45% (45%–45%) | 12 (12–12) |
| vandali_molti | 2 | 10,000 | 1,721 (1,716–1,726) | 1,183 (1,180–1,185) | 1,912 (1,906–1,918) | 18% (18%–18%) | 61% (60%–61%) | 15 (15–16) | 46% (46%–46%) | 46% (45%–46%) | 12 (12–13) |
| vandalo | 2 | 10,000 | 1,761 (1,747–1,775) | 811 (810–812) | 1,547 (1,545–1,550) | 22% (22%–22%) | 68% (68%–69%) | 16 (15–16) | 48% (48%–48%) | 47% (47%–47%) | 14 (13–14) |

## Grafici

![Traffico di controllo per nodo (mediana)](grafici/byte_controllo_nodo_giorno_p50.png)
![Traffico di controllo per nodo (95° percentile)](grafici/byte_controllo_nodo_giorno_p95.png)
![Utenti attivi con la testa nella directory](grafici/teste_utenti_presenti.png)
![Pubblicatori vivi visibili a un lettore](grafici/pubblicatori_visibili.png)
![Operazioni DHT per giro e per nodo (teste)](grafici/letture_teste_giro.png)
![Richieste al secondo sul nodo che ospita il record più caldo](grafici/carico_record_max_rps.png)
![Ricerche con almeno una fonte accesa](grafici/ricerche_ok.png)
![Download con almeno una fonte accesa](grafici/download_ok.png)
![Completezza del catalogo dei nodi entrati da meno di 1 giorno](grafici/catalogo_nuovi.png)
