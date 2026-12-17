# Fonti dei parametri

| Parametro | Valore | Fonte |
|---|---|---|
| Quota di chi non condivide | ~70% | Adar e Huberman, "Free Riding on Gnutella", First Monday, 2000 |
| Forma delle sessioni | Weibull o log-normale, arrivi di Poisson | Stutzbach e Rejaie, "Understanding Churn in Peer-to-Peer Networks", IMC 2006 |
| Sessioni brevi | 87,6% sotto le 8 ore, 2,5% oltre le 24 | Trautwein et al., "Design and Evaluation of IPFS", SIGCOMM 2022 |
| Sessioni BitTorrent | media 13 ore, massimo 35 giorni; file mediani sopra i 600 MB | Bellissimo, Levine e Shenoy, "Exploring the Use of BitTorrent as the Basis for a Large Trace Repository", 2004 |
| Andamento giornaliero | 16–28 milioni di utenti contemporanei, escursione giornaliera di almeno 10 milioni | Wang e Kangasharju, "Measuring Large-Scale Distributed Systems: Case of BitTorrent Mainline DHT", IEEE P2P 2013 |
| Nodi dietro NAT | almeno il 52% | Henningsen et al., "Mapping the Interplanetary Filesystem", IFIP Networking 2020 |
| Popolarità | lontana da Zipf, testa schiacciata ("scarica al massimo una volta") | Gummadi et al., "Measurement, Modeling, and Analysis of a Peer-to-Peer File-Sharing Workload", SOSP 2003 |
| Popolarità | Mandelbrot-Zipf | Saleh e Hefeeda, "Modeling and Caching of Peer-to-Peer Traffic", ICNP 2006 |
| Velocità di rete | mediana mondiale fissa 97,6 / 52,8 Mbit/s (gennaio 2025) | Ookla Speedtest Global Index |
| Velocità di rete, Italia | mediana 50 / 20,2 Mbit/s nei test da browser | SpeedOf.Me, 2026 |
| Costanti di Latens | vedi i commenti CODICE in `sim/model/params.py` | codice di Latens 0.2.0 |
| Costanti di Veilid | ping 10–120 s, 1 salto di instradamento, 32 osservatori per record, 128 record remoti | veilid-core 0.6.0 (`state_reason.rs`, `veilid_config.rs`) |
| Traffico misurato | circa 50 KB/s per direzione per nodo con 7 nodi | scheda Stato dei nodi reali, dicembre 2026 |

Gli studi sul file sharing sono quasi tutti di 10–20 anni fa: reti più grandi, ma comportamenti
delle persone (sessioni, quota di chi condivide, popolarità) simili. Per questo i parametri
che contano di più sono anche nell'analisi di sensibilità (`SENSIBILITA` in `params.py`): si
vede quanto cambiano i risultati se i valori veri sono diversi.
