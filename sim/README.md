# Simulazione della rete Latens

Due strumenti che si completano:

| | Banco di prova (`testbed/`) | Modello (`model/`) |
|---|---|---|
| Cosa | nodi Latens e Veilid veri, ognuno con il suo IP | conteggio delle operazioni con le regole del codice |
| Scala | da 7 a qualche centinaio di nodi (circa 100 MB di RAM per nodo) | da 100 a 1 milione di utenti |
| Tempo | reale (ore) | simulato (30 giorni in pochi minuti) |
| Serve a | misurare il traffico vero e tarare il modello | capire cosa succede quando la rete cresce |
| Requisiti | Linux, root, `ip`, `tc` (netem), `curl`; meglio una VM dedicata | Python 3 con numpy e matplotlib |

Le conclusioni si traggono solo dal modello **tarato** sul banco di prova: i valori marcati
STIMA in `model/params.py` sono ipotesi finché le misure non li confermano.

## 1. Banco di prova

Su una VM Debian (per esempio nel Proxmox del Dell: 100 GB di RAM, 28–30 thread), come root:

```sh
apt-get install -y iproute2 curl python3
# Binario statico della release (lo stesso dei server):
curl -fsSL -o latens.tgz https://github.com/axellettieri/latens/releases/download/v0.2.0/latens-linux-x86_64.tar.gz
tar xzf latens.tgz --strip-components=1 latens-0.2.0-linux-x86_64/latens
# Controllo della macchina: namespace, bridge, netem, collegamenti TCP e UDP.
python3 sim/testbed/testbed.py check
# Prima prova: 7 nodi per 2 ore (deve tornare con la rete vera).
python3 sim/testbed/testbed.py run --bin ./latens --nodes 7 --hours 2 --out risultati-tb/app_0007
# La curva: Veilid nudo e Latens completo, da 7 a 200 nodi, 2 ore ciascuno (~20 ore).
python3 sim/testbed/testbed.py sweep --bin ./latens --sizes 7,20,50,100,200 --hours 2 --out risultati-tb
```

Ogni prova scrive:
- `traffico.csv`: byte mandati e ricevuti da ogni nodo, memoria e CPU, ogni minuto;
- `stato.csv`: teste viste, registri copiati, release disponibili, traffico Veilid secondo
  il nodo, ogni 5 minuti;
- `eventi.csv`: download, accensioni e spegnimenti;
- `riassunto.json`: MB al giorno per nodo (mediana, 95° percentile, massimo) per ruolo, e RAM.

Opzioni utili:
- `--churn`: accende e spegne i nodi come gli utenti veri;
- `--mode veilid`: solo Veilid, senza Latens, per separare i due costi;
- `--loss`: perdita dei pacchetti;
- `--keep`: lascia la rete accesa alla fine, per guardarci dentro.

`testbed.py clean` toglie tutto: namespace, bridge, processi.

La rete del banco di prova usa indirizzi 11.0.0.0/8 (pubblici per Veilid, che scarta i blocchi
riservati; i nodi così fanno anche da relay) e una chiave di rete nuova a ogni prova. I namespace
non hanno un gateway: niente esce dalla macchina e niente tocca la rete Latens vera.

## 2. Modello

```sh
cd sim/model
python3 run.py --scenari tutti --semi 5 --processi 30        # tutti gli scenari con nome
python3 run.py --sensibilita 300 --giorni 10 --processi 30   # analisi di sensibilità
python3 report.py                                            # grafici e docs/simulazione/RAPPORTO.md
```

- Scenari con nome in `params.py` (`SCENARI`): rete attuale, 100 / 1.000 / 10.000 /
  100.000 / 1 milione di utenti, crescita, ondata dopo un post, vandali, pseudonimi falsi,
  eclissi, pubblicatori fantasma, pochi o molti nodi attivi.
- Ogni parametro si cambia da riga di comando:
  `--imposta veilid_base_bps=90000 --imposta veilid_base_scaling=pari`.
- I tempi: 10.000 utenti per 30 giorni in circa 20 secondi; 1 milione per 7 giorni in qualche
  minuto. Un processo per esecuzione, quindi gli Xeon contano più della GPU.

Come è fatto e cosa approssima: [docs/simulazione/MODELLO.md](../docs/simulazione/MODELLO.md).
Da dove vengono i parametri: [docs/simulazione/FONTI.md](../docs/simulazione/FONTI.md).

## Taratura

1. Banco di prova a 7 nodi contro la rete vera: devono tornare.
2. Dalla curva del banco di prova (Veilid nudo contro Latens, da 7 a 200 nodi) si ricavano
   `veilid_base_bps`, `veilid_base_scaling`, `msg_overhead` e `peers_target`.
3. Il modello con quei valori deve stare dentro le misure del banco di prova a tutte le
   scale provate; solo dopo si leggono gli scenari grandi.
