# Come è fatto il modello

`sim/model` è un modello della rete Latens a orologio simulato. Non manda pacchetti: conta le
operazioni che il codice di Latens 0.2.0 farebbe (letture e scritture della DHT di Veilid,
blocchi dei registri, richieste, download) e le converte in byte. Serve a capire come cambiano
i costi e la tenuta della rete con 100, 10.000 o 1 milione di utenti, cosa che il banco di
prova con nodi veri (`sim/testbed`) non può fare oltre qualche centinaio di nodi.

I due strumenti vanno usati insieme: il banco di prova misura davvero a piccola scala, il
modello estrapola. I parametri marcati STIMA in `params.py` si tarano sulle misure del banco
di prova.

## Ritmi

- **Ogni minuto simulato:** accensioni e spegnimenti, scrittura della testa di chi si accende
  o si spegne, vandali, ricerche e download.
- **Ogni giro (10 minuti, `SYNC_EVERY`):** segnali di vita ogni 3 ore, riscrittura delle teste
  sparite, lettura della directory delle teste da parte di tutti i nodi accesi, copia dei
  registri, osservazione delle tabelle delle richieste, directory dei relay, base di Veilid,
  carico dei nodi che ospitano i record, statistiche.

I giri di tutti i nodi sono allineati: nel codice ogni nodo ha la sua fase. Per i totali e le
medie non cambia nulla; i picchi istantanei sul nodo che ospita un record caldo sono una media
sul giro.

## Cosa segue fedelmente il codice

- **Directory delle teste:** 64 gruppi × 8 shard × 64 caselle, gruppo dai primi 6 bit dello
  pseudonimo, scelta della casella come `pick_slot` (la propria, poi la prima libera della
  catena, poi la più vecchia), scadenza a 7 giorni, catena letta fino al primo shard non
  affollato (75%), segnale di vita ogni 3 ore, testa "spento" alla chiusura, riscrittura entro
  un giro se la propria testa sparisce. **Ogni nodo scrive una testa**, anche chi non
  condivide nulla (come nel codice: `publish_own_head` gira per tutti).
- **Lettura delle teste:** a ogni giro ogni nodo acceso fa un `inspect` per ogni shard letto e
  rilegge le caselle cambiate dal suo ultimo giro (la copia locale di Veilid resta tra un
  avvio e l'altro). È il termine che cresce con il quadrato degli utenti.
- **Tabelle delle richieste:** 64 tabelle; ogni condivisore osserva quelle dei gruppi dei suoi
  file e, oltre alla notifica, le controlla ogni `clamp(tabelle osservate, 3, 30)` secondi
  (`watch_bucket`).
- **Directory dei relay:** 16 × 64 caselle, annuncio ogni 10 minuti.
- **Catalogo:** 120 byte per fonte nel database, tetto al 25% dello spazio libero, scadenza a
  30 giorni, recupero dei registri con 4 copie in parallelo e 8 minuti di budget per giro.
- **Download:** fino a 4 fonti, ognuna limitata dal relay a 8 Mbit/s, interrotti se il
  richiedente si spegne (riprendono alla sessione dopo).

## Approssimazioni principali

1. **Byte per messaggio:** ogni operazione DHT costa `msg_overhead` (busta, firme, cifratura)
   più il contenuto, moltiplicato per `1 + route_hops` perché Veilid instrada in modo sicuro.
   I valori sono stime da tarare.
2. **Base di Veilid:** il modello conta ping e test delle route; tutto il resto del traffico
   di Veilid è il parametro `veilid_base_bps`, da tarare con il banco di prova. La misura sui 7
   nodi veri (circa 50 KB/s per direzione) è molto più alta di quello che il modello spiega con
   i soli conti espliciti (pochi KB/s): la differenza è proprio quello che il banco di prova
   deve scomporre (Veilid nudo contro Latens).
3. **Fonti di una release:** si stimano con una binomiale sui suoi possessori (quota di chi è
   acceso), non nodo per nodo.
4. **Registri:** un cambio di registro costa un blocco piccolo; un nodo nuovo recupera i
   registri al ritmo dato da copie parallele, budget e tempo medio di una copia.
5. **Nodi che ospitano i record:** per ogni record si estraggono `set_count` nodi accesi a ogni
   giro; non c'è la geometria XOR di Veilid.
6. **Attacchi:** il vandalo sovrascrive caselle occupate con dati illeggibili (per chi legge
   sono caselle vuote); gli pseudonimi falsi rinnovano le loro teste a ogni giro; l'eclissi
   rende illeggibili interi gruppi.
7. **Crescita e ondate:** gli utenti arrivano secondo `initial_fraction`, `growth_days` e
   `flash_*`; chi c'è al minuto zero parte già a regime (acceso con la probabilità di regime,
   con la testa già in directory).

## Cosa non c'è (ancora)

- Partizioni della rete e perdita dei bootstrap.
- Versioni miste dopo un aggiornamento.
- Orologi sfasati.
- Latenza delle singole operazioni (il modello conta, non cronometra).
- Il registro dei gettoni spesi.

## Validazione

1. Lo scenario `rete_attuale` riproduce la rete vera di oggi (7 nodi): il traffico deve
   tornare con quello misurato una volta tarato `veilid_base_bps`.
2. Il banco di prova a 7, 20, 50, 100, 200 nodi dà la curva del traffico per nodo: il modello,
   con gli stessi parametri, deve stare dentro la banda delle misure.
3. Solo dopo si guardano gli scenari grandi, e sempre con l'analisi di sensibilità.
