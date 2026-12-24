# Proposta: richieste che arrivano solo a chi ha il file

Stato: **approvata il 20/12/2026**; B e A applicati il 22/12/2026 (A dalla 0.2.4: pubblicata con la 0.3.0; i nodi 0.2.3 e precedenti non vedono più le richieste dei nuovi).
B è implementata nella fase 12: `crates/latens-node/src/inbox.rs`, campo `ext` 2 della testa,
primo giro diretto in `session::fetch` (fino a 5 fonti, 15 s di attesa poi la tabella).

## 1. Il problema, misurato

Nel banco di prova (50 nodi, 0.2.3) un nodo scambia ancora circa **33–35 GB al giorno**.
Veilid da solo, senza attività di Latens, ne fa circa **2**. Quasi tutta la differenza viene
dalle **tabelle delle richieste**:

| Al minuto per nodo (50 nodi, 2 ore) | Operazioni |
|---|---|
| notifiche di cambiamento ricevute | 16 |
| letture dopo una notifica | 25 |
| controlli di riserva | 13 |
| valori arrivati con la notifica | 13 |
| teste, directory dei relay, scritture | meno di 10 in tutto |

Oggi una richiesta funziona così:
1. chi scarica (A) scrive la richiesta, cifrata con una chiave derivata dall'hash del file, in
   una delle 64 caselle della tabella del **gruppo** del file. Il gruppo sono i primi 6 bit
   dell'hash, quindi 64 gruppi;
2. ogni fornitore osserva le tabelle dei gruppi di **tutti** i file che condivide;
3. ogni scrittura raggiunge tutti gli osservatori del gruppo, e ciascuno deve leggerla per
   scoprire se riguarda un suo file.

Con 60 file, un fornitore copre in media circa il 60% dei 64 gruppi: **ogni richiesta della rete
arriva a circa il 60% dei fornitori**, e quasi tutti la scartano. Il costo totale cresce con
richieste × fornitori, cioè con il quadrato della rete.

Il problema peggiora con la crescita: Veilid accetta al massimo **32 osservatori per record**.
Oltre una cinquantina di fornitori per gruppo le osservazioni in più vengono rifiutate, e quei
nodi ricadono nei controlli periodici, che sono la cosa più costosa di tutte. Con 1.000
fornitori la tabella di un gruppo ne avrebbe circa 600.

## 2. Le alternative

### A. Più gruppi (da 64 a 4.096)

Si cambia solo il numero di bit del gruppo, da 6 a 12. Un fornitore con 60 file osserva circa
60 tabelle su 4.096, cioè l'1,5%: ogni richiesta raggiunge circa **40 volte meno** fornitori.

- **Pro:** è una modifica piccola, il funzionamento resta lo stesso e non serve nessun nuovo
  tipo di record.
- **Contro:** il costo resta proporzionale al numero di fornitori, solo con una costante più
  piccola. Il limite di 32 osservatori torna a pesare oltre circa 2.000 fornitori. Chi condivide
  migliaia di file osserva di nuovo quasi tutto.
- **Riservatezza:** il gruppo rivela 12 bit dell'hash invece di 6. Il contenuto resta cifrato
  con la chiave del file. Con un catalogo di 100.000 file restano circa 25 file per gruppo.

### B. Richiesta diretta alle fonti già note (consigliata)

Chi scarica un file trovato nel catalogo **sa già chi lo offre**: le teste e i registri dicono
quali pubblicatori hanno quella release. Basta che ogni pubblicatore abbia una **casella postale**
raggiungibile:
1. ogni pubblicatore tiene un record proprio, firmato con la sua chiave, che contiene il suo
   percorso privato Veilid. È anonimo: non contiene indirizzi IP. Il record si aggiorna quando
   il percorso cambia. La testa porta solo la chiave di questo record: 32 byte, dentro il campo
   `ext` che le versioni attuali già ignorano;
2. chi scarica manda la richiesta **direttamente** a qualche fonte (per esempio le 3–5 più
   recenti e online), con la stessa chiamata cifrata che oggi le fonti usano per rispondere;
3. le tabelle delle richieste restano **solo come riserva**: per i file che non sono nel
   catalogo (ricerca per SHA-256, codici delle condivisioni private), per le fonti che non
   rispondono e per i nodi che non pubblicano.

- **Pro:** il costo di un download diventa proporzionale alle fonti contattate, non alla
  dimensione della rete. Niente notifiche a chi non ha il file e niente limite dei 32
  osservatori, perché le tabelle restano usate poco. La stima è che il traffico di Latens scenda
  a pochi GB al giorno per nodo, vicino al costo di Veilid da solo. Va misurato.
- **Contro:** serve un nuovo tipo di record (la casella postale) e una nuova chiamata. Chiunque
  legga le teste può mandare messaggi a un pubblicatore, quindi servono un limite per mittente e
  un controllo d'età, come per le richieste di oggi. È più codice da scrivere e provare di A.
- **Riservatezza:** non c'è un legame nuovo. Che un pubblicatore offra quel file è già pubblico
  nel suo registro. Chi scarica resta anonimo dietro il percorso di sicurezza, come oggi, e la
  sua richiesta non è più leggibile da chiunque conosca l'hash, ma solo dalle fonti che contatta.
  Per chi scarica è un miglioramento.

### C. Annunci per file (alla BitTorrent): sconsigliata

Ogni fornitore si iscrive in un record per ciascun file, e chi scarica legge l'elenco. Costa
molte scritture, una per file e per fornitore, rinnovate periodicamente. In più chiunque conosca
un hash potrebbe elencare tutti i fornitori di quel file, anche quelli che non lo pubblicano nel
catalogo: è una nuova esposizione. Non la propongo.

## 3. Proposta

**B come percorso principale, con A applicato alle tabelle di riserva**, così anche la riserva
regge una rete più grande.

Compatibilità con la 0.2.x:
- le teste nuove portano la chiave della casella postale in `ext`, e le versioni vecchie la
  ignorano;
- chi scarica con la versione nuova prova prima le fonti con casella postale. Se nessuna risponde
  entro qualche secondo, o le fonti sono tutte vecchie, scrive nelle tabelle come oggi;
- i fornitori nuovi continuano a osservare le tabelle finché in rete ci sono nodi vecchi.
  Nella fase di passaggio le tabelle si possono tenere a 64 gruppi e passare a 4.096 solo con
  una versione successiva, quando le vecchie saranno sparite.

## 4. Decisioni da prendere

1. Approvare **B**, con la casella postale come record separato del pubblicatore e la sola chiave
   nella testa.
2. **A** subito, nella stessa versione, oppure in una versione successiva, quando la 0.2.x non
   sarà più in circolazione.
3. Quante fonti contattare per ogni download (proposta: fino a 5) e dopo quanto passare alla
   riserva (proposta: 15 secondi).
4. Limite per mittente sulla casella postale (proposta: le stesse regole d'età e di dimensione
   delle richieste di oggi, più un tetto di richieste al minuto per percorso di provenienza).

## 5. Come si verifica

Nel banco di prova, a parità di carico (50 nodi, 2 ore, 0,5 download per nodo all'ora):
- traffico per nodo e per i bootstrap, confrontato con la 0.2.3;
- download completati e tempo al primo byte;
- ricerche per SHA-256 e condivisioni private, che devono passare dalla riserva e continuare a
  funzionare;
- rete mista, con metà dei nodi alla 0.2.3, per controllare il passaggio.

Poi la stessa prova con 100 nodi sul Dell, e la revisione di sicurezza con Fable prima del
rilascio.
