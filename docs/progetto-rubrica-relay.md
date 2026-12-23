# Rubrica dei relay: progetto della correzione di C1

Stato: **realizzato su `fase-12`** (22/12/2026) e rivisto da un revisore indipendente, le cui
correzioni sono già dentro. Le
identità dei relay di avvio (i tre server della rete) sono nell'app. Prima di una release
mancano la prova al banco e quella sui nodi veri. Riferimento: revisione di sicurezza, problema C1 («directory
dei relay scrivibile da chiunque e rubrica senza memoria»).

Codice: `crates/latens-node/src/relay_book.rs` (rubrica), `relays.rs` (annunci e canali),
`data.rs` (pagine servite dal relay), `src/directory.rs` (formati). Prove:
`crates/latens-node/tests/rubrica.rs` e le prove in fondo a `relay_book.rs`.

## 1. Il problema

Fino alla 0.2.3 ogni relay si annuncia in un record della DHT **condiviso**: la chiave per
scriverlo è derivabile da chiunque abbia l'app. Ogni nodo ricostruisce a ogni giro la propria
rubrica dai soli annunci presenti in quel momento.

Chi sovrascrive le caselle degli altri appena compaiono resta quindi **l'unico insieme di
relay** di tutta la rete, e da relay vede gli indirizzi IP dei due capi di ogni trasferimento.
Costa pochi VPS e nessuna capacità particolare. È il contrario di ciò che Latens promette.

## 2. Obiettivi

1. Nessuno può **togliere** un relay onesto dalla rubrica degli altri: né sovrascrivendo
   record, né tacendo, né mettendosi nella sua stessa rete. Un attaccante può solo
   **aggiungere** relay suoi, veri e raggiungibili.
2. Un'ondata di relay nuovi non conquista la lista di lavoro: i relay conosciuti da tempo
   restano la maggioranza.
3. Vale anche per un nodo appena installato, che non ha storia propria, purché raggiunga
   almeno un relay di avvio.
4. Il traffico sulla DHT scende invece di salire.
5. Le liste di lavoro dei nodi onesti restano quasi uguali tra loro: il relay di un
   trasferimento si estrae tra quelli in comune, e ciascuna parte accetta la lista comune solo
   se copre almeno metà della propria.

Fuori da questo lavoro (hanno un punto a sé nella revisione): relay di guardia e regole della
trattativa (A1), orari correlabili (A3), prova di lavoro più seria (M7), verifica dei relay a
campione (M8), TLS sui relay (M9).

## 3. Il progetto

### 3.1 Il biglietto del relay e i suoi tre canali

Ogni relay firma con la propria identità un **biglietto** (l'annuncio, versione 4): URL,
limite di banda, route per le verifiche, chiavi dei gettoni e data di firma. Il biglietto si
rifirma quando cambia qualcosa, a ogni avvio e comunque ogni 12 ore; vale 3 giorni. Non dice
da quanto tempo il relay è in servizio: vedi 3.4.

Lo stesso biglietto viaggia su tre canali, con ruoli diversi:

| Canale | Chi può scriverlo | A cosa serve |
|---|---|---|
| **Il relay stesso**, via HTTP (`GET /latens-ann`) | Solo il relay | Canale normale per i relay di cui si conosce l'indirizzo. Non costa nulla sulla DHT. La prova d'identità, che ogni nodo fa già ogni 10 minuti, porta l'impronta del biglietto servito in quel momento: chi vede un'impronta nuova richiede il biglietto, quindi un relay che riparte è aggiornato in tutte le rubriche entro 10 minuti senza scrivere nulla nella DHT |
| **Record di proprietà** nella DHT, la cui chiave deriva dall'identità del relay | Solo il relay (lo garantisce Veilid: il record accetta solo valori firmati dal proprietario) | Riserva autorevole: dato un relay conosciuto, ritrovarne l'indirizzo quando è cambiato |
| **Indice condiviso** (il record di prima, con chiavi nuove) | Chiunque | Solo un suggerimento: scoperta rapida dei relay nuovi. Chi lo vandalizza non toglie nulla a nessuno. Un relay ci scrive solo quando serve: se il suo annuncio manca, porta un altro indirizzo o ha più di un giorno |

In tutti e tre i casi il biglietto vale solo se la firma e la prova di lavoro dell'identità sono
valide, e il relay entra in rubrica solo dopo la **prova diretta**: all'indirizzo deve
rispondere un relay che firma un numero casuale con quella identità.

La chiave del record di proprietà è la stessa identità Ed25519 del relay. I messaggi che Veilid
fa firmare per un record cominciano con la lunghezza e il contenuto del valore; quelli di Latens
con un prefisso di dominio in chiaro: una firma fatta per un uso non è mai valida per l'altro.

### 3.2 La memoria

La rubrica è un archivio locale (`rubrica.json` nella cartella dati) e non si ricostruisce più
da zero:

- un relay verificato **resta** finché risponde alla prova diretta, anche se il suo annuncio
  sparisce dall'indice o dalla DHT;
- se smette di rispondere lo si riprova a intervalli crescenti (fino a 2 ore); dopo due
  fallimenti lo si cerca nel suo record di proprietà, nel caso abbia cambiato indirizzo; dopo
  7 giorni senza risposta viene dimenticato;
- per ogni relay si ricorda quando lo si è verificato la prima volta: serve all'anzianità (3.4);
- se smettono di rispondere insieme i relay che fino a un momento prima rispondevano (almeno
  tre) e nessun altro risponde, il guasto è quasi certamente nostro (linea caduta): due giri
  così non contano; se dura, la lista si svuota ma senza allungare le attese, e al primo giro
  con la linea tornata è di nuovo quella di prima. I relay già dati per spenti che continuano
  a non rispondere non contano come linea caduta.

### 3.3 La scoperta: un'unione di fonti

I relay candidati arrivano da cinque fonti e si **sommano**. Nessuna fonte può cancellare ciò
che arriva dalle altre.

1. **Memoria** del nodo.
2. **Relay di avvio** (seed): identità fissate nell'app per la rete di Latens
   (`LATENS_RELAY_SEEDS`), più quelle messe in configurazione (`relay_seeds`, nella forma
   `identità@http://IP:porta`; l'identità la stampa `latens relay-id`). Sono la radice di
   fiducia di un nodo nuovo, come lo sono già i nodi di bootstrap per entrare nella rete. Se
   l'indirizzo fissato non risponde più, quello nuovo si legge dal record di proprietà.
   L'elenco predefinito è solo una comodità: Latens non ha un proprietario, quindi non c'è una
   lista firmata da qualcuno. L'utente può sostituirlo per intero dalle impostazioni («Server
   di ingresso», `servers` nella configurazione) insieme ai nodi di bootstrap, e chi gestisce
   un server trova lì le righe da pubblicare.
   L'elenco può contenere migliaia di server. Ogni nodo ne consulta al più **9**, scelti a caso,
   al più uno per rete /16, e sempre gli stessi finché rispondono (chi non risponde viene
   sostituito con un altro dell'elenco). Dei nodi di bootstrap ne contatta 16 a caso a ogni
   avvio.
3. **Indice condiviso**: come prima, ma solo come suggerimento.
4. **Elenchi dei pari**: ogni relay pubblica via HTTP (`GET /latens-peers`) l'elenco firmato
   dei relay che ha verificato e che stanno dentro i tetti per rete (identità e indirizzo; al
   massimo 256, con in testa la lista di lavoro del turno). Solo i relay di avvio aggiungono,
   per ogni relay, se per loro è anziano e in che settimana l'hanno visto la prima volta: è
   l'unica parola che chi legge ascolta, e per gli altri sarebbe un dato pubblicato per
   niente. A ogni giro un nodo legge qualche elenco, a caso; quelli dei relay di avvio per
   primi, e di nuovo a ogni cambio di turno.
5. **Presentazioni**: un relay nuovo chiede già a tre relay (a caso, ogni volta diversi) di
   verificare che sia raggiungibile. Chi fa la verifica lo aggiunge ai propri candidati, e da
   lì il relay nuovo si diffonde con gli elenchi dei pari anche se l'indice è fuori uso.

Un suggerimento (identità e indirizzo) non crea mai una voce da solo: il nodo va a
quell'indirizzo, chiede il biglietto firmato e fa la prova diretta. Tutto è limitato:

- 32 suggerimenti per elenco (tutti solo da un relay di avvio), 512 in coda; quelli già
  falliti fanno posto ai nuovi, mai il contrario;
- per passata, al più 2 prove di suggerimenti verso la stessa /24, 10 secondi per prova, 2
  tentativi (3 per quelli di un relay di avvio);
- in memoria al più 16 relay per rete /16: un indirizzo solo con migliaia di identità non
  riempie la rubrica;
- i relay mai verificati si provano dopo quelli conosciuti, con 8 secondi per prova e un
  minuto in tutto per giro: indirizzi che non rispondono o rispondono lentissimi non
  ritardano il resto;
- attesa crescente per gli indirizzi che non rispondono, letture della DHT contate, solo
  indirizzi pubblici con porta da 1024 in su.

### 3.4 La lista di lavoro

Dai relay verificati si ricava la lista usata nelle trattative, con regole uguali per tutti i
nodi.

**Anzianità.** Un relay è *anziano* dopo 3 giorni di servizio nella rete in cui si trova. Non
lo dichiara il relay: lo stabilisce chi osserva. Per un nodo conta la prima volta in cui l'ha
visto qualcuno di cui si fida:

- il nodo stesso (la sua prima prova diretta riuscita);
- un relay di avvio, che nel suo elenco dei pari dice quali relay vede in servizio da almeno
  3 giorni. È così che un nodo appena installato distingue subito i relay vecchi dai nuovi. La
  sua parola vale solo per i relay che il nodo incontra mentre *si mette in pari*: nelle
  prime 6 ore di vita della rubrica, o nelle 6 ore dopo un'assenza di più di un'ora (nodo
  spento o senza linea). Gli altri relay il nodo li ha visti comparire di persona, e vale ciò
  che ha visto. I relay di avvio che il nodo consulta sono anziani per definizione; gli altri
  dell'elenco valgono come relay qualunque.

  Decide la **maggioranza**: serve più della metà dei relay di avvio consultati che hanno dato
  un elenco con almeno un anziano (chi non ne vede nessuno è lui stesso appena arrivato e non
  vota). Lo stesso vale per la settimana del primo incontro. Con nove consultati ne servono
  cinque; con uno solo decide lui.

Senza relay di avvio (reti private che non ne configurano) un nodo ha solo ciò che ha visto:
nei suoi primi 3 giorni non ha anziani, tratta la rete come appena nata e usa tutti i relay.

L'anzianità è di un'identità **in una rete** (/16 per IPv4, /32 per IPv6). Un relay che cambia
indirizzo dentro la stessa rete la conserva; se passa a un'altra rete riparte da zero.
Altrimenti si potrebbero far maturare mille identità su un indirizzo solo e spargerle poi, già
anziane, su mille reti in un giorno.

*Perché nessuna data nel biglietto.* Una versione precedente di questo progetto faceva
dichiarare al relay la data di inizio servizio. Non serviva (chi mente la sceglie come vuole,
e con i relay di avvio non la si guarda) e pubblicava, al secondo, il momento del primo avvio
di ogni nodo: lo stesso momento in cui il suo pseudonimo comincia a pubblicare nel catalogo. Chi
arriva mesi dopo avrebbe potuto accoppiare relay (e quindi indirizzi IP) e pseudonimi dalle
date. Per lo stesso motivo gli elenchi dei pari dicono solo «anziano o no» e la settimana del
primo incontro, che serve alla precedenza nei tetti.

**Tetti per rete.** Al massimo 2 relay per /24 (per /48 in IPv6), come prima, e in più al
massimo 4 per /16 (per /32 in IPv6): chi ha un intero blocco di indirizzi non riempie la lista.
I posti vanno prima agli anziani e, in ogni gruppo, a chi è in servizio da più tempo (per
settimana di primo incontro, poi per giorno in cui l'ha visto il nodo): chi arriva dopo in una
rete non scalza chi c'era già. (Prima l'ordine era quello degli URL, e bastava scegliere un
indirizzo che viene prima.)

**Quota dei nuovi.** Se ci sono almeno 3 anziani, i relay nuovi occupano al massimo un terzo
della lista (e almeno 2 posti), a rotazione ogni 6 ore con lo stesso ordine per tutti. Con
meno di 3 anziani la rete è appena nata e si usano tutti.

**Tetto di 64** relay a rotazione ogni 6 ore, come prima, ma con due differenze.

- *I posti si dividono tra anziani e nuovi.* Quando insieme superano i 64, ai nuovi va la
  loro parte in proporzione, mai più di un terzo (21), e ogni gruppo sceglie i suoi per
  ordine di turno. Scegliendo i 64 da un mucchio unico, i relay nuovi capitati in testa
  all'ordine potevano prendersi tutta la lista, e due nodi che conoscono relay nuovi
  diversi sceglievano anziani diversi, fino a non avere più abbastanza relay in comune per
  trattare.
- *L'ordine di turno conta la rete, non l'URL.* I relay di una stessa /16 (o /32) hanno lo
  stesso posto nell'ordine. Con l'URL, a un relay bastava cambiare porta a ogni turno,
  provando finché l'hash veniva basso, per essere sempre tra i scelti. La rete non si sceglie
  con la stessa facilità, e cambiarla azzera l'anzianità.

Al cambio di turno ogni nodo passa alla lista nuova nello stesso momento, senza aspettare il
proprio giro di rubrica.

Un'ondata di 500 relay nuovi contro 30 anziani ottiene quindi al massimo 15 posti su 45, e
contro 100 anziani 21 su 64, e solo finché non viene notata; prima ne otteneva 500 su 530, o
tutti. Due nodi che conoscono gli stessi anziani e relay nuovi diversi (o nessuno) hanno liste
che si coprono per almeno due terzi, quanti che siano i relay. Se invece conoscono anziani
diversi le liste divergono in proporzione: con più di 64 relay servono rubriche che coincidano
almeno per metà, ed è ciò che la scoperta per somma di fonti deve garantire (da misurare al
banco: nei riassunti c'è la percentuale di coppie di nodi con liste compatibili).

### 3.5 L'allarme

La scheda Stato avvisa quando:

- in un'ora più di metà dei relay conosciuti (dentro i tetti) sparisce, oppure compare senza
  che la quota li trattenga (rete senza anziani; non nelle prime 6 ore di vita della rubrica,
  quando è normale);
- i relay nuovi in attesa sono almeno quanti gli anziani (ondata in corso).

È un'informazione per l'utente: i trasferimenti continuano sui relay anziani. Il cambio di
turno e la caduta della propria linea non sono allarmi.

## 4. Cosa può fare ancora un attaccante

| Attacco | Esito con questo progetto |
|---|---|
| Sovrascrive l'indice condiviso, anche di continuo | Nessun relay sparisce dalle rubriche. I relay nuovi si diffondono più lentamente (ore invece di minuti), tramite le presentazioni e gli elenchi dei pari |
| Annuncia l'indirizzo di un altro | Come prima: la prova d'identità fallisce e l'indirizzo viene riprovato sempre più di rado |
| Mette in rete molti relay veri in reti diverse | Tetti per rete e quota dei nuovi: al massimo un terzo della lista per 3 giorni, con l'avviso nella scheda Stato; poi in proporzione al numero, come accetta il modello delle minacce. Il rimedio vero sono i relay di guardia (A1). Non rompe le trattative tra nodi onesti: gli anziani scelti non dipendono dai relay nuovi che ciascuno conosce |
| Sceglie porte (o identità) per capitare in testa all'ordine del turno | L'ordine conta la rete /16, non l'URL né l'identità; e comunque ai nuovi non va più di un terzo dei posti |
| Riempie la rubrica altrui con migliaia di identità su un indirizzo | Al più 16 voci per rete /16; le voci verificate non escono mai per far posto ad altre |
| Dichiara relay «vecchi» appena creati | Non c'è nulla da dichiarare: l'anzianità la stabiliscono il nodo e i relay di avvio |
| Fa maturare molte identità su pochi indirizzi e poi le sposta | L'anzianità non segue il relay in un'altra rete |
| Si mette nella stessa rete di un relay onesto per prendergli il posto nei tetti | I posti vanno a chi è in servizio da più tempo |
| Occupa in anticipo i 4 posti di una /16 | Possibile: i relay onesti che arrivano dopo in quella /16 restano fuori finché i suoi restano. Gli costa 4 relay veri per /16, che sono già contati tra i suoi |
| Elenchi dei pari pieni di identità false o di indirizzi di terzi, o con relay spacciati per anziani | Nessuna voce entra senza biglietto firmato e prova diretta; l'anzianità dichiarata conta solo negli elenchi dei relay di avvio. Resta, ed è un canale in più rispetto a prima, la possibilità di far aprire ai nodi connessioni verso indirizzi scelti dall'attaccante (M8): per passata al più 2 verso la stessa /24, 2 tentativi per indirizzo. Il rimedio vero è la verifica a campione (M8) |
| Chiede migliaia di volte l'elenco dei pari per consumare la banda di un relay | 120 richieste al minuto per indirizzo (per /64 in IPv6) e 300 elenchi al minuto in tutto; oltre, il relay non risponde a quelle pagine (il servizio di relay continua) |
| Interroga `/latens-id` e `/latens-ann` di un relay per sapere quando riparte | Può: l'impronta e la data di firma del biglietto cambiano a ogni riavvio. Lo vedeva già provando il relay ogni minuto; resta un segnale in più per chi correla orari, da trattare con A3 |
| Nodi della DHT malevoli vicino alla chiave di un record di proprietà | Possono nascondere o servire vecchio quel record, non falsificarlo. Indice, HTTP ed elenchi dei pari restano |
| Controlla la linea tra un nodo nuovo e i relay di avvio | Non può falsificare biglietti ed elenchi (sono firmati e le identità dei seed sono nell'app), ma può bloccarli |
| Compromette un relay di avvio | Da solo non basta: serve la maggioranza di quelli che il nodo consulta. Con la maggioranza può far passare per anziani i relay che vuole agli occhi dei nodi nuovi o appena tornati; per chi era in rete vale ciò che ha visto |
| Mette molti suoi server in un elenco pubblico | Conta la quota, non il numero: ogni nodo ne estrae 9 in reti diverse. Con un quinto dell'elenco ha la maggioranza nel campione in circa il 2% dei nodi; con metà dell'elenco, in un nodo su due. L'elenco va preso da chi si conosce |

**Rischi residui principali.**

- Un nodo senza storia (nuovo, o tornato dopo più di una settimana) che **non ha o non
  raggiunge** nessun relay di avvio dipende dall'indice: se in quel momento l'indice è
  vandalizzato vede solo i relay dell'attaccante, e comunque non distingue i relay vecchi dai
  nuovi. Per la
  rete di Latens sono in `LATENS_RELAY_SEEDS`, e una prova impedisce di lasciarlo vuoto.
- Dopo 3 giorni di presenza i relay di un attaccante contano come gli altri: la rubrica
  ritarda e rende visibile la conquista per numero, non la impedisce.

## 5. Costo sulla DHT

Prima ogni relay riscriveva il proprio annuncio ogni 10 minuti e ogni nodo rileggeva tutte le
caselle cambiate: al banco di prova con 150 nodi erano circa 13 letture al minuto per nodo.

Ora:

- un relay scrive il record di proprietà a ogni firma nuova (avvio, cambiamenti, ogni 12 ore)
  e l'indice solo quando serve: se il suo annuncio manca (al più ogni mezz'ora, se qualcuno
  lo toglie di continuo), porta un altro indirizzo, o ha più di un giorno. Un riavvio con lo
  stesso indirizzo non tocca l'indice;
- un nodo legge dall'indice solo le caselle cambiate: circa una per relay al giorno, invece di
  una per relay ogni 10 minuti;
- i record di proprietà si leggono solo per i relay di avvio non ancora raggiunti e per i relay
  spariti da meno di un giorno: al più una lettura per giro, e al più ogni 6 ore per lo
  stesso relay;
- biglietti ed elenchi dei pari passano via HTTP.

Attesa: molto meno di una lettura al minuto per nodo; da misurare al banco di prova.

## 6. Compatibilità

Il formato degli annunci e la chiave dell'indice cambiano: i nodi 0.2.3 e i nodi nuovi non
vedono i relay gli uni degli altri. I nodi vanno aggiornati tutti insieme.

## 7. Parametri

| Parametro | Valore |
|---|---|
| Rifirma del biglietto | ogni 12 ore, a ogni avvio, a ogni cambiamento |
| Validità del biglietto e di un elenco dei pari | 3 giorni |
| Prova diretta di un relay che risponde | ogni 10 minuti (come prima) |
| Attesa massima tra le prove di un relay già verificato che non risponde | 2 ore |
| Dimenticato dopo | 7 giorni senza risposta (1 giorno se non ha mai risposto) |
| Anzianità | 3 giorni nella stessa rete /16 (o /32) |
| Relay di avvio consultati | 9 a caso, uno per /16; decide più della metà |
| Parola dei relay di avvio | per i relay incontrati nelle prime 6 ore della rubrica o dopo più di un'ora di assenza |
| Rinnovo dell'annuncio nell'indice | quando ha più di un giorno, o manca, o l'indirizzo è cambiato |
| Quota dei nuovi | un terzo della lista, almeno 2, con almeno 3 anziani |
| Tetti per rete | 2 per /24 (o /48), 4 per /16 (o /32) |
| Elenco dei pari | al massimo 256 voci; riletto ogni 6 ore per relay (quello di un relay di avvio ogni 20 minuti finché il nodo si mette in pari; lui lo aggiorna al più ogni 5 minuti) |
| Suggerimenti | 512 in coda, 32 per elenco (tutti da un relay di avvio), 64 prove per passata, 2 per /24, 10 s per prova, 2 tentativi (3 da un relay di avvio) |
| Relay in memoria | 2048 in tutto, 16 per rete /16 (o /32) |
| Prove dei relay mai verificati | 8 s per prova, 60 s per giro |
| Tetto di 64 | ai nuovi la loro parte in proporzione, al più 21 posti |
| Lettura dei record di proprietà | al più 2 per giro (1 per i relay spariti), ogni 6 ore per relay |
| Pagine servite dal relay | 120 richieste al minuto per indirizzo (per /64 in IPv6); 300 elenchi dei pari al minuto in tutto |

## 8. Prove

Automatiche, con relay veri su 127.0.0.1 e rete dei messaggi in memoria (`tests/rubrica.rs`):

- il caso della revisione: indice cancellato, relay dell'attaccante al posto degli altri, un
  annuncio con l'indirizzo di un altro. Il nodo con storia tiene tutti i relay onesti e dà ai
  nuovi due posti su sei; lo stesso dopo un riavvio; un nodo nuovo con un relay di avvio (per
  indirizzo, o per sola identità) arriva alla stessa lista; un nodo nuovo senza relay di avvio
  vede solo l'attaccante (il limite dichiarato); i relay onesti riscrivono il loro annuncio;
- un relay cambia indirizzo e viene ritrovato dal record di proprietà, senza perdere
  l'anzianità;
- un relay riparte allo stesso indirizzo senza scrivere nell'indice, e chi lo conosce riceve
  il biglietto nuovo alla prova diretta successiva;
- un relay nuovo presentato da chi lo verifica entra senza passare dall'indice; chi chiede la
  verifica per l'indirizzo di un altro non la ottiene;
- un elenco dei pari con voci false non fa entrare nessuno;
- linea caduta e tornata; relay già spenti che non vengono scambiati per una linea caduta.

Della selezione (`relay_book.rs`): rete appena nata, ondata al massimo a un terzo e liste che
restano compatibili (anche con più di 64 relay e relay nuovi diversi da nodo a nodo), tetti
per rete con precedenza a chi c'era prima, rete piena in memoria, anzianità vista di
persona e attestata dai relay di avvio, nodo nuovo sotto un'ondata con e senza relay di avvio,
relay di avvio che mente a un nodo che era in rete, periodi in cui il nodo si mette in pari,
cambio di rete, cambio di turno, elenco di un relay di avvio con più relay di quanti ne
contenga, coda dei suggerimenti piena, allarmi. Dell'ordine di turno (`src/directory.rs`):
per rete, e insensibile al cambio di porta. Del relay (`data.rs`): pagine, impronta del
biglietto, tetti di richieste.

Banco di prova (`sim/testbed`): ogni nodo in una rete /16 sua, i primi tre nodi come relay di
avvio sempre accesi, anzianità accorciata a 30 minuti; nei riassunti la dimensione delle liste
di lavoro e la percentuale di coppie di nodi con liste compatibili.

Da fare prima della release: prova al banco con 150 nodi e andirivieni; prova sui nodi veri.

## Decisione su M8 (verifica dei relay a campione): non si fa

La revisione propone di non far provare a ogni nodo tutti i relay, perché chi annuncia un relay
riceve così l'IP di ogni nodo. Si è deciso di lasciare la prova diretta:

- l'elenco degli IP si ottiene comunque: ogni nodo di Latens è anche un nodo Veilid, e chi
  gestisce qualche nodo Veilid nella stessa rete vede gli indirizzi degli altri. Che un IP usi
  Latens è già dichiarato non segreto nel modello delle minacce;
- la prova diretta è ciò che impedisce a chiunque, relay di avvio compresi, di far entrare in
  rubrica relay finti o spenti: delegarla riaprirebbe in parte C1;
- sotto i 64 relay ogni nodo li usa comunque tutti, quindi non cambierebbe nulla.

Contro l'uso dei nodi per colpire terzi restano i limiti già presenti (solo porte da 1024 in su,
al più 16 relay per rete /16, attese crescenti, tetto per /24 ai suggerimenti), e da
`fase-13` ogni identità costa minuti di calcolo invece di una frazione di secondo (M7).
