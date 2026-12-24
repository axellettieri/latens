# Latens — modello delle minacce

Versione di riferimento: 0.3.0. Questo documento dice cosa Latens protegge, contro chi, e cosa invece non protegge. È la base della sezione sulla sicurezza del README e della revisione della 0.2.0.

## In una frase

Latens rende difficile sapere **cosa** un utente condivide o scarica e **con chi** lo scambia; non nasconde **il fatto** che un utente usi Latens.

**Contro chi non dà garanzie.** Latens alza il costo di chi vuole osservare gli utenti, non lo rende infinito. Non garantisce protezione contro uno Stato, né contro un ente disposto a gestire molti relay e a insistere: può arrivare agli indirizzi IP di chi condivide o scarica (vedi «Ente con molti relay»). Chi ha bisogno che il proprio IP non compaia mai deve nasconderlo prima di arrivare a Latens, per esempio con una VPN di cui si fida.

## Cosa passa in rete

| Dato | Dove viaggia | Chi lo vede |
| --- | --- | --- |
| Contenuto dei file | iroh (QUIC, TLS 1.3 con scambio di chiavi ibrido X25519MLKEM768), sempre attraverso un relay | Solo i due capi del trasferimento. Il relay inoltra pacchetti cifrati |
| Indirizzi IP dei due capi | Connessioni verso il relay, in TLS 1.3 con la chiave del relay fissata | Il relay vede entrambi gli IP, ma non il contenuto né l'hash del file. Chi osserva la linea del relay vede gli IP di chi si collega, i volumi e gli orari |
| Richiesta di un file (hash) | Rete Veilid, route private | Chi pubblica il file, attraverso la route; non chi richiede |
| Catalogo (nomi, hash, dimensioni) | Registri firmati, copiati da tutti i nodi | Tutti i membri della rete: è pubblico per costruzione |
| Ricerche | Nel catalogo locale | Nessuno: la ricerca non esce dal computer |
| Teste e directory dei relay | Record della DHT di Veilid | Tutti i membri della rete (la chiave della rete è nell'app) |
| Pseudonimo | Nelle teste e nei registri | Tutti i membri; non è legato all'IP dal protocollo |

## Avversari

| Avversario | Cosa può fare | Cosa lo ferma | Cosa resta esposto |
| --- | --- | --- | --- |
| Osservatore di rete (provider, rete aziendale) | Vede con chi parla un nodo, quanto traffico, quando | Cifratura di Veilid e di iroh; porte scelte a caso alla prima installazione (dalla 0.2.0) | Che il nodo usa Latens (forma del traffico, connessioni verso i bootstrap noti); volumi e orari |
| Relay curioso | Vede gli IP dei due capi e il volume trasferito | Il contenuto è cifrato end-to-end; il relay non sa quale file passa | La coppia di IP e il volume; un relay che è anche un nodo del catalogo può provare a correlare dimensioni e orari |
| Chi osserva la linea di un relay (per esempio il suo fornitore) | Vuole sapere quali due nodi il relay sta collegando | Dalla 0.3.0 il collegamento è in TLS: gli identificativi dei due capi non si leggono, e chi si mette in mezzo viene rifiutato | Può ancora abbinare i due capi confrontando orari e volumi |
| Relay malevolo | Interrompe o rallenta i trasferimenti | Verifica BLAKE3 di ogni pezzo; cambio di relay se il trasferimento non parte | Rifiuto del servizio |
| Membro malevolo della rete | Legge il catalogo, la directory dei relay, le teste; elenca i relay e i nodi Veilid che incontra | Gli pseudonimi non sono legati agli IP; le richieste passano da route private | L'elenco degli IP dei relay e dei nodi Veilid vicini; chi usa Latens |
| Chi monitora come negli sciami BitTorrent | Vuole sapere quali IP condividono un dato file | Nessuno sciame pubblico; la controparte di un trasferimento vede solo il relay, non l'IP dell'altro capo; il relay si estrae insieme (commit-reveal), e chi non si presenta non può far cambiare relay | Vedi la riga seguente |
| Ente con molti relay | Chiede (o offre) lo stesso file molte volte, finché viene estratto un relay suo: da lì vede l'IP dell'altro capo e sa quale file è | Una richiesta alla volta costa tempo; al massimo 2 relay per /24 e 4 per /16; i relay nuovi pesano poco per 3 giorni; ogni identità costa minuti di calcolo | **Riesce, se insiste.** Con un solo relay su 64 bastano in media 64 tentativi. Rimedi studiati e non ancora adottati: inoltro delle connessioni da parte dei relay domestici, quote per operatore, prova di lavoro crescente per i file con molte richieste interrotte |
| Pubblicatore malevolo | Spam nel catalogo, nomi falsi, file diversi dal nome; dimensione, tipo o SHA-256 falsi per un file altrui | Firma e prova di lavoro sugli pseudonimi, tetti per registro, confidenza dei nomi, reputazione e blocco locale. Dalla 0.3.0 dimensione, tipo e SHA-256 valgono solo per chi li dichiara, e il download usa la dimensione verificata sul contenuto | Il contenuto non è verificato rispetto al nome: un file può non essere quello che dice di essere |
| Vandalo delle teste | Sovrascrive le caselle delle teste (le chiavi delle caselle sono derivabili da chiunque abbia l'app) | I client onesti non sovrascrivono teste valide altrui; chi non trova più la propria testa la riscrive al giro successivo (10 minuti); i cataloghi già copiati restano nei database locali. Dalla 0.3.0 una testa vera ma superata, rimessa in rete per far sembrare spento qualcuno, viene ignorata da chi ha già visto quella più recente | Un vandalo che riscrive di continuo rallenta la scoperta dei pubblicatori nuovi e la validità del segnale di vita. Rimedio strutturale (un record per identità, come ora per i relay) da fare |
| Vandalo dell'indice dei relay | Sovrascrive l'indice condiviso dei relay per restare l'unico a comparirvi | Dalla versione successiva alla 0.2.3 l'indice è solo un suggerimento: i relay verificati restano nella memoria di ogni nodo finché rispondono alla prova diretta, e si scoprono anche dai relay di avvio, dagli elenchi firmati che ogni relay pubblica e dal record di proprietà di ciascun relay (vedi `progetto-rubrica-relay.md`) | I relay nuovi si diffondono più lentamente. Un nodo senza storia che non raggiunge nessun relay di avvio vede solo ciò che sta nell'indice |
| Chi mette in rete molti relay | Vuole che i trasferimenti passino dai suoi relay, da cui vede gli IP dei due capi | Al massimo 2 relay per /24 e 4 per /16; i relay in servizio da meno di 3 giorni occupano al massimo un terzo della lista; in una rete chi arriva dopo non scalza chi c'era già; avviso nella scheda Stato | Dopo 3 giorni i suoi relay contano in proporzione al loro numero |
| Chi abbina orari e pseudonimi | Segue per giorni quando un relay (con il suo IP) e uno pseudonimo compaiono e scompaiono insieme | Dalla 0.3.0 chi fa da relay compare nel catalogo solo all'inizio di uno slot di due ore, insieme agli altri accesi nel frattempo; le ore nei record sono arrotondate allo slot | **Lo spegnimento è visibile:** si annuncia alla chiusura, e la casella postale di uno pseudonimo smette comunque di rispondere. Protegge chi resta acceso; poco chi si accende e si spegne ogni giorno. Un IP che cambia non aiuta: l'identità del relay resta la stessa |
| Chi crea identità in massa | Vuole molti pseudonimi o molti relay | Dalla 0.3.0 ogni identità richiede in media 16.384 prove di Argon2id da 16 MiB: minuti di calcolo per un PC, una volta sola | Un server da 64 core ne crea qualche decina di migliaia al giorno (stima) |
| Chi annuncia l'URL di un altro relay | Vorrebbe ricevere i gettoni del relay altrui o nasconderlo | Prova d'identità: chi verifica chiede al relay di firmare un numero casuale (`GET /latens-id`); risponde solo il vero proprietario. La rubrica tiene una voce per identità, quindi il vero relay non sparisce | — |
| Pubblicatore di contenuti cifrati con client modificato | Pubblica archivi protetti dichiarandoli in chiaro | Campionamento: altri nodi leggono in memoria inizio e fine di qualche release e la marcano protetta solo per sé | Un archivio cifrato dentro uno in chiaro, o un contenitore senza intestazione, passa; il campione è solo locale e copre poche release |
| Chi dichiara "protetta" una release altrui | Vuole nasconderla a chi tiene il filtro attivo | Conta la maggioranza delle fonti vive; il campione locale prevale sulle dichiarazioni | Con più pseudonimi che fonti oneste la nasconde, finché un campione non la riporta in chiaro |
| Ente che abusa della sua lista | Mette in lista contenuti leciti | Solo enti noti; interruttore per ente nelle impostazioni; nessuna interrogazione dei nodi: le liste si ricevono soltanto | Chi tiene la lista attiva non vede quei contenuti finché non la spegne |
| Chi spende due volte un gettone | Salta la coda più volte con lo stesso gettone | Registro dei gettoni spesi nella DHT | Il registro è scrivibile da tutti: il controllo è "al meglio". Accettato: un gettone fa solo passare davanti in coda |
| Attaccante sulla rete locale | Prova a raggiungere l'interfaccia web o a manipolare UPnP | L'interfaccia ascolta solo su 127.0.0.1; token in un header personalizzato; controllo dell'header Host contro il DNS rebinding | Le mappature UPnP del router |
| Pagina web malevola nel browser dell'utente | Prova a chiamare l'API locale | Il token in un header personalizzato impedisce le richieste da altre origini (CSRF); Host controllato | — |
| Software locale con i permessi dell'utente | Legge il token, le chiavi, il catalogo | Nessuna protezione contro il proprio utente (come ogni app) | Tutto. Su Linux con il pacchetto il servizio gira come utente `latens`; i file sono leggibili dal gruppo `latens` |
| Provider del VPS (hypervisor) | Legge memoria, disco e processi della VM | Contratto e legge | Tutto, su quel nodo |
| Avversario quantistico futuro | Decifra traffico registrato oggi | Dati e collegamento ai relay: scambio di chiavi ibrido X25519MLKEM768 | Rete dei messaggi Veilid (X25519 classico): richieste registrate oggi. Le firme (Ed25519) non sono post-quantistiche |

## Cosa Latens non protegge

- Il fatto di usare Latens: porte di default (5150 e 3340), forma del traffico, e la possibilità per chiunque di entrare nella rete ed elencare i nodi.
- L'IP di chi fa da relay, che è pubblicato nella directory.
- L'IP di un nodo verso i relay: ogni nodo prova direttamente i relay che conosce, quindi chi ne gestisce uno vede gli IP dei nodi accesi (non cosa fanno).
- L'ora in cui un nodo si spegne.
- Il contenuto del catalogo pubblico: nomi, dimensioni e hash delle release sono visibili a tutti i membri.
- Un computer o un VPS compromesso.
- La corrispondenza fra nome e contenuto di un file: il nome lo sceglie chi pubblica.
- Le condivisioni private sono protette solo finché il codice di condivisione resta segreto.

## Garanzie di integrità

- Ogni file scaricato è verificato pezzo per pezzo contro il suo hash BLAKE3: un fornitore o un relay non possono alterarlo.
- Teste, blocchi del catalogo, annunci dei relay e chiamate di verifica sono firmati Ed25519 dallo pseudonimo di chi li scrive.
- Gli pseudonimi richiedono una prova di lavoro, che rende costoso crearne molti. Lo stesso vale per le identità dei relay.
