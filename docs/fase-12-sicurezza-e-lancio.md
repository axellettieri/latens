# Latens — fase 12: revisione di sicurezza e lancio

Stato al 15/12/2026: Latens 0.1.1 è pubblicato su GitHub Releases e gira sulla rete Veilid privata con 7 nodi (5 VPS, WIN-ONE, portatile Linux). Prima di presentarlo in pubblico si fa una revisione di sicurezza, che porta alla release 0.2.0; poi un lancio graduale, partendo dall'Italia.

## 1. Ordine dei lavori

1. Revisione di sicurezza (sezione 4), con le correzioni.
2. Sostituzione del cifrario dei record con XChaCha20-Poly1305 (rompe il formato: va fatta finché i nodi sono solo nostri).
3. Ricerca per SHA-256 (sezione 7): cambia il formato dei blocchi del catalogo, quindi va nella stessa release.
4. Ricerca più veloce e catalogo con tetto di spazio (sezione 8).
4b. Segni nelle release, file cifrati, liste firmate degli enti, porte casuali (sezione 10).
5. Release 0.2.0 e aggiornamento di tutti i nodi.
6. README da vetrina, tabella "cosa protegge e cosa no", modelli di issue, CONTRIBUTING.
7. Lancio graduale (sezione 6).

## 2. Stato post-quantum

| Parte | Algoritmo | Post-quantum |
| --- | --- | --- |
| Dati (iroh, QUIC/TLS 1.3) | Scambio di chiavi X25519MLKEM768 (ibrido), default di iroh 1.7 con ring + ML-KEM | Sì per la cifratura: il traffico registrato oggi resta protetto |
| Autenticazione dei nodi iroh | Ed25519 | No; il rischio è solo futuro (serve il computer quantistico al momento della connessione) |
| Rete dei messaggi (Veilid VLD0) | X25519, Ed25519, XChaCha20-Poly1305, BLAKE3 | No: ricerche e richieste registrate oggi sarebbero decifrabili in futuro |
| Firme di pseudonimi, teste, blocchi, annunci | Ed25519 | No |
| Gettoni di contributo | Firme cieche RSA (RFC 9474) | No; in futuro si potrebbero falsificare gettoni, non scoprire chi li ha spesi |
| Hash e cifratura simmetrica | BLAKE3 a 256 bit | Sì, margine ampio |

Da dichiarare nel README: dati post-quantum, rete dei messaggi non ancora (dipende da Veilid).

## 3. Librerie

| Parte | Libreria | Giudizio |
| --- | --- | --- |
| Dati e relay | iroh, iroh-relay, iroh-blobs, bao-tree (n0) | Buona scelta: sviluppo a tempo pieno, molto usata; rustls sotto |
| TLS | rustls + ring | Riferimento in Rust |
| Firme | ed25519-dalek | Standard di fatto |
| Hash | blake3 | Implementazione di riferimento |
| Gettoni | blind-rsa-signatures (Frank Denis) | Implementa RFC 9474; nessuna alternativa migliore |
| Catalogo | rusqlite (SQLite incluso, FTS5) | Collaudato |
| Interfaccia | axum, tokio | Collaudati |
| Porte | igd-next | Da controllare in revisione (parsing di risposte UPnP dalla rete locale) |
| Rete dei messaggi | veilid-core 0.5.8 | Il componente meno maturo: team piccolo, diffusione modesta, audit pubblico da verificare. Alternative (Tor/Arti, I2P) scartate perché troppo lente |
| Cifratura dei record | codice nostro (BLAKE3 XOF + MAC BLAKE3) | Costruzione valida ma non revisionata: da sostituire con XChaCha20-Poly1305 (crate `chacha20poly1305`) |

## 4. Piano della revisione di sicurezza

### 4.1 Modello delle minacce

Scritto prima di guardare il codice, per sapere cosa cercare. Avversari da considerare:

- osservatore di rete (provider, chi vede il traffico di un nodo);
- relay curioso o malevolo;
- nodo malevolo nella rete dei messaggi;
- chi monitora la rete come si fa con gli sciami BitTorrent (raccolta di IP e hash);
- pubblicatore malevolo (spam, file con nome falso, catalogo avvelenato);
- attaccante sulla rete locale (UPnP, interfaccia web);
- software locale sul PC dell'utente (accesso a token, chiavi, cartella dati).

Per ognuno: cosa vede, cosa può fare, cosa lo ferma. Il risultato diventa la tabella del README.

### 4.2 Aree del codice

| Area | Cosa controllare |
| --- | --- |
| Crittografia e firme | Cifrario dei record, nonce, separazione dei domini nelle firme (prefissi `latens v1 …`), confronto in tempo costante, generazione casuale |
| Messaggi dalla rete | Limiti di dimensione prima di decodificare, messaggi malformati, decoder postcard, blocchi del catalogo, teste, annunci dei relay, risposte alle prove |
| Interfaccia web | Token, CSRF, DNS rebinding (controllo dell'header Host), origini ammesse, file `interfaccia.txt` e suoi permessi |
| File | Percorsi nei download e nelle cartelle (path traversal, link simbolici), nomi dei file dal catalogo, permessi delle chiavi e della cartella dati |
| Abusi | Spam nel catalogo, Sybil e prova di lavoro, relay usati come amplificatori, prove di raggiungibilità usate per scansionare porte altrui, consumo di disco e memoria |
| Relay | Limiti per client e totale, connessioni aperte all'infinito, contatore delle connessioni usato per la verifica |
| Installer e servizi | Utente di servizio, permessi di `/var/lib/latens`, gruppo latens, chiave di avvio su Windows, script `server-setup.sh` e `latens-remote` |

### 4.3 Strumenti

- `cargo audit` e `cargo deny` per vulnerabilità note e licenze delle dipendenze.
- Fuzzing dei decoder (`cargo fuzz`) su blocchi, teste, annunci, chiamate di prova.
- `cargo clippy` con le regole più severe sui file che trattano dati dalla rete.

### 4.4 Seconda lettura indipendente

Un agente separato, che non ha visto come è stato scritto il codice, rilegge le aree della tabella 4.2 cercando problemi. Le sue osservazioni si confrontano con quelle della prima lettura.

### 4.5 Esito

Elenco dei problemi con gravità, correzione e test; correzioni nel branch della fase; release 0.2.0.

## 5. Veilid VLD1 e post-quantum

VLD1 per ora è solo un segnaposto nel codice di veilid-core (la riga che lo abilita è commentata). Renderlo post-quantum non è solo un nuovo tipo crittografico:

- Veilid ricava le chiavi con Diffie-Hellman statico tra chiavi pubbliche note; ML-KEM è un incapsulamento (chi manda genera un pacchetto, chi riceve lo apre), quindi cambia il protocollo delle buste e delle route private;
- le firme ML-DSA (circa 2,4 KB contro 64 byte) fanno crescere record della DHT, informazioni sui nodi e route.

Strada possibile, dopo il lancio: discussione con il team di Veilid, prototipo ibrido (X25519 + ML-KEM, Ed25519 + ML-DSA), revisione da parte di crittografi.

## 6. Piano di lancio

### Messaggio

- Tono tecnico e formale ovunque.
- Descrizione: "Privacy oriented P2P Filesharing Network".
- Nei post: "un'alternativa a BitTorrent più attenta alla privacy", con la tabella di cosa protegge e cosa no.
- I post li scrive Axel; molte comunità rimuovono i testi scritti da un LLM. Se chiedono come è stato sviluppato, si risponde apertamente.

### Contatti

- Email dedicata al progetto (non personale né di lavoro).
- Gruppo Telegram, link nel README.
- GitHub Issues e Discussions, con modelli per bug e proposte.

### Ordine dei canali

Crescita graduale, un paio di settimane tra un passo e l'altro.

1. Comunità Veilid e r/P2P.
2. Italia: r/ItalyInformatica, gruppi Telegram di privacy e self-hosting.
3. r/selfhosted (solo nel megathread dei nuovi progetti, per i progetti con meno di tre mesi) e Lemmy.
4. Show HN e r/rust, quando la rete ha più relay e i primi bug sono chiusi.
5. Più avanti: awesome-selfhosted (prima release con più di 4 mesi), Lobsters (solo su invito).

### Da preparare per il README

- Schermate o GIF dell'interfaccia.
- "Come funziona" in cinque righe.
- Tabella "cosa protegge e cosa no" dal modello delle minacce.
- Sezione "Built on" con le librerie della sezione 3.
- Stato post-quantum della sezione 2.
- Contatti.

### Cosa misurare

- Nodi nella rete e relay di operatori diversi, per paese.
- Bug segnalati e chiusi.
- Traffico sui VPS, in particolare i due Aruba con traffico mensile limitato.

## 7. Ricerca per SHA-256 (0.2.0)

Chi vuole una ISO o un modello AI cerca lo SHA-256 pubblicato dal sito ufficiale e lo scarica da Latens, con la certezza che sia il file giusto.

- Lo SHA-256 è lo standard per verificare i download: Debian pubblica `SHA256SUMS` (e `SHA512SUMS`), Ubuntu e Fedora lo SHA-256, Hugging Face usa lo SHA-256 come identificativo dei file LFS dei modelli. SHA-512, SHA-1 e MD5 restano casi minori: non si indicizzano.
- Alla condivisione lo SHA-256 si calcola nella stessa lettura del file che calcola il BLAKE3: nessuna lettura in più dal disco.
- Nel catalogo: 32 byte per release nei blocchi, una colonna e un indice sui primi 8 byte nel database locale.
- Nel campo di ricerca, 64 caratteri esadecimali si cercano come SHA-256 (e come BLAKE3), il resto come nome.
- Lo SHA-256 lo dichiara chi pubblica: a download finito Latens lo ricalcola e lo confronta con quello cercato; se non torna scarta il file e segna la fonte come inaffidabile.
- La ricerca è nel catalogo locale: cercare un hash non lo rivela a nessuno.

Dimensioni misurate sul database reale (schema della 0.1.1, 29% di release diverse tra le fonti, nomi di circa 54 byte); le righe oltre il milione sono proiezioni lineari:

| Fonti nel catalogo | Release | Senza SHA-256 | Con SHA-256 | Differenza |
| ---: | ---: | ---: | ---: | ---: |
| 100.000 | 29.000 | 11,0 MB | 12,7 MB | +1,7 MB (+16%) |
| 300.000 | 88.000 | 33,6 MB | 38,8 MB | +5,2 MB (+15%) |
| 1.000.000 | 292.000 | 112 MB | 129 MB | +17 MB (+15%) |
| 10.000.000 | 2,9 milioni | 1,12 GB | 1,29 GB | +173 MB (+15%) |

Circa 59 byte per release. Da decidere: indicizzare lo SHA-256 solo per i file sopra una soglia (per esempio 16 MB), dove serve davvero.

## 8. Ricerca e spazio del catalogo (0.2.0)

Misure sul database reale: la ricerca per hash resta sotto 0,01 ms anche con milioni di voci, una parola rara circa 10 ms, una parola comunissima ("iso", 1 nome su 5) 2,3 s con 1 milione di fonti e 6,2 s con 3 milioni. Oggi la confidenza si calcola su tutte le corrispondenze prima di tagliare ai primi risultati.

### Ricerca

- Confidenza calcolata solo sui candidati migliori secondo il punteggio di FTS5 (bm25); si mostrano i primi 200 risultati.
- Il pulsante Cerca resta grigio finché la query non ha almeno una parola di 3 lettere o più che non sia troppo comune (presente in più di una certa quota dei nomi, contata dall'indice).
- Nessun tempo limite: la ricerca gira in background, i risultati compaiono man mano, l'interfaccia non si blocca e un pulsante Interrompi la ferma in qualsiasi momento (`sqlite3_interrupt`).

### Quando si cancellano le voci

Indipendentemente dallo spazio:

- quando un pubblicatore toglie una release (operazione "togli" nel suo registro);
- quando arriva una fotografia del registro: i blocchi precedenti si cancellano;
- quando un pubblicatore non si vede da 30 giorni: il suo registro e i suoi blocchi si cancellano (chi torna online dopo qualche giorno ritrova il registro già copiato);
- quando l'utente blocca un pubblicatore.

Solo per lo spazio, oltre il tetto (sotto).

### Tetto di spazio

- Tetto al 25% dello spazio disponibile sul filesystem dove sta il catalogo, regolabile.
- Il catalogo si tiene per registro (pubblicatore), non per singola voce. Oltre il tetto il nodo non prende registri nuovi e lascia andare, in quest'ordine:
  1. i pubblicatori spenti, da chi manca da più tempo (le loro release non sono comunque scaricabili);
  2. i registri ridondanti, da quelli con la quota più alta di release già presenti in altri registri tenuti: sparisce prima il doppione del materiale diffuso;
  3. solo come ultima risorsa i registri con release uniche, da quelli con meno voci uniche.
- Così restano sempre le release fresche, che non hanno avuto tempo di diffondersi, e quelle rare: il materiale poco scaricato non viene penalizzato.
- Un nodo con catalogo parziale continua a servire i blocchi che tiene e dichiara "catalogo parziale" nella testa.

### Spazio libero minimo

- Prima di ogni scrittura del catalogo e dei download si controlla lo spazio libero; sotto 1 GB il nodo si ferma e lo segnala nella scheda Stato. Il filesystem non si riempie mai.

### Esclusa dalla 0.2.0

- La ricerca tramite nodi con catalogo completo (protocollo nuovo, versione successiva).

## 9. Contrasto al materiale CSAM (da valutare prima del lancio)

Obiettivo: rendere Latens il più ostile possibile a chi scambia materiale pedopornografico, sapendo che eliminarlo del tutto è impossibile in un sistema cifrato e decentralizzato.

| Strumento | Fattibilità | Note |
| --- | --- | --- |
| Lista di hash banditi (BLAKE3 e SHA-256) | Alta | Lista firmata, distribuita a tutti i nodi: rifiuto in pubblicazione, scarto all'ingresso nel catalogo, rifiuto in download, blocco dello pseudonimo che la pubblica. Risolve il problema della "memoria": una release cancellata non si può ripubblicare con lo stesso hash. Limite: basta cambiare un byte per avere un hash nuovo |
| Hash percettivi (PDQ per immagini, TMK+PDQF per video, algoritmi open source di Meta) | Media | Resistono a ridimensionamenti e ricompressioni, ma funzionano solo su immagini e video in chiaro, non dentro archivi o file cifrati. Costo di calcolo alla pubblicazione |
| Liste ufficiali di hash noti (NCMEC, IWF, PhotoDNA di Microsoft) | Da verificare | Accesso riservato a organizzazioni verificate, con accordi. Da capire se un progetto open source può accedervi (per esempio come membro IWF) |
| Pulsante "Segnala" | Alta | Non deve chiedere ad altri utenti di guardare e votare il materiale: per un privato visionarlo è reato. La segnalazione va instradata ai canali ufficiali (in Italia Polizia Postale / CNCPO, a livello internazionale NCMEC e IWF); l'hash confermato entra nella lista |
| Filtro sui nomi | Media | Liste di termini mantenute dalle organizzazioni specializzate (per esempio IWF per i membri); facile da aggirare, utile come primo filtro |
| Divieto di file cifrati | Bassa | Un file cifrato è indistinguibile da un archivio compresso o da un video; in più contraddice l'uso per lo scambio di file sensibili. Sconsigliato |

Domande aperte: chi firma e mantiene la lista (un punto centrale, con responsabilità legali); procedura di notifica e rimozione per il manutentore; consulenza legale prima del lancio.

**Proposta del 16/12: liste firmate da enti esterni.** Un'interfaccia permette alle autorità e alle organizzazioni riconosciute (Polizia Postale, IWF, NCMEC) di pubblicare liste di hash banditi, firmate con la loro chiave. I nodi si iscrivono alle liste: in questo modo chi le firma decide solo su quello per cui è riconosciuto (CSAM), non sul materiale coperto da copyright, e il progetto non diventa arbitro dei contenuti. Proposte di dettaglio:
- la lista CSAM attiva di default e non disattivabile dalle Impostazioni (chi modifica il codice può comunque toglierla, ma conta il comportamento di default della grande maggioranza dei nodi);
- altre liste, se mai ne esisteranno, solo facoltative e scelte dall'utente;
- l'interfaccia serve solo a ricevere liste di hash: nessuna funzione per interrogare i nodi su chi condivide cosa, che sarebbe una porta di sorveglianza e romperebbe il modello di privacy. Le autorità possono comunque osservare il catalogo come qualsiasi nodo;
- da verificare con le organizzazioni se accettano di firmare liste per una rete decentralizzata.

**Solo distribuzioni in chiaro (proposta del 16/12).** Obiettivo: nel catalogo pubblico solo file leggibili, sia contro il CSAM sia per non far trovare a chi scarica archivi protetti da password.
- Release private (non pubblicate nel catalogo): da verificare nel codice come sono trattate oggi; devono restare fuori dal database.
- Controllo alla pubblicazione, sul nodo di chi pubblica (costo zero in rete): i formati comuni dichiarano la cifratura nelle intestazioni (ZIP: bit di cifratura nell'intestazione dei file; RAR5 e 7z: intestazioni e codec AES; PDF: dizionario di cifratura; Office: contenitore EncryptedPackage; GPG: pacchetti cifrati). Quei file non entrano nel catalogo pubblico, o entrano marcati "protetto".
- Contenitori cifrati senza formato riconoscibile (per esempio VeraCrypt) sono indistinguibili da dati casuali: si possono solo marcare come "binario non riconosciuto ad alta entropia", con falsi positivi (firmware, immagini disco).
- Controlli a campione da altri nodi, contro i client modificati: scaricare solo piccole parti (prime e ultime decine di KB, dove stanno le intestazioni e l'indice degli archivi), solo in memoria, mai salvate. Rischio legale da valutare: un nodo che scarica a caso parti di release altrui potrebbe ricevere frammenti di materiale illecito.
- Segnalazione "file protetto da password" da parte di chi scarica: entra nella reputazione locale della fonte e, con più segnalazioni, la release viene marcata nei risultati.

## 10. Cosa entra nella 0.2.0 (decisioni del 17/12)

**Segni nelle release.** Ogni voce del registro ha un campo `flags` (numero a bit) e un'area `ext` (tipo, valore) per gli usi futuri: chi non conosce un tipo lo ignora, quindi aggiungere campi non romperà più la compatibilità. Formato dei blocchi 3; voci per blocco scese da 1000 a 800 per stare nei 256 KiB nel caso peggiore. Costo nel database: circa 1 byte per fonte (colonna `sources.flags`) più 1 per release (`releases.lflags`). Due tipi di segno, separati:
- dichiarati da chi pubblica (viaggiano nel feed, per fonte): oggi solo `PROTECTED`;
- decisi dal nodo (restano locali): campione cifrato, campione in chiaro, campionamento tentato; le liste degli enti stanno nella tabella `banned`.

**File cifrati.** Il client di chi pubblica controlla le intestazioni (ZIP anche AES, RAR 4 e 5, 7z anche con intestazione compressa LZMA o cifrata, PDF, Office in contenitore OLE, OpenPGP, age) e pubblica la release marcata "protetta"; chi la condivide vede il lucchetto e il motivo. Una release è protetta se lo dichiara la maggioranza delle fonti, oppure se lo dice il nostro campione (che prevale sulle dichiarazioni, anche false in un senso o nell'altro). Non riconosciuti: contenitori senza intestazione (VeraCrypt), vecchi .doc/.xls protetti.

**Campionamento.** Ogni 20 minuti fino a 3 release (le più diffuse non ancora controllate): primi e ultimi 64 KiB, in uno store in memoria buttato subito dopo, mai su disco. Esito solo locale. Cartelle escluse (si fidano della dichiarazione). Si spegne nelle impostazioni. Rischio legale ridotto (frammenti di intestazione, solo in memoria) ma non nullo; il fornitore vede una richiesta parziale di quella release.

**Filtri.** Impostazione "Nascondi le release cifrate" (attiva di default) e un interruttore per ogni ente. Filtro attivo: la release non compare nella ricerca (il conteggio dei nascosti sì), non si scarica, e se è nostra non si serve né si annuncia. Filtro spento: compare con il bollino (poliziotto stilizzato per gli enti, lucchetto per le protette). I blocchi firmati dei registri altrui che contengono quelle voci continuano a passare interi: una voce non si può togliere da un blocco firmato senza invalidarlo.

**Liste firmate.** Formato `SignedList` (ente, nome, numero, data, hash BLAKE3 o SHA-256, firma ed25519), fino a 8 MiB (~250.000 hash). Si accettano solo liste di enti noti: inclusi nell'app (`BUILTIN_ISSUERS`, vuoto finché un ente non accetta) o aggiunti nelle impostazioni. Viaggiano nella rete come le release: chi ne ha una la annuncia nella testa (campo `ext` 1: ente, numero, hash, dimensione) e gli altri scaricano quelle più nuove. MD5 e SHA-1 rifiutati (collisioni fabbricabili). Strumenti per gli enti: `latens list-key` e `latens list-sign`.

**Porte casuali.** Un'installazione nuova sceglie le porte di Veilid e del relay a caso tra 20000 e 59999 (modificabili nelle impostazioni, come in qBittorrent); le installazioni esistenti tengono le loro. I bootstrap restano sulle porte note. `server-setup.sh` scrive 5150/3340 per i server, dove firewall e coda tc le usano. Nessun costo di rete: la porta viaggia negli annunci di Veilid e nell'URL del relay.

## 11. Simulazione (impostazione del 17/12, da approvare)

- **Parte A, Veilid vero:** da 50 a 1.000 nodi Veilid reali su una VM Debian nel Dell R720 (Proxmox, 128 GB, 32 thread), ognuno nel suo namespace di rete con IP proprio e `tc netem`. Misura del traffico a 7, 20, 50, 200, 500 nodi, Veilid nudo contro Latens, e legge di scala.
- **Parte B, modello Python:** orologio simulato con passo di 1 minuto (o a eventi per richieste, offerte, sessioni brevi), tarato sulla parte A e sui 7 nodi reali; da 100 a 1 milione di utenti, 30 giorni simulati; scenari campionati (nodi attivi/passivi, vandali, identità false, velocità, quota di NAT), più semi per scenario.
- **Domande emerse dalla revisione con Fable:** costo quadratico della lettura delle teste, capienza delle 32.768 caselle, carico sui nodi vicini alle chiavi fisse, eclissi delle chiavi, limiti di Veilid (32 sorveglianze per record, 128 record remoti), relay come collo di bottiglia e CGNAT, avvio a freddo del catalogo, fusi orari, ondate di utenti, crescita nel tempo, versioni miste.
- **Controlli:** seconda revisione con Fable sui risultati della simulazione; revisione di sicurezza del codice con Fable prima di pubblicare.
