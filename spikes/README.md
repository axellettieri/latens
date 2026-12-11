# Spike della Fase 0

Due prototipi minimi per verificare le librerie scelte prima di scrivere Latens vero e proprio.

| Spike | Cosa verifica | Stato |
| --- | --- | --- |
| `relay-transfer` | iroh forzato a passare solo dal relay, con relay nostro, e velocità ottenuta | verificato: in locale ~1 Gbit/s; via VPS IONOS (casa → relay → casa) 256 MiB a 57 Mbit/s, handshake 92 ms, nessun percorso diretto |
| `veilid-msg` | private route pubblicata nel DHT e messaggi anonimi A ↔ B, con tempi | verificato sulla rete pubblica: rete pronta in 6 s, route nel DHT in 0,8 s, lettura 1,4 s, AppCall mediana 126 ms (5/5) |

## Compilare

Serve Rust stabile (su Windows con il toolchain MSVC e i Build Tools di Visual Studio).

```powershell
cd E:\latens
cargo build --release -p spike-relay-transfer -p spike-veilid-msg
```

Gli eseguibili finiscono in `target\release\`.

## Spike 1 — trasferimento via relay

Prova veloce, tutto in un processo:

```powershell
.\target\release\spike-relay-transfer.exe local --size-mb 512
```

Prova reale, con il relay sul VPS:

1. Sul VPS apri la porta TCP 3340 (firewall IONOS e nftables) e avvia il relay:
   ```bash
   ./spike-relay-transfer relay --bind 0.0.0.0:3340 --public-url http://<IP-VPS>:3340
   ```
2. Su un PC avvia il fornitore e copia l'id che stampa:
   ```powershell
   .\target\release\spike-relay-transfer.exe provide --relay http://<IP-VPS>:3340 --size-mb 256
   ```
3. Su un altro PC (o in un'altra finestra) avvia il richiedente:
   ```powershell
   .\target\release\spike-relay-transfer.exe fetch --relay http://<IP-VPS>:3340 --peer <ID>
   ```

Il richiedente stampa velocità, tempo di handshake e conferma che non c'è alcun percorso diretto.
Nota: il relay dello spike è solo HTTP, senza TLS. Il contenuto resta cifrato end-to-end da QUIC,
ma il relay vero userà TLS.

## Spike 2 — messaggi anonimi via Veilid

Le due istanze devono avere cartelle dati diverse se girano sulla stessa macchina.

1. Lato A (richiedente) — pubblica la private route e resta in ascolto:
   ```powershell
   .\target\release\spike-veilid-msg.exe --data .\veilid-a listen
   ```
   Stampa la chiave del record DHT.
2. Lato B (fornitore) — legge la route e manda 5 messaggi:
   ```powershell
   .\target\release\spike-veilid-msg.exe --data .\veilid-b call --record <CHIAVE>
   ```

Si misurano: tempo di collegamento alla rete, creazione della route, scrittura e lettura del
record DHT, tempo di andata e ritorno dei messaggi. Nessuna porta da aprire: Veilid funziona
anche dietro NAT.

Nota: lo spike salva le chiavi del nodo in un file nella cartella dati
(`always_use_insecure_storage`), così gira anche su VPS senza portachiavi di sistema.
