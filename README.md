# Latens

From Latin *latere*, "to lie hidden".

A P2P file sharing network where linking an IP address to a transfer is costly:
anonymous multi-hop control messages, fast single-relay data transfers,
relay chosen at random by neither party.

Work in progress.

## Layout

| Path | What |
| --- | --- |
| `src/` | `latens` crate: pure protocol (messages, commit-reveal, relay selection, sealed requests) |
| `crates/latens-node/` | `latens` binary: control plane on Veilid, data plane on iroh relays, iroh-blobs transfers |
| `spikes/` | Phase 0 feasibility spikes — see [`spikes/README.md`](spikes/README.md) |

## Usage (Phase 3)

```text
latens demo --size-mb 256 --providers 3         # whole flow in one process, no network needed
latens demo --providers 3 --kill-provider-ms 800 # a provider disappears mid-transfer
latens demo --providers 3 --interrupt-ms 1500    # download interrupted and resumed
latens relay --bind 0.0.0.0:3340 --public-url http://HOST:3340
latens share FILE --relays http://HOST:3340      # prints the hash, announces it in the catalog, serves requests
latens search "words to find"                    # catalog search: hash, size, number of sources, name
latens get HASH --out FILE --relays http://HOST:3340 [--max-sources 4]
```

Catalog entries live under each keyword in a shared DHT record whose location and encryption key
derive from the keyword's hash: storage nodes cannot tell which word they index. Entries are signed
by the publisher's pseudonym (`pseudonimo.key` in the data folder) and expire after 48 h unless
re-announced (`share` re-announces every 6 h).

Downloads use up to `--max-sources` providers in parallel, each over its own randomly drawn relay,
in 4 MiB pieces. Lost providers hand their pieces back; re-running `get` resumes from local pieces.

All nodes must use the same relay list. Without `--network-key` the public Veilid network is used
(testing only); with it, a private Latens network (`--bootstrap` to give its bootstrap nodes).
