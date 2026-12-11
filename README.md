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

## Usage (Phase 1)

```text
latens demo --size-mb 256                       # whole flow in one process, no network needed
latens relay --bind 0.0.0.0:3340 --public-url http://HOST:3340
latens share FILE --relays http://HOST:3340      # prints the hash, serves requests
latens get HASH --out FILE --relays http://HOST:3340
```

All nodes must use the same relay list. Without `--network-key` the public Veilid network is used
(testing only); with it, a private Latens network (`--bootstrap` to give its bootstrap nodes).
