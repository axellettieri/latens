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

## Desktop app (Phase 4)

`latens-app` (Windows: no console, icon next to the clock) starts a full node and opens its web
interface on localhost: search, downloads queue, shared folders, settings and status. Data lives in
`%LOCALAPPDATA%\Latens` (`config.json`, blob store, pseudonym, Veilid state). Shared files are
referenced in place (no copy). On start the node tries UPnP to open the relay port and, if
reachable, runs the mandatory built-in relay with a per-client bandwidth limit (minimum 2 Mbit/s).

On servers: `latens app --headless --data DIR`, then reach the interface through an SSH tunnel.

The interface only listens on 127.0.0.1, requires the random token passed in the URL fragment,
and rejects non-local `Host` headers (DNS rebinding).

## Usage (CLI)

```text
latens demo --size-mb 256 --providers 3         # whole flow in one process, no network needed
latens demo --providers 3 --kill-provider-ms 800 # a provider disappears mid-transfer
latens demo --providers 3 --interrupt-ms 1500    # download interrupted and resumed
latens relay --public-url http://IP:3340          # bare relay
latens relay --public-url http://IP:3340 --announce [--veilid-port 5150]
                                                 # relay announced in the network directory; with a
                                                 # fixed Veilid port it is also a bootstrap node
latens share FILE [--relays http://IP:3340]      # prints the hash, announces it in the catalog, serves requests
latens search "words to find"                    # catalog search: hash, size, number of sources, name
latens get HASH --out FILE [--relays ...] [--max-sources 4]
```

Catalog entries live under each keyword in a shared DHT record whose location and encryption key
derive from the keyword's hash: storage nodes cannot tell which word they index. Entries are signed
by the publisher's pseudonym (`pseudonimo.key` in the data folder) and expire after 48 h unless
re-announced (`share` re-announces every 6 h).

Downloads use up to `--max-sources` providers in parallel, each over its own randomly drawn relay,
in 4 MiB pieces. Lost providers hand their pieces back; re-running `get` resumes from local pieces.

Without `--network-key` the public Veilid network is used (testing only); with it, a private Latens
network (`--bootstrap udp://IP:5150,tcp://IP:5150` to give its bootstrap nodes).

## Relay directory and dynamic IPs (Phase 5)

Every reachable node is a relay and announces itself in a shared DHT record: URL
(`http://public-IP:port`, never a name or a private address), bandwidth limit and a private route
for reachability checks. Announcements are signed by a dedicated relay identity (separate from the
catalog pseudonym, so a relay's IP is not linked to what that node shares), carry an identity
proof-of-work, expire after 30 minutes and are renewed every 10 minutes — and immediately when the
public address changes, so dynamic IPs are fine. Before announcing, a node asks up to three other
relays to connect back (`GET /ping`); only relays that answer are announced and used.

Each node's relay list is its configured relays plus the live directory entries. In the
negotiation (protocol v3) the provider sends its list, the requester answers with the relays both
know, and the relay is drawn among those. A party rejects a common list that does not cover at
least half of its own: neither side can narrow the draw to relays it controls (at most it doubles
its odds). The hosting node reaches its own relay through localhost, so no NAT loopback is needed.

Catalog pseudonyms carry the same identity proof-of-work, and a pseudonym occupying more than four
slots of one keyword record is ignored there. Requests are removed from the request table when a
round ends.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.
