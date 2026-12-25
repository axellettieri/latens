# Latens

From Latin *latere*, "to lie hidden".

A P2P file sharing network where linking an IP address to a transfer is costly:
anonymous multi-hop control messages, fast single-relay data transfers,
relay chosen at random by neither party.

Work in progress: the network has just been born.

## Download

| System | Download |
| --- | --- |
| Windows 10/11 | [Installer](https://github.com/axellettieri/latens/releases/latest/download/Latens-windows-x64-setup.exe) (no administrator rights needed) · [portable zip](https://github.com/axellettieri/latens/releases/latest/download/latens-windows-x64.zip) |
| macOS 11+, Apple Silicon and Intel (**not tested yet**) | [Latens.app](https://github.com/axellettieri/latens/releases/latest/download/Latens-macos-universal.zip) · [command line](https://github.com/axellettieri/latens/releases/latest/download/latens-macos-universal.tar.gz) |
| Linux desktop | [AppImage](https://github.com/axellettieri/latens/releases/latest/download/Latens-x86_64.AppImage) |
| Linux, Debian / Ubuntu and derivatives | [.deb x86_64](https://github.com/axellettieri/latens/releases/latest/download/latens_amd64.deb) · [.deb ARM64](https://github.com/axellettieri/latens/releases/latest/download/latens_arm64.deb) |
| Linux, Fedora / RHEL / openSUSE | [.rpm x86_64](https://github.com/axellettieri/latens/releases/latest/download/latens.x86_64.rpm) · [.rpm ARM64](https://github.com/axellettieri/latens/releases/latest/download/latens.aarch64.rpm) |
| Any Linux, static binary | [x86_64](https://github.com/axellettieri/latens/releases/latest/download/latens-linux-x86_64.tar.gz) · [ARM64](https://github.com/axellettieri/latens/releases/latest/download/latens-linux-aarch64.tar.gz) |

Checksums: [SHA256SUMS.txt](https://github.com/axellettieri/latens/releases/latest/download/SHA256SUMS.txt) · all versions: [Releases](https://github.com/axellettieri/latens/releases).

The Windows and macOS builds are **not signed** with a paid certificate:

- **Windows:** SmartScreen may say "Windows protected your PC": click *More info* → *Run anyway*.
- **macOS:** open the app once, close the warning, then go to *System Settings → Privacy &
  Security* and click *Open Anyway*. If the button does not appear, run in the Terminal:
  `xattr -dr com.apple.quarantine /Applications/Latens.app`

The Linux `.deb` and `.rpm` install Latens as a system service (`latens`), enabled and started;
open the interface with `latens open` (log out and back in once after installing). For a full
node open on the firewall the message-network port (TCP/UDP) and the data-relay port (TCP)
shown in the Status tab: new installations pick them at random, servers set up with
`server-setup.sh` use 5150 and 3340.

### Interface of a node on a server (VPS, headless machine)

The web interface only listens on the server's `127.0.0.1`, so you reach it from your own
computer through an SSH tunnel. These scripts do it in one step: the first time they ask for
the server address, SSH user and port and save them, then they read the interface address on
the server, open the tunnel and the browser.

- **Windows:** [latens-remote.ps1](https://github.com/axellettieri/latens/releases/latest/download/latens-remote.ps1),
  run with `powershell -ExecutionPolicy Bypass -File latens-remote.ps1`. Close the tunnel
  window to end it.
- **Linux / macOS:** [latens-remote.sh](https://github.com/axellettieri/latens/releases/latest/download/latens-remote.sh),
  run with `bash latens-remote.sh`. Ctrl+C ends the tunnel.

Without arguments the script shows the saved servers: pick one by number, `t` opens them
all, `n` adds a server, `c2` deletes the second. With a name it opens that server directly
(`latens-remote.ps1 vps2`, `bash latens-remote.sh vps2`); `-Reset` / `--reset` asks for its
settings again. The SSH user must be able to read the data
folder: with the `.deb`/`.rpm` package that means being in the `latens` group.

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
latens publish DIR                               # publishes a whole folder as one catalog entry
latens get HASH --folder --out DIR               # downloads a published folder, subfolders included
latens share-private FILE                        # encrypts FILE, prints latens:<hash>#<key>, not announced
latens get-code CODE --out DIR                   # downloads and decrypts a private share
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

Every reachable node is a relay. It signs an announcement (URL, bandwidth limit, private route
for reachability checks) with a dedicated relay identity, separate from the catalog pseudonym so
a relay's IP is not linked to what that node shares, and carrying an identity proof of work. The
announcement is served by the relay itself, stored in a DHT record only that relay can write, and
hinted in a shared index. New relays ask others to connect back before they are used.

Each node keeps its own persistent book of the relays it has verified; overwriting the shared
index removes nothing from it. Relays seen for less than 3 days take at most a third of the
working list, with limits per network. A node without history starts from the entry servers in
its settings: the default list can be replaced entirely, and a relay is considered long-standing
only if most of the entry relays consulted say so. Details in `docs/progetto-rubrica-relay.md`. In the
negotiation (protocol v3) the provider sends its list, the requester answers with the relays both
know, and the relay is drawn among those. A party rejects a common list that does not cover at
least half of its own: neither side can narrow the draw to relays it controls (at most it doubles
its odds). The hosting node reaches its own relay through localhost, so no NAT loopback is needed.

Catalog pseudonyms carry the same identity proof-of-work, and a pseudonym occupying more than four
slots of one keyword record is ignored there. Requests are removed from the request table when a
round ends.

## Saturated relays and relay switching (Phase 5c)

A relay with a total bandwidth cap measures the traffic it is actually relaying (other services on
the same machine do not count: the cap itself already bounds the relay's share of the line) and
refuses new connections with `503` while it uses at least 90% of the cap; reachability checks
(`GET /ping`) are always answered. Load data is never published: a relay can only exclude itself,
never attract traffic.

The draw yields a full order of the common relays, not just one. The provider walks it: a
saturated relay, or one where the requester does not show up within 45 s, is skipped and the
requester is told over Veilid (`Call::Switch`). The requester asks for a switch by closing the
connection with a dedicated code when a 4 MiB piece is stuck for 45 s. At most three relays are
tried per pair, always in the drawn order, so neither side can steer the transfer to a relay of
its choice. Slowness alone is handled by multi-source downloading, not by switching.

Every app node runs a full Veilid node on a fixed port (UDP and TCP; chosen at random on the
first start since 0.2.0, older installations keep 5150): open it on the router and the node
accepts inbound connections, contributing to the message network.

## Folders and private shares (Phase 6)

A published folder is an iroh-blobs collection: an index blob (file hashes plus relative names)
and the files themselves. It gets one catalog entry of kind "folder" (catalog v3 signs the kind).
The requester fetches the index from the first provider that connects, asks each provider-side
blob for its verified size, then downloads every piece of every file from all sources through the
shared queue; interrupted downloads resume per piece. On export, every name is rebuilt as a safe
relative path (no `..`, no absolute paths or drive letters). When a published folder changes it
gets a new hash and the old version stops being served and announced.

A private share is an encrypted copy of a file (BLAKE3 keyed stream, fresh random key), never
announced. The code `latens:<hash>#<key>` carries where to find it and how to open it; the two
halves can travel on different channels. The encrypted header holds the original file name and
lets a wrong key be detected. Integrity comes from the content hash itself.

## Contribution tokens and upload queue (Phase 7)

Nodes that contribute get ahead in upload queues without revealing who they are. Every verified
relay holds a weekly RSA-2048 issuing key (its current and previous public keys are in its
directory announcement). When a relay verifies that another node is reachable, it blind-signs
up to ten tokens for it (RFC 9474, SHA-384/PSS randomized), at most once per 50 minutes per /24
(IPv6: /48): uptime earns tokens, many nodes on one network do not.

A provider has a limited number of upload slots for everything it serves. When they are full,
its offer says so; the requester answers with a token, which the provider verifies against the
directory key, checks against a per-issuer hourly cap, and marks as spent in a DHT record derived
from the token (each token works once network-wide). Requests with a valid token are served
before the others; requests without one still wait their turn, they are never refused. The
issuer cannot link a spent token to the node it was issued to.

## Languages

The interface, the program messages and the command line help are available in Italian, English,
Spanish, French, German, Portuguese, Dutch, Polish, Russian, Ukrainian, Japanese and Simplified
Chinese. The interface follows the system language unless one is chosen in Settings; the command
line uses English unless `--language <code>` or `LATENS_LANG` is given.

Native speakers can fix or add translations by editing one JSON file: see
[`TRANSLATING.md`](TRANSLATING.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.
