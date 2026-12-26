Latens è sperimentale: la rete è appena nata. / Latens is experimental: the network has just been born.

**0.3.1 — compatible with 0.3.0: update when you like.** Nothing changes in how Latens works.

- The project has moved to [latens-network/latens](https://github.com/latens-network/latens): links in the program and in the packages point there. The old address redirects.
- New guide: [run a node on a server](https://github.com/latens-network/latens/blob/master/docs/run-a-node.md). The network is very small, and every new relay makes it stronger.

If you come from 0.2.3 or earlier, read the notes of 0.3.0:

**0.3.0 — not compatible with earlier versions: update every node.** Includes everything prepared as 0.2.4, which was never published. Your pseudonym, shares and settings are kept.

- **First start takes a few minutes longer.** Creating identities in bulk used to be almost free; each identity now needs a memory-hard proof of work (Argon2id), computed once in the background. Searching and downloading work meanwhile.
- **Connections to relays are encrypted** (TLS 1.3, same port, no certificates to manage): the relay must prove its identity in the handshake. An observer of a relay's line can no longer read which endpoints it connects, but can still compare times and volumes.
- **False catalogue data hurts only its author.** Size, type and SHA-256 now belong to the source that declares them, and downloads use the size verified on the content. If you searched by SHA-256 and the file differs, it is discarded; otherwise it is kept with a warning.
- **Fake requests and offers no longer block transfers:** an upload slot is taken only once the other side has connected, and a party that does not show up cannot make you move to another relay.
- **Harder to link a pseudonym to an IP address:** a node acting as a relay appears in the catalogue at the start of a two-hour slot together with others, not the moment it starts (your files may take up to 4 hours to be visible after a cold start; the Status tab says when). Closing the program is still visible at once.
- **Nobody can make you look offline** by putting back an old message of yours.
- **A relay with a bandwidth cap no longer declares itself full because of other traffic on the same machine:** only what it relays counts. A node also sees its own relay as full when others do, instead of losing about a minute before the download starts.
- Resumed downloads show the right amount, total and time left. Up to 128 open connections between nodes instead of 32, easier on home routers.

Known limits: an organisation running many relays can still discover IP addresses by repeating requests, and Latens gives no guarantee against a State (`docs/modello-minacce.md`).

Prepared as 0.2.4, first published here (after two internal reviews):

- **Relays can no longer be captured.** Until 0.2.3 anyone could overwrite the shared list of relays and remain the only relays of the network. Each node now keeps its own memory of the relays it has verified; the shared list is only a hint. New relays take at most a third of the list for their first 3 days, at most 4 relays per /16 network are used, and the Status tab warns about sudden changes (`docs/progetto-rubrica-relay.md`).
- **Nobody owns Latens: entry servers are yours to choose.** Settings has a new "Entry servers" field with the nodes used to join the network for the first time. The default list is a convenience and can be replaced entirely; a node that can be an entry server shows the lines to share. A new node asks a few entry relays at random, even from very long lists, and believes only what more than half of them agree on.
- **More private and stricter:** private routes on the Latens network use two hops, requests can reach a source directly without passing through the shared table, signatures are checked in strict mode, keys are written atomically with private permissions and never silently regenerated.
- **Network:** request tables split into 4096 groups, copied catalogue blocks served only on direct request, far fewer repeated reads. Large networks (100–150 nodes in our test bench) no longer lose their catalogue.
- New command `latens relay-id`.

**0.2.3 — update recommended.** About 75% less background traffic. DHT answers on the Latens network carry at most 5 node records instead of 20, and watched request tables use the value that comes with each change notification instead of reading it again; the periodic safety check of a watched table now runs every 2 minutes instead of every few seconds, and a watch that lapses is renewed. In a 50-node test a node went from about 140 GB to about 35–47 GB a day, with the same catalogue, heads and download success.

**0.2.2 — update recommended.** Much lower and stable memory use on busy networks: the system memory allocator fragmented memory under heavy traffic (in a 50-node test a node grew past 500 MB within an hour); Latens now uses mimalloc and stays around 250 MB. Veilid's in-memory DHT caches are capped at 32 MB each (Veilid sized them at 1/32 of the RAM). Diagnostics: `LATENS_VEILID_STATS=<seconds>` periodically logs what Veilid holds in memory and how many operations Latens asks of it.

**0.2.1 — update recommended.** With 0.2.0 a new installation could not join the network (existing nodes kept working from the nodes they already knew): Veilid 0.6 no longer joins from the old bootstrap records and only tried encrypted protocols the bootstrap nodes do not offer. Latens now contacts the bootstrap nodes over plain TCP and UDP. DHT writes again need 3 nodes and reads 2, as intended for a small network (Veilid 0.6 had been ignoring the setting). Diagnostics: `LATENS_LOG=rtab=debug` prints Veilid's internal messages.

**0.2.0 — not compatible with 0.1.x: update every node.** Security review (see `docs/modello-minacce.md`): relay identity proof, DHT records sealed with XChaCha20-Poly1305, limits on everything that comes from the network, one-time code to open the interface, private data folder. Search by SHA-256 (paste the hash published by the official site). Faster search that can be stopped. Catalog limited to 25% of the available disk space, 1 GB always left free, publishers not seen for 30 days removed. Veilid 0.6.0. Encrypted or password-protected releases are recognized (ZIP, RAR, 7z, PDF, Office, OpenPGP, age) and hidden by default; occasional spot checks of the start and end of releases, in memory only. Support for signed hash lists from recognized issuers, with a switch per issuer. New installations pick random ports (shown in Status, changeable in Settings).

**0.1.1:** no false warning about unreadable nodes after an update (old-format heads left behind are ignored and reused); servers and VPS with a public IP on the interface are recognized as reachable; `latens-remote` remembers several servers and can open them all.

## Download

| System | File |
| --- | --- |
| Windows 10/11 | `Latens-windows-x64-setup.exe` (installer, no admin rights needed) or `latens-windows-x64.zip` |
| macOS 11+ (Apple Silicon and Intel) | `Latens-macos-universal.zip` |
| Linux desktop | `Latens-x86_64.AppImage` |
| Linux server, Debian / Ubuntu | `latens_amd64.deb` or `latens_arm64.deb` |
| Linux server, Fedora / RHEL / openSUSE | `latens.x86_64.rpm` or `latens.aarch64.rpm` |
| Any Linux (static binary) | `latens-linux-x86_64.tar.gz` or `latens-linux-aarch64.tar.gz` |

`SHA256SUMS.txt` contains the checksums of every file.

## Unsigned builds

The builds are not signed with a paid certificate yet.

- **Windows:** SmartScreen may say "Windows protected your PC": click *More info* → *Run anyway*.
- **macOS:** open the app once, close the warning, then go to *System Settings → Privacy & Security* and click *Open Anyway*. If that button does not appear, run in the Terminal: `xattr -dr com.apple.quarantine /Applications/Latens.app`

## Linux packages

The `.deb` and `.rpm` install Latens as a system service (`latens`), enabled and started. Open the interface with `latens open` (the user who installed with sudo is added to the `latens` group; log out and back in once). Stop it with `sudo systemctl disable --now latens`. Ports to open on the firewall for a full node: the message-network port (TCP/UDP) and the data-relay port (TCP) shown in the Status tab; new installations pick them at random, older ones use 5150 and 3340.

## Interface of a node on a server

`latens-remote.ps1` (Windows) and `latens-remote.sh` (Linux/macOS) open the web interface of a node on a VPS or headless machine through an SSH tunnel. The first run asks for the server address, SSH user and port. See the README for details.
