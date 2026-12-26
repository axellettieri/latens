# Latens

**Privacy-oriented P2P file sharing network.** From Latin *latere*, "to lie hidden".

Latens makes it costly to find out **what** a person shares or downloads and **with whom**. It does
not hide the fact that they use Latens, and it is not an anonymity network: please read
[what it does not protect](#weaknesses) before relying on it.

> **Experimental.** The network has just been born: few nodes, few relays, little content. Versions
> may still be incompatible with each other. There has been no independent security audit.

## How it works

1. Every node keeps a copy of the public catalogue, so **searches never leave your computer**.
2. Requests travel through a private message network with multi-hop routes ([Veilid](https://veilid.com)).
3. The two parties draw a relay at random; neither can choose it.
4. The file passes through that relay, encrypted end to end ([iroh](https://www.iroh.computer)). Each
   party sees the relay's address, not the other's.

There are no central servers, no accounts and no owner. Details: [`docs/protocol.md`](docs/protocol.md).

## What it looks like

The interface opens in your browser. Files, addresses and figures in these pictures are invented.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/search-dark.png">
  <img src="docs/images/search-light.png" alt="Search tab: results with size, sources, confidence and SHA-256" width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/downloads-dark.png">
  <img src="docs/images/downloads-light.png" alt="Downloads tab: progress, speed and number of sources" width="800">
</picture>

<details>
<summary>Status tab</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/status-dark.png">
  <img src="docs/images/status-light.png" alt="Status tab: network, relay, traffic and catalogue" width="800">
</picture>

</details>

## Strengths

- **No public swarm.** Unlike BitTorrent, asking for a file does not give you the IP addresses of
  those who share it, nor give them yours.
- **Private searches.** They run on the local catalogue: nobody sees what you look for.
- **Encrypted end to end.** The relay forwards data it cannot read and does not know which file it is.
- **Encrypted links to relays.** TLS 1.3 with the relay's key pinned: whoever observes the line cannot
  read who is being connected, and cannot put themselves in the middle.
- **Verified content.** Every piece is checked against the file hash. You can also search by the
  SHA-256 published on an official site and be sure to get that exact file.
- **Private shares.** An encrypted file that does not appear in the catalogue, opened with a code whose
  two halves can travel on different channels.
- **Fast compared with onion routing.** Data crosses one relay, not three or more, and a download can use
  several sources at once.
- **Relays are rewarded.** A node that stays reachable as a relay earns anonymous tokens, which let its
  downloads go first when a source has a queue. Whoever receives a token cannot tell which node earned it.
  Tokens are used once the network has at least 20 relays; those who have none still get their turn.
- **No privileged nodes.** The network belongs to those who take part in it. The protocol gives nobody
  special powers: the default entry servers are ordinary nodes that help others to join, and the list can be
  replaced entirely. The code is open source.

## Weaknesses

- **Whoever controls enough relays can uncover a transfer.** A relay sees the IP addresses of both
  parties. Anyone who managed to control a sufficient number of relays could, by trying repeatedly, make a
  transfer fall on one of their own, and so learn the file and the IP address of whoever is providing it
  (or, by offering a file, of whoever asks for it).
- **As of 25 December 2026 the network is very small.** With few relays, a single operator can easily hold a
  large share of them, so today the random draw protects little. It gets stronger with every relay run by
  somebody new.
- **Your use of Latens is visible.** Your provider can recognise the traffic, and other nodes can list
  the addresses that take part.
- **If your node can be reached from the Internet, it is also a relay.** Its IP address is public and it
  carries other people's encrypted transfers. This cannot be turned off, only limited in bandwidth. In
  return it earns contribution tokens (see [Strengths](#strengths)).
- **The catalogue is public, and can be recorded forever.** Names, sizes and hashes are visible to
  everyone. Anyone can keep a history of them, with their dates, **even after you stop sharing**: assume
  that somebody does. Going from that history to the person is difficult, because entries carry only a
  pseudonym and downloads do not appear in it at all, but the pseudonym stays the same over time. Do not
  put personal data in the name of a public file.
- **Timing gives information away.** Closing the program is visible at once. Those who switch on and
  off every day are easier to link to their pseudonym than those who stay on.
- **A name proves nothing.** A file may not be what its name says. Reports stay on your own computer.
  Treat every download as untrusted.
- **Your node spot-checks other people's files.** Every 20 minutes it reads the first and last 64 KB of up
  to three public releases, in memory only, to find encrypted ones that were not declared. You can turn
  this off in *Settings*.
- **It uses your connection even when idle.** A node exchanges about 5–7 GB a day on a very small
  network; in a test with 150 nodes it was about 20–40 GB a day. It is not suitable for metered lines.
- **It takes patience.** The first start needs several minutes of computation, and files shared by a
  node that is also a relay may take up to 4 hours to appear.
- **Not everything is post-quantum.** File transfers and links to relays use a hybrid key exchange
  (X25519 + ML-KEM-768); the message network and the signatures do not.
- **Builds are not signed** with a paid certificate, and the macOS version has not been tested yet.

If your IP address must never appear, hide it before it reaches Latens, for example with a VPN you
trust. The full threat model is in [`docs/modello-minacce.md`](docs/modello-minacce.md) (in Italian).

## Download

| System | Download |
| --- | --- |
| Windows 10/11 | [Installer](https://github.com/latens-network/latens/releases/latest/download/Latens-windows-x64-setup.exe) (no administrator rights needed) · [portable zip](https://github.com/latens-network/latens/releases/latest/download/latens-windows-x64.zip) |
| macOS 11+, Apple Silicon and Intel (**not tested yet**) | [Latens.app](https://github.com/latens-network/latens/releases/latest/download/Latens-macos-universal.zip) · [command line](https://github.com/latens-network/latens/releases/latest/download/latens-macos-universal.tar.gz) |
| Linux desktop | [AppImage](https://github.com/latens-network/latens/releases/latest/download/Latens-x86_64.AppImage) |
| Linux, Debian / Ubuntu and derivatives | [.deb x86_64](https://github.com/latens-network/latens/releases/latest/download/latens_amd64.deb) · [.deb ARM64](https://github.com/latens-network/latens/releases/latest/download/latens_arm64.deb) |
| Linux, Fedora / RHEL / openSUSE | [.rpm x86_64](https://github.com/latens-network/latens/releases/latest/download/latens.x86_64.rpm) · [.rpm ARM64](https://github.com/latens-network/latens/releases/latest/download/latens.aarch64.rpm) |
| Any Linux, static binary | [x86_64](https://github.com/latens-network/latens/releases/latest/download/latens-linux-x86_64.tar.gz) · [ARM64](https://github.com/latens-network/latens/releases/latest/download/latens-linux-aarch64.tar.gz) |

Checksums: [SHA256SUMS.txt](https://github.com/latens-network/latens/releases/latest/download/SHA256SUMS.txt) · all versions: [Releases](https://github.com/latens-network/latens/releases).

The Windows and macOS builds are **not signed** with a paid certificate:

- **Windows:** SmartScreen may say "Windows protected your PC": click *More info* → *Run anyway*.
- **macOS:** open the app once, close the warning, then go to *System Settings → Privacy &
  Security* and click *Open Anyway*. If the button does not appear, run in the Terminal:
  `xattr -dr com.apple.quarantine /Applications/Latens.app`

The Linux `.deb` and `.rpm` install Latens as a system service (`latens`), enabled and started;
open the interface with `latens open` (log out and back in once after installing). For a full
node open on the firewall the message-network port (TCP/UDP) and the data-relay port (TCP)
of your installation, picked at random the first time. Step by step, with bandwidth limits and
updates: [**Run a node on a server**](docs/run-a-node.md).

### Interface of a node on a server (VPS, headless machine)

The web interface only listens on the server's `127.0.0.1`, so you reach it from your own
computer through an SSH tunnel. These scripts do it in one step: the first time they ask for
the server address, SSH user and port and save them, then they read the interface address on
the server, open the tunnel and the browser.

- **Windows:** [latens-remote.ps1](https://github.com/latens-network/latens/releases/latest/download/latens-remote.ps1),
  run with `powershell -ExecutionPolicy Bypass -File latens-remote.ps1`. Close the tunnel
  window to end it.
- **Linux / macOS:** [latens-remote.sh](https://github.com/latens-network/latens/releases/latest/download/latens-remote.sh),
  run with `bash latens-remote.sh`. Ctrl+C ends the tunnel.

Without arguments the script shows the saved servers: pick one by number, `t` opens them
all, `n` adds a server, `c2` deletes the second. With a name it opens that server directly
(`latens-remote.ps1 vps2`, `bash latens-remote.sh vps2`); `-Reset` / `--reset` asks for its
settings again. The SSH user must be able to read the data
folder: with the `.deb`/`.rpm` package that means being in the `latens` group.

## First steps

1. **Start Latens.** The interface opens in your browser and only listens on your own computer. Wait for
   the green dot; the *Status* tab says what the node is doing.
2. **Search and download** from the *Search* tab, by name or by SHA-256. Files go to `Downloads/Latens`.
3. **Share** from the *Shared* tab: choose a folder to share its files one by one, publish a folder as a
   single item, or share a file privately with a code. Shared files stay where they are.
4. **Help the network:** if you can, open the two ports shown in *Status* on your router. Latens tries to
   open the relay port by itself (UPnP). You can limit bandwidth in *Settings*.

You are responsible for what you share and download: share only what you have the right to share.

## Contributing

Bug reports, translations, relays and code are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
The interface is available in 12 languages; most translations still need a native speaker
([`TRANSLATING.md`](TRANSLATING.md)).

## Built on

[Veilid](https://veilid.com), [iroh](https://www.iroh.computer) and iroh-blobs, BLAKE3, SQLite, and the
Rust ecosystem.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.
