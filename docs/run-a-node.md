# Run a Latens node on a server

A node that stays on and can be reached from the Internet is the most useful contribution to the network:
it carries messages and acts as a relay for transfers between other people. This guide is for a VPS or a
home server with Linux; it takes about ten minutes.

## Before you start

- **The IP address of the server becomes public**: every node can list the relays.
- **It forwards other people's encrypted traffic**, which you cannot read. The provider sees traffic to and
  from many addresses, and you may be asked about it: check that your contract allows P2P or relay services.
- **Traffic.** The message network alone takes about 5–7 GB a day today, and will grow with the network.
  Transfers carried as a relay come on top: [set a limit](#limit-the-bandwidth) if your plan has a monthly
  allowance.
- **Requirements:** a public IP address, 1 CPU, 1 GB of memory, a few GB of free disk space.

## Install

Debian, Ubuntu and derivatives (for ARM64 replace `amd64` with `arm64`):

```bash
cd /tmp
curl -fLO https://github.com/latens-network/latens/releases/latest/download/latens_amd64.deb
curl -fLO https://github.com/latens-network/latens/releases/latest/download/SHA256SUMS.txt
grep latens_amd64.deb SHA256SUMS.txt | sha256sum -c && sudo apt install -y ./latens_amd64.deb
```

Fedora, RHEL and openSUSE: download `latens.x86_64.rpm` or `latens.aarch64.rpm` from the same address and
install it with `sudo dnf install ./latens.x86_64.rpm` (or `zypper install`).

Latens starts at once as the system service `latens`, with its data in `/var/lib/latens`. The first start
needs several minutes of computation to create its identities.

## Open the two ports

Every installation picks two ports at random. Read yours:

```bash
sudo grep -E '"(veilid|relay)_port"' /var/lib/latens/config.json
```

| Setting | Protocol | Use |
| --- | --- | --- |
| `veilid_port` | TCP **and** UDP | message network |
| `relay_port` | TCP | relay for transfers |

Open them on the server's firewall. With `ufw`, if `veilid_port` were 23023 and `relay_port` 37877:

```bash
sudo ufw allow 23023
sudo ufw allow 37877/tcp
```

Many providers have **another firewall in their control panel**: open the same ports there too. On a home
server, forward them on the router instead.

### Why random ports, and how to change them

Ports do not help others find your node: its address and port are announced in the network, and nobody
scans for them. The same ports everywhere would only make Latens easier to recognise and block.

If you prefer to choose them, for example because your provider opens only some, use the *Settings* tab or:

```bash
sudo systemctl stop latens
sudo sed -i -E 's/("veilid_port": )[0-9]+/\15150/; s/("relay_port": )[0-9]+/\13340/' /var/lib/latens/config.json
sudo systemctl start latens
```

Then open the new ports and close the old ones. 5150 and 3340 are only an example: any free port above 1023
will do.

## Check that it works

From **another** computer, with the server's address and your `relay_port`:

```bash
curl -m 5 -s -o /dev/null -w '%{http_code}\n' http://SERVER_IP:RELAY_PORT/ping
```

`200` means that the relay can be reached. `000` means that a firewall is still in the way, or that the first
start has not finished.

To see the interface, which only listens on the server itself, use the script that opens an SSH tunnel:
see [*Interface of a node on a server*](../README.md#interface-of-a-node-on-a-server-vps-headless-machine).
Log out of the server and back in once after installing, so that your user can read the interface address.

In the *Status* tab look for the green dot, *relay reachable and announced in the network*, and at least one
verified relay. **The node becomes visible to the others at the start of a two-hour slot**, so a new relay may
take a few hours to be used: this is intended.

If the server has a private address behind the provider's NAT (common on large cloud platforms), write its
public address in *Settings*, for example `http://203.0.113.7:37877`, and restart.

## Limit the bandwidth

By default there is no limit. In *Settings*:

- **Maximum total relay bandwidth** is the one that matters for a monthly allowance. It applies to each
  direction: 10 Mbit/s used all the time would be about 3.2 TB a month in and as much out. When the relay is
  full, transfers move to another one.
- **Maximum relay bandwidth per client** keeps a single transfer from taking everything. The minimum is 2.

They apply at the next start (`sudo systemctl restart latens`). They do not cover the message network.

## Update, stop, remove

- **Update:** there are no automatic updates. Repeat the [installation](#install): settings and identities
  are kept, and the service restarts by itself. The interface tells you when a new version is around.
- **Log:** `sudo journalctl -u latens -n 50`
- **Stop:** `sudo systemctl disable --now latens`
- **Remove:** `sudo apt remove latens`. The data stays in `/var/lib/latens`; deleting that folder also deletes
  the node's identities, for good.

Something does not work, or this guide is unclear? Ask in
[Discussions](https://github.com/latens-network/latens/discussions).
