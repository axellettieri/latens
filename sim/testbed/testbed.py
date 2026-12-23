#!/usr/bin/env python3
"""Banco di prova: molti nodi Latens veri su una sola macchina Linux, per misurare il
traffico di Veilid e di Latens al crescere della rete.

Ogni nodo vive in un suo namespace di rete con un indirizzo proprio (11.0.0.0/8: Veilid lo
tratta come pubblico, mentre scarta i blocchi riservati come 198.18.0.0/15; i namespace non
escono solo verso il bridge, che scarta tutto ciò che non è per un altro nodo), è
collegato a un bridge comune con ritardi, perdite e banda simulati (tc netem) e forma con gli
altri una rete Veilid privata con una chiave nuova a ogni prova: nessun contatto con la rete
Latens vera. Il traffico di ogni nodo si legge dai contatori della sua interfaccia, quindi
conta tutto quello che il nodo manda e riceve.

Va eseguito come root su una VM dedicata (servono `ip`, `tc`, `curl`):

  sudo python3 testbed.py run --bin ./latens --nodes 50 --hours 2 --out risultati/n50
  sudo python3 testbed.py run --bin ./latens --nodes 50 --mode veilid --hours 2 --out risultati/v50
  sudo python3 testbed.py sweep --bin ./latens --sizes 7,20,50,100,200 --hours 2 --out risultati
  sudo python3 testbed.py clean

Modi:
  app     nodi Latens completi (`latens app --headless`), con file condivisi, ricerche e download
  veilid  nodi Veilid senza carico Latens (`latens bootstrap`): il costo di Veilid da solo
"""

import argparse
import json
import math
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import time

BRIDGE = "ltbr0"
# Indirizzi dei nodi: 11.0.0.0/8. Veilid accetta solo indirizzi "globali" (ip_extra.rs:
# niente privati, CGNAT, documentazione, benchmark 198.18/15), quindi serve un blocco
# pubblico. I namespace non hanno un gateway: questi indirizzi esistono solo qui dentro.
NET_PREFIX = "11."
BRIDGE_IP = "11.255.255.254"
# IPv6: Veilid cerca relay per ogni tipo di indirizzo che il nodo non raggiunge direttamente,
# IPv6 compreso; in una rete solo IPv4 nessuno può farli e i nodi restano "in attesa di relay"
# per sempre. Ogni nodo ha quindi anche un IPv6 globale (2a0f:ff00::/32, mai uscito da qui).
HAS_IPV6 = os.path.exists("/proc/net/if_inet6")
BRIDGE_IP6 = "2a0f:ff00::1"
PREFIX_LEN = 8
WORDS = ("alpine debian ubuntu fedora arch gentoo linux kernel manuale guida concerto "
         "documentario lezione podcast album demo archivio foto mappa dataset corso tesi "
         "ricetta romanzo saggio rivista fumetto video audio raccolta progetto").split()
# Classi di connessione come nel modello: (quota, download Mbit/s, upload Mbit/s, ritardo ms).
NETEM = True
LINKS = [(0.35, 500, 200, 8), (0.30, 80, 20, 18), (0.15, 150, 30, 30), (0.15, 60, 15, 45), (0.05, 1000, 1000, 4)]


def sh(cmd, check=True, quiet=False):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}\n{r.stderr.strip()}")
    if not quiet and r.returncode != 0:
        print(f"  (ignorato) {cmd}: {r.stderr.strip()[:200]}")
    return r.stdout


def node_ip6(i):
    return f"2a0f:ff00:{(i >> 16) & 0xffff:x}:{i & 0xffff:x}::2"


def node_ip(i):
    # Ogni nodo in una rete /16 sua (dal 250° in poi: stessa /16 di un altro ma altra /24),
    # come nodi veri sparsi per Internet. La lista di lavoro dei relay ammette al massimo 2
    # relay per /24 e 4 per /16: con tutti i nodi nella stessa /24 ne resterebbero due.
    return f"{NET_PREFIX}{i % 250}.{(i // 250) % 250}.{i // 62500 + 2}"


def ns(i):
    return f"lt{i}"


def require_root():
    if os.geteuid() != 0:
        sys.exit("serve root (namespace di rete, bridge e tc)")
    for tool in ("ip", "tc", "curl"):
        if not shutil.which(tool):
            sys.exit(f"manca il comando {tool}")


# ----------------------------------------------------------------------------- rete
def setup_bridge():
    if os.path.exists(f"/sys/class/net/{BRIDGE}"):
        return
    sh(f"ip link add {BRIDGE} type bridge")
    sh(f"ip addr add {BRIDGE_IP}/{PREFIX_LEN} dev {BRIDGE}")
    if HAS_IPV6:
        sh(f"sysctl -qw net.ipv6.conf.{BRIDGE}.accept_ra=0", check=False, quiet=True)
        sh(f"ip -6 addr add {BRIDGE_IP6}/32 dev {BRIDGE} nodad")
    sh(f"ip link set {BRIDGE} up")
    if HAS_IPV6:
        old6 = open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip()
        with open("/run/latens-testbed-ip6_forward", "w") as f:
            f.write(old6)
        sh("sysctl -qw net.ipv6.conf.all.forwarding=1")
    # Il bridge fa da router tra i nodi (ognuno ha un /32): inoltro acceso, niente redirect.
    old = open("/proc/sys/net/ipv4/ip_forward").read().strip()
    with open("/run/latens-testbed-ip_forward", "w") as f:
        f.write(old)
    sh("sysctl -qw net.ipv4.ip_forward=1")
    sh(f"sysctl -qw net.ipv4.conf.{BRIDGE}.send_redirects=0", check=False, quiet=True)
    sh("sysctl -qw net.ipv4.conf.all.send_redirects=0", check=False, quiet=True)
    # Il bridge non inoltra fuori: i pacchetti dei nodi verso altri indirizzi si scartano.
    if shutil.which("iptables"):
        sh(f"iptables -I FORWARD -i {BRIDGE} ! -o {BRIDGE} -j DROP", check=False, quiet=True)
        # Tra un nodo e l'altro sì (Docker mette il criterio predefinito di FORWARD a DROP).
        sh(f"iptables -I FORWARD -i {BRIDGE} -o {BRIDGE} -j ACCEPT", check=False, quiet=True)
        if HAS_IPV6 and shutil.which("ip6tables"):
            sh(f"ip6tables -I FORWARD -i {BRIDGE} ! -o {BRIDGE} -j DROP", check=False, quiet=True)
            sh(f"ip6tables -I FORWARD -i {BRIDGE} -o {BRIDGE} -j ACCEPT", check=False, quiet=True)
    elif shutil.which("nft"):
        sh("nft add table inet latens_tb", check=False, quiet=True)
        sh("nft 'add chain inet latens_tb fwd { type filter hook forward priority -10; }'", check=False, quiet=True)
        sh(f"nft add rule inet latens_tb fwd iifname {BRIDGE} oifname != {BRIDGE} drop", check=False, quiet=True)
        sh(f"nft add rule inet latens_tb fwd iifname {BRIDGE} oifname {BRIDGE} accept", check=False, quiet=True)
    for f in ("/proc/sys/net/bridge/bridge-nf-call-iptables",):
        if os.path.exists(f):
            with open(f, "w") as fh:
                fh.write("0")


def add_node_net(i, link, loss):
    n, h, c = ns(i), f"lt{i}h", f"lt{i}n"
    # Resti di una prova precedente: il kernel toglie le veth dei namespace cancellati in
    # modo asincrono, quindi possono esserci ancora per qualche istante.
    if os.path.exists(f"/sys/class/net/{h}"):
        sh(f"ip link del {h}", check=False, quiet=True)
    for _ in range(50):
        if not os.path.exists(f"/sys/class/net/{h}"):
            break
        time.sleep(0.1)
    sh(f"ip netns add {n}")
    # DNS: nel namespace non c'è Internet, e una ricerca di nome resterebbe appesa per secondi
    # (Veilid risolve i nomi in modo bloccante e ferma i suoi thread). Con il server DNS su
    # 127.0.0.1, dove nessuno ascolta, la risposta "porta chiusa" arriva subito.
    # "ip netns exec" monta da solo /etc/netns/<nome>/resolv.conf al posto di quello vero.
    os.makedirs(f"/etc/netns/{n}", exist_ok=True)
    with open(f"/etc/netns/{n}/resolv.conf", "w") as f:
        f.write("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
    sh(f"ip link add {h} type veth peer name {c}")
    sh(f"ip link set {c} netns {n}")
    sh(f"ip link set {h} master {BRIDGE} up")
    # Indirizzo /32: per Veilid gli altri nodi non sono "sulla stessa rete locale" (con una
    # sottorete comune li tratterebbe come LAN e non come Internet). Tutto passa dal bridge,
    # che instrada tra i nodi e scarta il resto (regola DROP in setup_bridge). Senza una
    # route predefinita Veilid non apre neanche le porte.
    sh(f"ip netns exec {n} ip addr add {node_ip(i)}/32 dev {c}")
    sh(f"ip netns exec {n} ip link set {c} up")
    sh(f"ip netns exec {n} ip link set lo up")
    sh(f"ip netns exec {n} ip route add {BRIDGE_IP} dev {c}")
    sh(f"ip netns exec {n} ip route add default via {BRIDGE_IP} dev {c}")
    if HAS_IPV6:
        sh(f"ip netns exec {n} sysctl -qw net.ipv6.conf.all.accept_ra=0", check=False, quiet=True)
        sh(f"ip netns exec {n} ip -6 addr add {node_ip6(i)}/128 dev {c} nodad")
        sh(f"ip netns exec {n} ip -6 route add {BRIDGE_IP6} dev {c}")
        sh(f"ip netns exec {n} ip -6 route add default via {BRIDGE_IP6} dev {c}")
    if not NETEM:
        return
    _, down, up, delay = link
    # Lato bridge: quello che il nodo riceve (download). Lato nodo: quello che manda (upload).
    jitter = max(1, delay // 4)
    sh(f"tc qdisc add dev {h} root netem delay {delay}ms {jitter}ms loss {loss}% rate {down}mbit limit 10000")
    sh(f"ip netns exec {n} tc qdisc add dev {c} root netem delay {delay}ms {jitter}ms loss {loss}% rate {up}mbit limit 10000")


LOCK = "/run/latens-testbed.pid"


def stop_other_runner():
    """Ferma una prova precedente ancora viva. Senza, il suo arresto finale (che pulisce
    namespace e bridge) spegnerebbe i nodi della prova nuova."""
    try:
        pid = int(open(LOCK).read().strip())
    except (OSError, ValueError):
        return
    if pid == os.getpid():
        return
    try:
        cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        cmd = ""
    if "testbed.py" not in cmd:
        return
    print(f"fermo la prova precedente ancora in corso (pid {pid})")
    os.kill(pid, signal.SIGTERM)
    for _ in range(60):
        if not os.path.exists(f"/proc/{pid}"):
            break
        time.sleep(1)
    else:
        os.kill(pid, signal.SIGKILL)


def clean():
    stop_other_runner()
    for line in sh("ip netns list", check=False, quiet=True).splitlines():
        name = line.split()[0] if line.strip() else ""
        if re.fullmatch(r"lt\d+", name):
            pids = sh(f"ip netns pids {name}", check=False, quiet=True).split()
            for p in pids:
                try:
                    os.kill(int(p), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            sh(f"ip netns del {name}", check=False, quiet=True)
    if os.path.isdir("/etc/netns"):
        for name in os.listdir("/etc/netns"):
            if re.fullmatch(r"lt\d+", name):
                shutil.rmtree(f"/etc/netns/{name}", ignore_errors=True)
    for name in os.listdir("/sys/class/net"):
        if re.fullmatch(r"lt\d+h", name):
            sh(f"ip link del {name}", check=False, quiet=True)
    if os.path.exists(f"/sys/class/net/{BRIDGE}"):
        sh(f"ip link del {BRIDGE}", check=False, quiet=True)
    if shutil.which("iptables"):
        while subprocess.run(f"iptables -D FORWARD -i {BRIDGE} -o {BRIDGE} -j ACCEPT", shell=True,
                             capture_output=True).returncode == 0:
            pass
        while sh(f"iptables -D FORWARD -i {BRIDGE} ! -o {BRIDGE} -j DROP", check=False, quiet=True) == "" and \
                subprocess.run(f"iptables -C FORWARD -i {BRIDGE} ! -o {BRIDGE} -j DROP", shell=True,
                               capture_output=True).returncode == 0:
            pass
    if shutil.which("nft"):
        sh("nft delete table inet latens_tb", check=False, quiet=True)
    if shutil.which("ip6tables"):
        for rule in (f"FORWARD -i {BRIDGE} -o {BRIDGE} -j ACCEPT", f"FORWARD -i {BRIDGE} ! -o {BRIDGE} -j DROP"):
            while subprocess.run(f"ip6tables -D {rule}", shell=True, capture_output=True).returncode == 0:
                pass
    if os.path.exists("/run/latens-testbed-ip6_forward"):
        old = open("/run/latens-testbed-ip6_forward").read().strip()
        sh(f"sysctl -qw net.ipv6.conf.all.forwarding={old}", check=False, quiet=True)
        os.remove("/run/latens-testbed-ip6_forward")
    if os.path.exists("/run/latens-testbed-ip_forward"):
        old = open("/run/latens-testbed-ip_forward").read().strip()
        sh(f"sysctl -qw net.ipv4.ip_forward={old}", check=False, quiet=True)
        os.remove("/run/latens-testbed-ip_forward")
    for _ in range(50):
        if not any(re.fullmatch(r"lt\d+h", x) for x in os.listdir("/sys/class/net")):
            break
        time.sleep(0.1)
    print("pulito: namespace lt*, bridge e processi dei nodi")


# ----------------------------------------------------------------------------- nodi
class Node:
    def __init__(self, i, role, data, link):
        self.i, self.role, self.data, self.link = i, role, data, link
        self.proc = None
        self.log = None
        self.token = None
        self.started = None

    @property
    def iface(self):
        return f"lt{self.i}h"

    def counters(self):
        base = f"/sys/class/net/{self.iface}/statistics/"
        try:
            # Sul lato bridge: rx = quello che il nodo ha mandato, tx = quello che ha ricevuto.
            sent = int(open(base + "rx_bytes").read())
            recv = int(open(base + "tx_bytes").read())
            return sent, recv
        except OSError:
            return 0, 0

    def proc_stats(self):
        if not self.proc or self.proc.poll() is not None:
            return 0, 0.0
        try:
            rss = 0
            for line in open(f"/proc/{self.proc.pid}/status"):
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
            f = open(f"/proc/{self.proc.pid}/stat").read().rsplit(")", 1)[1].split()
            cpu = (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
            return rss, cpu
        except OSError:
            return 0, 0.0

    def start(self, binary, argv, env):
        os.makedirs(self.data, exist_ok=True)
        self.log = open(os.path.join(self.data, "nodo.log"), "a")
        self.proc = subprocess.Popen(
            ["ip", "netns", "exec", ns(self.i), binary] + argv,
            stdout=self.log, stderr=subprocess.STDOUT, env=env, cwd=self.data,
            start_new_session=True)
        self.started = time.time()

    def stop(self, timeout=20):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        self.token = None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def api(self, path, method="GET", body=None, timeout=8):
        """Chiamata all'interfaccia web del nodo (ascolta su 127.0.0.1 nel suo namespace)."""
        if not self.token:
            try:
                url = open(os.path.join(self.data, "interfaccia.txt")).read().strip()
            except OSError:
                return None
            m = re.match(r"http://127\.0\.0\.1:(\d+)/#t=([0-9a-f]{64})", url)
            if not m:
                return None
            self.port, self.token = m.group(1), m.group(2)
        cmd = ["ip", "netns", "exec", ns(self.i), "curl", "-s", "-m", str(timeout),
               "-X", method, "-H", f"x-latens-token: {self.token}", "-H", "content-type: application/json"]
        if body is not None:
            cmd += ["--data", json.dumps(body)]
        cmd.append(f"http://127.0.0.1:{self.port}/api{path}")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        except subprocess.TimeoutExpired:
            return None
        if r.returncode != 0 or not r.stdout:
            return None
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return None


def make_files(folder, n, rng):
    os.makedirs(folder, exist_ok=True)
    for k in range(n):
        name = "-".join(rng.sample(WORDS, 3)) + f"-{rng.randrange(10**6)}.bin"
        with open(os.path.join(folder, name), "wb") as f:
            f.write(os.urandom(rng.randint(2048, 65536)))


def start_bootstraps(args, key, root, rng):
    """Avvia i nodi di bootstrap e ne raccoglie i record."""
    boots, records = [], []
    for i in range(args.bootstraps):
        n = Node(i, "bootstrap", os.path.join(root, f"nodo{i:04d}"), LINKS[-1])
        add_node_net(i, LINKS[-1], 0)
        n.start(args.bin, ["bootstrap", "--network-key", key, "--public-host", node_ip(i),
                           "--veilid-port", "5150", "--data", n.data], env_for())
        boots.append(n)
    deadline = time.time() + 120
    while time.time() < deadline and len(records) < len(boots):
        records = []
        for n in boots:
            try:
                txt = open(os.path.join(n.data, "nodo.log")).read()
            except OSError:
                txt = ""
            m = re.search(r"bootstrap record: (\S+)", txt)
            if m:
                records.append(m.group(1))
        time.sleep(1)
    if len(records) < len(boots):
        raise RuntimeError("i bootstrap non hanno stampato il loro record entro 2 minuti (vedi nodo*.log)")
    return boots, records


def env_for():
    env = dict(os.environ)
    env["LATENS_LANG"] = "en"
    # Le prove durano meno di uno slot: i nodi compaiono subito (vedi presence.rs). Attesa vera:
    # --varianti nome~LATENS_APPEAR_NOW=0
    env.setdefault("LATENS_APPEAR_NOW", "1")
    # Centinaia di identità sullo stesso computer: prova di lavoro leggera (vedi pow.rs).
    env.setdefault("LATENS_POW_BITS", "2")
    env["RUST_LOG"] = env.get("RUST_LOG", "warn")
    return env


def plain_argv(mode, key, i, data, records):
    """Riga di comando dei nodi senza Latens: "veilid" = nodi di bootstrap (niente DHT),
    "idle" = nodo Veilid come quello di un nodo app (DHT e messaggi) ma senza attività di Latens."""
    common = ["--network-key", key, "--public-host", node_ip(i), "--veilid-port", "5150", "--data", data]
    recs = sum((["--bootstrap-record", r] for r in records), [])
    if mode == "idle":
        boots = ",".join(f"{p}://{r.split('|')[3]}:5150" for r in records for p in ("tcp", "udp"))
        return ["idle"] + common + recs + ["--bootstrap", boots]
    return ["bootstrap"] + common + recs


def relay_identity(binary, data):
    """Identità del relay di un nodo (creata prima dell'avvio), per i relay di avvio."""
    os.makedirs(data, exist_ok=True)
    r = subprocess.run([binary, "relay-id", "--data", data], capture_output=True, text=True, timeout=120)
    hexid = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    return hexid if re.fullmatch(r"[0-9a-f]{64}", hexid) else None


def write_app_config(n, key, records, files, seeds=()):
    # Come sui server: l'URL pubblico del relay dà a Veilid l'indirizzo fisso del nodo. Senza,
    # in una rete appena nata nessuno può confermare l'indirizzo degli altri.
    cfg = {
        "relay_public_url": f"http://{node_ip(n.i)}:3340",
        "network_key": key,
        "bootstrap_records": records,
        # Veilid 0.6 non entra nella rete dai record "0|..." (li offre soltanto): con Latens
        # 0.2.0 servono anche gli indirizzi diretti. Dalla 0.2.1 Latens li ricava da solo.
        # URL espliciti: un nome nudo Veilid 0.6 lo prova solo su WSS e WebTransport.
        "bootstrap": [f"{p}://{r.split('|')[3]}:5150" for r in records for p in ("tcp", "udp")],
        "veilid_port": 5150,
        "relay_port": 3340,
        "gui_port": 8080,
        "download_folder": os.path.join(n.data, "scaricati"),
        "shared_folders": [os.path.join(n.data, "condivisi")] if files else [],
        "sample_network": False,
        "max_uploads": 4,
        # Relay di avvio: come quelli inclusi nell'app per la rete vera (le versioni che non
        # li conoscono ignorano la voce).
        "relay_seeds": list(seeds),
    }
    os.makedirs(n.data, exist_ok=True)
    with open(os.path.join(n.data, "config.json"), "w") as f:
        json.dump(cfg, f, indent=1)


# ----------------------------------------------------------------------------- prova
def run(args):
    global NETEM
    require_root()
    NETEM = not args.no_netem
    # I nodi partono dalla loro cartella: il binario serve con il percorso completo.
    args.bin = os.path.abspath(args.bin)
    if not os.access(args.bin, os.X_OK):
        sys.exit(f"binario non eseguibile: {args.bin}")
    if args.bin_old:
        args.bin_old = os.path.abspath(args.bin_old)
        if not os.access(args.bin_old, os.X_OK):
            sys.exit(f"binario non eseguibile: {args.bin_old}")
    stop_other_runner()
    with open(LOCK, "w") as f:
        f.write(str(os.getpid()))
    rng = random.Random(args.seed)
    clean()
    setup_bridge()
    key = f"latens-testbed-{rng.randrange(16**12):012x}"
    root = os.path.abspath(args.out)
    if os.path.exists(root) and os.listdir(root) and not args.force:
        sys.exit(f"{root} non è vuota (usa --force)")
    os.makedirs(root, exist_ok=True)
    meta = {"args": vars(args), "network_key": key, "inizio": time.time()}

    print(f"bootstrap: {args.bootstraps}")
    boots, records = start_bootstraps(args, key, root, rng)
    meta["bootstrap_records"] = records
    nodes = list(boots)
    weights = [l[0] for l in LINKS]
    # Relay di avvio: i primi nodi app, sempre accesi (come i server della rete vera). Le
    # loro identità servono nella configurazione di tutti, quindi si creano prima di partire.
    seeds, seed_nodes = [], set()
    if args.mode == "app":
        for k in range(min(args.relay_seeds, args.nodes)):
            i = args.bootstraps + k
            hexid = relay_identity(args.bin, os.path.join(root, f"nodo{i:04d}"))
            if not hexid:
                print("  (questo binario non ha il comando relay-id: niente relay di avvio)")
                seeds, seed_nodes = [], set()
                break
            seeds.append(f"{hexid}@http://{node_ip(i)}:3340")
            seed_nodes.add(i)
    meta["relay_seeds"] = seeds
    print(f"nodi: {args.nodes} in modo {args.mode}, relay di avvio: {len(seeds)}")
    for k in range(args.nodes):
        i = args.bootstraps + k
        link = rng.choices(LINKS, weights)[0]
        add_node_net(i, link, args.loss)
        role = "condivide" if rng.random() < args.share_frac else "passivo"
        n = Node(i, role, os.path.join(root, f"nodo{i:04d}"), link)
        n.bin = args.bin
        if args.mode == "app":
            files = 0
            if role == "condivide":
                files = max(1, int(math.exp(math.log(args.files_median) + 1.0 * rng.gauss(0, 1))))
                files = min(files, 400)
                make_files(os.path.join(n.data, "condivisi"), files, rng)
            write_app_config(n, key, records, files, seeds)
            # Rete mista: una parte dei nodi gira la versione precedente (ruolo "<ruolo>-vecchio").
            if args.bin_old and i not in seed_nodes and rng.random() < args.old_frac:
                n.bin, n.role = args.bin_old, role + "-vecchio"
            n.start(n.bin, ["app", "--headless", "--data", n.data], env_for())
        else:
            n.start(args.bin, plain_argv(args.mode, key, i, n.data, records), env_for())
        nodes.append(n)
        time.sleep(args.stagger)
    with open(os.path.join(root, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)

    traffic = open(os.path.join(root, "traffico.csv"), "a")
    traffic.write("t,nodo,ruolo,acceso,inviati,ricevuti,rss_kb,cpu_s\n")
    status = open(os.path.join(root, "stato.csv"), "a")
    status.write("t,nodo,teste_viste,registri_copiati,release_disponibili,veilid_giu_bps,veilid_su_bps,pari,"
                 "relay_in_lista,relay_in_attesa\n")
    events = open(os.path.join(root, "eventi.csv"), "a")
    events.write("t,nodo,evento,dettaglio\n")

    t0 = time.time()
    end = t0 + args.hours * 3600
    next_sample = t0
    next_status = t0 + 60
    churn = {}
    if args.churn:
        for n in nodes[args.bootstraps:]:
            if n.i not in seed_nodes:
                churn[n.i] = t0 + rng.weibullvariate(args.session_h * 3600, 0.55)
    stop = {"now": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(now=True))
    signal.signal(signal.SIGTERM, lambda *_: stop.update(now=True))
    print(f"misura per {args.hours} ore (Ctrl+C per fermare prima)")
    try:
        while time.time() < end and not stop["now"]:
            now = time.time()
            if now >= next_sample:
                for n in nodes:
                    s, r = n.counters()
                    rss, cpu = n.proc_stats()
                    traffic.write(f"{now - t0:.0f},{n.i},{n.role},{int(n.alive())},{s},{r},{rss},{cpu:.1f}\n")
                traffic.flush()
                next_sample = now + args.sample
            if now >= next_status and args.mode == "app":
                for n in nodes[args.bootstraps:]:
                    if not n.alive():
                        continue
                    st = n.api("/status")
                    if not st:
                        continue
                    c = st.get("catalog", {}) or {}
                    v = st.get("veilid_traffic") or {}
                    status.write(f"{now - t0:.0f},{n.i},{c.get('heads_seen', '')},{c.get('feeds_copied_total', '')},"
                                 f"{c.get('available_releases', '')},{v.get('bps_down', '')},{v.get('bps_up', '')},{v.get('peers', '')},"
                                 f"{st.get('relays_known', '')},{st.get('relays_waiting', '')}\n")
                status.flush()
                next_status = now + args.status_every
            # Ricerche e download: ogni nodo acceso, in media downloads_per_hour all'ora.
            if args.mode == "app" and args.downloads_per_hour > 0:
                p = args.downloads_per_hour * args.tick / 3600
                for n in nodes[args.bootstraps:]:
                    if n.alive() and rng.random() < p:
                        hits = n.api("/search?q=" + rng.choice(WORDS))
                        hits = (hits or {}).get("hits", []) if isinstance(hits, dict) else (hits or [])
                        if not hits:
                            events.write(f"{now - t0:.0f},{n.i},ricerca_vuota,\n")
                        if hits:
                            h = rng.choice(hits)
                            n.api("/downloads", "POST", {"hash": h["hash"], "name": h["name"], "kind": h.get("kind", "file")})
                            events.write(f"{now - t0:.0f},{n.i},download,{h['hash'][:16]}\n")
            # Andirivieni.
            if args.churn:
                for n in nodes[args.bootstraps:]:
                    if n.i in churn and now >= churn[n.i]:
                        if n.alive():
                            n.stop()
                            churn[n.i] = now + rng.lognormvariate(math.log(args.offline_h * 3600), 1.0)
                            events.write(f"{now - t0:.0f},{n.i},spento,\n")
                        else:
                            argv = (["app", "--headless", "--data", n.data] if args.mode == "app" else
                                    plain_argv(args.mode, key, n.i, n.data, records))
                            n.start(getattr(n, "bin", args.bin), argv, env_for())
                            churn[n.i] = now + rng.weibullvariate(args.session_h * 3600, 0.55)
                            events.write(f"{now - t0:.0f},{n.i},acceso,\n")
                events.flush()
            time.sleep(args.tick)
    finally:
        # Esito dei download, prima di fermare i nodi.
        if args.mode == "app":
            states = {}
            for n in nodes[args.bootstraps:]:
                if n.alive():
                    for d in (n.api("/downloads") or []):
                        st = str(d.get("state", "?"))
                        states[st] = states.get(st, 0) + 1
            meta["download"] = states
            print("download per stato:", states)
            # Rubriche dei relay a fine prova: servono a misurare quanto le liste di lavoro dei
            # nodi coincidono (una trattativa accetta la lista comune solo se copre metà della
            # propria).
            books = {}
            for n in nodes[args.bootstraps:]:
                if n.alive():
                    b = n.api("/relays")
                    if isinstance(b, dict) and "working" in b:
                        b["acceso_da"] = round(time.time() - (n.started or time.time()))
                        books[n.i] = b
            with open(os.path.join(root, "relay.json"), "w") as f:
                json.dump(books, f)
        print("fermo i nodi")
        for n in nodes:
            n.stop(timeout=5)
        traffic.close()
        status.close()
        events.close()
        meta["fine"] = time.time()
        with open(os.path.join(root, "meta.json"), "w") as f:
            json.dump(meta, f, indent=1)
        if not args.keep:
            clean()
    summarize(root)


def summarize(root):
    """Byte al giorno per nodo (dal primo al penultimo campione, esclusi i primi 15 minuti
    di avvio) e memoria, per ruolo. Scrive riassunto.json."""
    rows = []
    with open(os.path.join(root, "traffico.csv")) as f:
        next(f)
        for line in f:
            t, i, role, on, s, r, rss, cpu = line.strip().split(",")
            rows.append((float(t), int(i), role, int(on), int(s), int(r), int(rss), float(cpu)))
    if not rows:
        return
    warm = 900
    by = {}
    # Contatori dell'interfaccia del namespace: restano accesi anche a nodo spento. Si
    # sommano solo gli intervalli fra due campioni con il nodo acceso, e si divide per il
    # tempo da acceso (prima il tempo da spento diluiva il traffico dei nodi col churn).
    last = {}
    for t, i, role, on, s, r, rss, cpu in sorted(rows):
        prev = last.get(i)
        last[i] = (t, on, s, r)
        if t < warm or not on:
            continue
        d = by.setdefault(i, {"ruolo": role, "on": 0.0, "s": 0, "r": 0, "rss": []})
        d["rss"].append(rss)
        if prev and prev[1] and prev[0] >= warm and s >= prev[2] and r >= prev[3]:
            d["on"] += t - prev[0]
            d["s"] += s - prev[2]
            d["r"] += r - prev[3]
    out = {"per_ruolo": {}, "nodi": len(by)}
    try:
        out["download"] = json.load(open(os.path.join(root, "meta.json"))).get("download", {})
        ev = [l.split(",")[2] for l in open(os.path.join(root, "eventi.csv")).read().splitlines()[1:]]
        out["ricerche"] = {"con_risultati": ev.count("download"), "vuote": ev.count("ricerca_vuota")}
    except (OSError, ValueError, IndexError):
        pass
    roles = {}
    for i, d in by.items():
        if d["on"] < 600:
            continue
        day = 86400 / d["on"]
        roles.setdefault(d["ruolo"], []).append((d["s"] * day, d["r"] * day, max(d["rss"])))
    for role, vals in roles.items():
        vals.sort(key=lambda v: v[0] + v[1])
        tot = [v[0] + v[1] for v in vals]
        out["per_ruolo"][role] = {
            "nodi": len(vals),
            "mb_giorno_mediana": tot[len(tot) // 2] / 1e6,
            "mb_giorno_p95": tot[min(len(tot) - 1, int(len(tot) * 0.95))] / 1e6,
            "mb_giorno_max": tot[-1] / 1e6,
            "inviati_mb_giorno_mediana": sorted(v[0] for v in vals)[len(vals) // 2] / 1e6,
            "rss_mb_max": max(v[2] for v in vals) / 1024,
        }
    relay = relay_summary(root)
    if relay:
        out["relay"] = relay
    with open(os.path.join(root, "riassunto.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


def relay_summary(root, warm=900):
    """Liste di lavoro dei relay a fine prova: dimensioni e quanto coincidono tra i nodi.
    Due nodi sono compatibili se i relay in comune sono almeno 3 (o tutti, se uno ne ha
    meno) e almeno metà della lista di ciascuno: è la regola con cui una trattativa accetta
    la lista comune. I nodi accesi da meno di 15 minuti si contano a parte."""
    try:
        books = json.load(open(os.path.join(root, "relay.json")))
    except (OSError, ValueError):
        return None
    if not books:
        return None
    med = lambda v: sorted(v)[len(v) // 2] if v else None
    ready = {i: b for i, b in books.items() if b.get("acceso_da", warm) >= warm}
    lists = {i: set(b["working"]) for i, b in ready.items()}
    sizes = [len(l) for l in lists.values()]
    pairs = ok = 0
    cover = []
    ids = sorted(lists)
    for x, a in enumerate(ids):
        for b in ids[x + 1:]:
            la, lb = lists[a], lists[b]
            common = len(la & lb)
            pairs += 1
            good = True
            for own in (la, lb):
                if own:
                    cover.append(common / len(own))
                good = good and common > 0 and common >= min(3, len(own)) and 2 * common >= len(own)
            ok += good
    return {
        "nodi": len(books),
        "nodi_accesi_da_poco": len(books) - len(ready),
        "relay_di_avvio": med([b.get("seeds", 0) for b in books.values()]),
        "lista_mediana": med(sizes),
        "lista_min": min(sizes) if sizes else None,
        "lista_max": max(sizes) if sizes else None,
        "liste_vuote": sum(1 for s in sizes if s == 0),
        "anziani_mediana": med([b.get("seniors", 0) for b in ready.values()]),
        "in_attesa_max": max([b.get("waiting", 0) for b in ready.values()], default=None),
        "verificati_mediana": med([b.get("verified", 0) for b in ready.values()]),
        "in_memoria_mediana": med([b.get("remembered", 0) for b in ready.values()]),
        "coppie": pairs,
        "coppie_compatibili_pct": round(100 * ok / pairs, 1) if pairs else None,
        "copertura_mediana_pct": round(100 * med(cover), 1) if cover else None,
        "copertura_min_pct": round(100 * min(cover), 1) if cover else None,
    }


def check():
    """Controlla che la macchina permetta la prova: namespace, bridge, netem, collegamento TCP
    e UDP tra due namespace."""
    require_root()
    clean()
    setup_bridge()
    ok = True
    try:
        for i in (0, 1):
            add_node_net(i, LINKS[1], 0)
        srv = subprocess.Popen(["ip", "netns", "exec", ns(0), sys.executable, "-c",
                                "import socket;s=socket.socket();s.bind(('0.0.0.0',5150));s.listen(1);"
                                "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind(('0.0.0.0',5150));"
                                "c,_=s.accept();c.send(b'ok');d,a=u.recvfrom(10);u.sendto(d,a)"])
        time.sleep(1)
        probe = ("import socket;s=socket.create_connection(('%s',5150),3);print('tcp',s.recv(2).decode());"
                 "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.settimeout(3);u.sendto(b'ok',('%s',5150));"
                 "print('udp',u.recvfrom(10)[0].decode())") % (node_ip(0), node_ip(0))
        r = subprocess.run(["ip", "netns", "exec", ns(1), sys.executable, "-c", probe],
                           capture_output=True, text=True, timeout=15)
        print(r.stdout.strip() or r.stderr.strip())
        ok = "tcp ok" in r.stdout and "udp ok" in r.stdout
        srv.kill()
        if HAS_IPV6:
            srv6 = subprocess.Popen(["ip", "netns", "exec", ns(0), sys.executable, "-c",
                                     "import socket;s=socket.socket(socket.AF_INET6);s.bind(('::',5151));"
                                     "s.listen(1);c,_=s.accept();c.send(b'ok')"])
            time.sleep(1)
            r6 = subprocess.run(["ip", "netns", "exec", ns(1), sys.executable, "-c",
                                 "import socket;s=socket.create_connection(('%s',5151),3);"
                                 "print('tcp6',s.recv(2).decode())" % node_ip6(0)],
                                capture_output=True, text=True, timeout=15)
            print(r6.stdout.strip() or r6.stderr.strip())
            ok = ok and "tcp6 ok" in r6.stdout
            srv6.kill()
        else:
            print("ATTENZIONE: niente IPv6 su questa macchina: i nodi Veilid resteranno in attesa di relay")
    except Exception as e:
        print(f"errore: {e}")
        ok = False
    finally:
        clean()
    print("macchina pronta per il banco di prova" if ok else "PROBLEMA: i namespace non si parlano (vedi sopra)")
    return ok


def sweep(args):
    for n in [int(x) for x in args.sizes.split(",")]:
        for mode in args.modes.split(","):
            sub = argparse.Namespace(**vars(args))
            sub.nodes, sub.mode = n, mode
            sub.out = os.path.join(args.out, f"{mode}_{n:04d}")
            sub.force = True
            print(f"=== {mode}, {n} nodi ===")
            run(sub)


def main():
    sys.stdout.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--bin", required=True, help="binario latens (Linux statico della release)")
        p.add_argument("--mode", default="app", choices=["app", "veilid", "idle"])
        p.add_argument("--bin-old", help="secondo binario (versione precedente) per una rete mista")
        p.add_argument("--old-frac", type=float, default=0.0, help="frazione dei nodi app con --bin-old")
        p.add_argument("--bootstraps", type=int, default=3)
        p.add_argument("--relay-seeds", type=int, default=3,
                       help="relay di avvio: i primi nodi app, sempre accesi (0 = nessuno)")
        p.add_argument("--hours", type=float, default=2.0)
        p.add_argument("--share-frac", type=float, default=0.3)
        p.add_argument("--files-median", type=float, default=20)
        p.add_argument("--downloads-per-hour", type=float, default=0.5)
        p.add_argument("--loss", type=float, default=0.2, help="perdita dei pacchetti in %%")
        p.add_argument("--churn", action="store_true", help="accende e spegne i nodi come nel modello")
        p.add_argument("--session-h", type=float, default=1.0)
        p.add_argument("--offline-h", type=float, default=1.0)
        p.add_argument("--stagger", type=float, default=0.5, help="secondi tra un avvio e l'altro")
        p.add_argument("--sample", type=float, default=60, help="secondi tra due letture dei contatori")
        p.add_argument("--status-every", type=float, default=300)
        p.add_argument("--tick", type=float, default=5)
        p.add_argument("--seed", type=int, default=1)
        p.add_argument("--keep", action="store_true", help="non pulire la rete alla fine")
        p.add_argument("--no-netem", action="store_true", help="niente ritardi e banda simulati (solo per prove veloci)")
        p.add_argument("--force", action="store_true")

    p = sub.add_parser("run")
    common(p)
    p.add_argument("--nodes", type=int, default=20)
    p.add_argument("--out", required=True)
    p = sub.add_parser("sweep")
    common(p)
    p.add_argument("--sizes", default="7,20,50,100,200")
    p.add_argument("--modes", default="veilid,app")
    p.add_argument("--out", required=True)
    sub.add_parser("clean")
    sub.add_parser("check")
    p = sub.add_parser("summary")
    p.add_argument("dir")
    a = ap.parse_args()
    if a.cmd == "clean":
        require_root()
        clean()
    elif a.cmd == "check":
        sys.exit(0 if check() else 1)
    elif a.cmd == "summary":
        summarize(a.dir)
    elif a.cmd == "run":
        run(a)
    else:
        sweep(a)


if __name__ == "__main__":
    main()
