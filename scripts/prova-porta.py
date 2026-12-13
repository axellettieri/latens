#!/usr/bin/env python3
"""Prova di raggiungibilità di una porta TCP e UDP, indipendente da Latens e Veilid.

  prova-porta.py ascolta PORTA SECONDI   ascolta su tutti gli indirizzi (IPv4 e IPv6)
                                          in TCP e UDP, e risponde a chi si collega
  prova-porta.py prova HOST PORTA        prova TCP e UDP verso HOST (IPv4 o IPv6)
"""
import socket
import sys
import threading
import time


def presa(tipo, porta):
    """Socket doppio IPv6+IPv4; se il sistema non ha IPv6, solo IPv4."""
    try:
        s = socket.socket(socket.AF_INET6, tipo)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        indirizzo = "::"
    except OSError:
        s = socket.socket(socket.AF_INET, tipo)
        indirizzo = "0.0.0.0"
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((indirizzo, porta))
    return s


def ascolta(porta, secondi):
    def tcp():
        s = presa(socket.SOCK_STREAM, porta)
        s.listen(16)
        while True:
            c, a = s.accept()
            print(f"TCP da {a[0]}", flush=True)
            c.sendall(b"latens-ok\n")
            c.close()

    def udp():
        s = presa(socket.SOCK_DGRAM, porta)
        while True:
            d, a = s.recvfrom(2048)
            print(f"UDP da {a[0]}", flush=True)
            s.sendto(b"latens-ok", a)

    for f in (tcp, udp):
        threading.Thread(target=f, daemon=True).start()
    print(f"in ascolto su {porta} TCP+UDP per {secondi} s", flush=True)
    time.sleep(secondi)


def prova(host, porta):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((host, porta))
        r = s.recv(64)
        print(f"TCP {host} {porta}: aperta ({r.strip().decode()})")
    except OSError as e:
        print(f"TCP {host} {porta}: chiusa ({e})")
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(b"ciao", (host, porta))
        r, _ = s.recvfrom(64)
        print(f"UDP {host} {porta}: aperta ({r.decode()})")
    except OSError as e:
        print(f"UDP {host} {porta}: nessuna risposta ({e})")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "ascolta":
        ascolta(int(sys.argv[2]), int(sys.argv[3]))
    elif len(sys.argv) == 4 and sys.argv[1] == "prova":
        prova(sys.argv[2], int(sys.argv[3]))
    else:
        print(__doc__)
        sys.exit(1)
