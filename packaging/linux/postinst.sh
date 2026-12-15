#!/bin/sh
# Dopo l'installazione: utente di sistema, accesso all'interfaccia per chi ha installato,
# servizio attivo e avviato (si spegne con: sudo systemctl disable --now latens).
set -e
if ! getent group latens >/dev/null; then
  groupadd --system latens
fi
if ! getent passwd latens >/dev/null; then
  useradd --system --gid latens --home-dir /var/lib/latens --shell /usr/sbin/nologin latens 2>/dev/null \
    || useradd --system --gid latens --home-dir /var/lib/latens --shell /sbin/nologin latens
fi
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  usermod -aG latens "$SUDO_USER" || true
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable latens.service || true
  systemctl restart latens.service || true
fi
exit 0
