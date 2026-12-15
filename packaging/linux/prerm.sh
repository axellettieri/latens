#!/bin/sh
# Prima della rimozione (non negli aggiornamenti): ferma e disattiva il servizio.
set -e
case "${1:-}" in
  upgrade|1) exit 0 ;;
esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now latens.service || true
fi
exit 0
