#!/bin/sh
set -e
if ! id soor-dr >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /var/lib/soor-dr --shell /usr/sbin/nologin soor-dr
fi
chown soor-dr:soor-dr /var/lib/soor-dr
chmod 0700 /var/lib/soor-dr
if [ ! -e /var/lib/soor-dr/soor ]; then
    echo "Initialize the DR with 'sudo -u soor-dr soor-dr init --data /var/lib/soor-dr', then 'systemctl enable --now soor-dr'."
fi
