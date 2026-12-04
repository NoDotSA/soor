#!/bin/sh
# Installs SOOR binaries from a release directory (plain binary install).
# Each binary must carry a valid signature by the SOOR release key: checked
# with minisign against packaging/release-key.pub before anything is copied.
#
#   sh install.sh [agent|dr] RELEASE_DIR [PREFIX]
set -eu
role=${1:?agent or dr}
dir=${2:?release directory}
prefix=${3:-/usr/local}
here=$(cd "$(dirname "$0")" && pwd)
key="$here/release-key.pub"
command -v minisign >/dev/null 2>&1 || { echo "minisign is needed to check the signatures" >&2; exit 1; }
case "$role" in
    agent) bins="soor soor-helper" ;;
    dr) bins="soor-dr" ;;
    *) echo "role: agent or dr" >&2; exit 1 ;;
esac
for b in $bins; do
    minisign -V -q -p "$key" -m "$dir/$b" -x "$dir/$b.minisig" || { echo "bad signature: $b" >&2; exit 1; }
done
for b in $bins; do
    install -m 0755 "$dir/$b" "$prefix/bin/$b"
    echo "installed $prefix/bin/$b"
done
if [ "$role" = dr ] && [ -d /etc/systemd/system ]; then
    sed "s#/usr/bin/soor-dr#$prefix/bin/soor-dr#g" "$here/systemd/soor-dr.service" > /etc/systemd/system/soor-dr.service
    echo "installed /etc/systemd/system/soor-dr.service"
fi
