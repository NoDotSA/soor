#!/bin/sh
# Installs SOOR binaries from a release directory (plain binary install).
# Each binary must carry a valid signature by the SOOR release key: checked
# with minisign against packaging/release-key.pub before anything is copied.
#
#   sh install.sh [agent|dr|server] RELEASE_DIR [PREFIX]
#
# RELEASE_DIR holds the files from the release page: each program as
# <program>-<version>-linux-<arch> with its .minisig (or as <program> with
# <program>.minisig).
set -eu
role=${1:?agent, dr or server}
dir=${2:?release directory}
prefix=${3:-/usr/local}
here=$(cd "$(dirname "$0")" && pwd)
key="$here/release-key.pub"
command -v minisign >/dev/null 2>&1 || { echo "minisign is needed to check the signatures" >&2; exit 1; }
case "$role" in
    agent) bins="soor soor-helper" ;;
    dr) bins="soor-dr" ;;
    server) bins="soor-server soor-helper" ;;
    *) echo "role: agent, dr or server" >&2; exit 1 ;;
esac
arch=$(uname -m)
# The file of program $1 in the release directory: its plain name, or the
# one release asset for this machine's architecture.
find_bin() {
    if [ -f "$dir/$1" ]; then echo "$dir/$1"; return; fi
    found=""
    for f in "$dir/$1"-[0-9]*-linux-"$arch"; do
        [ -f "$f" ] || continue
        [ -z "$found" ] || { echo "several releases of $1 in $dir: keep one" >&2; exit 1; }
        found=$f
    done
    [ -n "$found" ] || { echo "no $1 for linux-$arch in $dir" >&2; exit 1; }
    echo "$found"
}
for b in $bins; do
    f=$(find_bin "$b")
    minisign -V -q -p "$key" -m "$f" -x "$f.minisig" || { echo "bad signature: $f" >&2; exit 1; }
done
for b in $bins; do
    f=$(find_bin "$b")
    install -m 0755 "$f" "$prefix/bin/$b"
    echo "installed $prefix/bin/$b"
done
if [ "$role" = dr ] && [ -d /etc/systemd/system ]; then
    sed "s#/usr/bin/soor-dr#$prefix/bin/soor-dr#g" "$here/systemd/soor-dr.service" > /etc/systemd/system/soor-dr.service
    echo "installed /etc/systemd/system/soor-dr.service"
fi
