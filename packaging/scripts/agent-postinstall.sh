#!/bin/sh
# The agent is set up by `soor init` and `soor install` (which creates the
# service user and units for the configuration chosen there).
set -e
echo "SOOR agent installed: write /etc/soor/agent.toml, then run 'soor init' and 'soor install'."
