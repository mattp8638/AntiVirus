#!/bin/sh
# name: Listening ports (Linux/macOS)
# description: Programs listening for network connections.
# category: Network
# platforms: linux, macos
# timeout: 300
# source: catalogue/scripts/unix/listening-ports-linux-macos.sh. This is an exported copy: edit the source, then run script-library/export.py.
if command -v ss >/dev/null 2>&1; then ss -tulpn; else lsof -nP -iTCP -sTCP:LISTEN; fi
