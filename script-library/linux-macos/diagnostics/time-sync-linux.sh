#!/bin/sh
# name: Time sync (Linux)
# description: Whether the clock is synchronised.
# category: Diagnostics
# platforms: linux
# timeout: 300
# source: catalogue/scripts/unix/time-sync-linux.sh. This is an exported copy: edit the source, then run script-library/export.py.
timedatectl 2>/dev/null || chronyc tracking 2>/dev/null
