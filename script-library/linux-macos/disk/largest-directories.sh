#!/bin/sh
# name: Largest directories
# description: The 20 largest directories under a path.
# category: Disk
# platforms: linux, macos
# timeout: 1800
# param: Path | Directory | string | /var | optional
# source: catalogue/scripts/unix/largest-directories.sh. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
[ -n "${Path+x}" ] || Path='/var'
du -xh "${Path:-/}" 2>/dev/null | sort -rh | head -20
