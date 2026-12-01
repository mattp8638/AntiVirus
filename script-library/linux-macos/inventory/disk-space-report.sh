#!/bin/bash
# name: Disk space report
# description: Filesystem usage and the largest directories under a path.
# category: Inventory
# platforms: linux, macos
# param: Path | Directory to analyse | string | /var | optional
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
[ -n "${Path+x}" ] || Path='/var'
df -hT -x tmpfs -x devtmpfs
echo
[ -n "$Path" ] && du -xh --max-depth=1 "$Path" 2>/dev/null | sort -rh | head -n 15
