#!/bin/bash
# name: Recent system errors
# description: Error-level journal entries.
# category: Diagnostics
# platforms: linux
# param: Hours | Look back (hours) | number | 24 | required
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
[ -n "${Hours+x}" ] || Hours='24'
journalctl -p err --since "$Hours hours ago" --no-pager | tail -n 200
