#!/bin/bash
# name: Clean package cache
# description: Removes cached package downloads and old journal files.
# category: Maintenance
# platforms: linux
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
if command -v apt-get >/dev/null; then apt-get clean && apt-get -y autoremove; fi
if command -v dnf >/dev/null; then dnf clean all; fi
journalctl --vacuum-time=14d
df -h /
