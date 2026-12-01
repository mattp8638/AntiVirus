#!/bin/sh
# name: Disk space (Linux/macOS)
# description: Free space on mounted file systems.
# category: Disk
# platforms: linux, macos
# timeout: 300
# source: catalogue/scripts/unix/disk-space-linux-macos.sh. This is an exported copy: edit the source, then run script-library/export.py.
df -h | grep -vE '^(tmpfs|devtmpfs|overlay|map |devfs)'
