#!/bin/sh
# name: Flush DNS cache (macOS)
# description: Clears the macOS DNS cache.
# category: Network
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/flush-dns-cache-macos.sh. This is an exported copy: edit the source, then run script-library/export.py.
dscacheutil -flushcache; killall -HUP mDNSResponder; echo 'DNS cache flushed.'
