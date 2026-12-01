#!/bin/sh
# name: macOS firewall status
# description: Application firewall and stealth mode.
# category: Security
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/macos-firewall-status.sh. This is an exported copy: edit the source, then run script-library/export.py.
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode
