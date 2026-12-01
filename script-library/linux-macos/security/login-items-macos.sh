#!/bin/sh
# name: Login items (macOS)
# description: Launch agents and daemons that start automatically.
# category: Security
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/login-items-macos.sh. This is an exported copy: edit the source, then run script-library/export.py.
ls -la /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null
for home in /Users/*; do [ -d "$home/Library/LaunchAgents" ] && { echo "--- $home"; ls "$home/Library/LaunchAgents"; }; done
