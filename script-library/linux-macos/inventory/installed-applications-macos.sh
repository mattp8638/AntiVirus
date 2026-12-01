#!/bin/sh
# name: Installed applications (macOS)
# description: Applications in /Applications with their versions.
# category: Inventory
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/installed-applications-macos.sh. This is an exported copy: edit the source, then run script-library/export.py.
for app in /Applications/*.app; do
  v=$(defaults read "$app/Contents/Info" CFBundleShortVersionString 2>/dev/null); echo "$(basename "$app" .app)	${v:-?}"
done
