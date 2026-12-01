#!/bin/sh
# name: macOS updates available
# description: Software updates waiting for this Mac.
# category: Updates
# platforms: macos
# timeout: 900
# source: catalogue/scripts/unix/macos-updates-available.sh. This is an exported copy: edit the source, then run script-library/export.py.
softwareupdate --list 2>&1
