#!/bin/sh
# name: Restart required? (Linux)
# description: Whether the system needs a restart after updates.
# category: Updates
# platforms: linux
# timeout: 300
# source: catalogue/scripts/unix/restart-required-linux.sh. This is an exported copy: edit the source, then run script-library/export.py.
if [ -f /var/run/reboot-required ]; then echo 'Restart required:'; cat /var/run/reboot-required.pkgs 2>/dev/null
elif command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r; else echo 'No restart flagged.'; fi
