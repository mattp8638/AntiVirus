#!/bin/sh
# name: Failed systemd services
# description: Services that failed to start.
# category: Services
# platforms: linux
# timeout: 300
# source: catalogue/scripts/unix/failed-systemd-services.sh. This is an exported copy: edit the source, then run script-library/export.py.
systemctl --failed --no-pager
