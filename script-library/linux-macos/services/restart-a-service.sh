#!/bin/bash
# name: Restart a service
# description: Restarts a systemd service and shows its status.
# category: Services
# platforms: linux, macos
# param: ServiceName | Service name | string | cron | required
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
[ -n "${ServiceName+x}" ] || ServiceName='cron'
set -e
systemctl restart "$ServiceName"
sleep 1
systemctl --no-pager status "$ServiceName" | head -n 15
