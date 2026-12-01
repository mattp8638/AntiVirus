#!/bin/sh
# name: Restart a systemd service
# description: Restarts a service and shows its status.
# category: Services
# platforms: linux
# timeout: 300
# param: ServiceName | Service name | string |  | required
# source: catalogue/scripts/unix/restart-a-systemd-service.sh. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
[ -n "${ServiceName+x}" ] || ServiceName=''
systemctl restart "$ServiceName" && systemctl status "$ServiceName" --no-pager -n 10
