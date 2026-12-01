#!/bin/sh
# name: Docker containers
# description: Running and stopped containers, with disk use.
# category: Inventory
# platforms: linux
# timeout: 300
# source: catalogue/scripts/unix/docker-containers.sh. This is an exported copy: edit the source, then run script-library/export.py.
command -v docker >/dev/null 2>&1 || { echo 'Docker is not installed.'; exit 0; }
docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'; docker system df
