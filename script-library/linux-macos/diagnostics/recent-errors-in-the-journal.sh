#!/bin/sh
# name: Recent errors in the journal
# description: Error-level messages from the last 24 hours.
# category: Diagnostics
# platforms: linux
# timeout: 300
# source: catalogue/scripts/unix/recent-errors-in-the-journal.sh. This is an exported copy: edit the source, then run script-library/export.py.
journalctl -p err --since '24 hours ago' --no-pager | tail -60
