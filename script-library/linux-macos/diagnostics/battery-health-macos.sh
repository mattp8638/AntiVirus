#!/bin/sh
# name: Battery health (macOS)
# description: Battery condition and cycle count.
# category: Diagnostics
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/battery-health-macos.sh. This is an exported copy: edit the source, then run script-library/export.py.
system_profiler SPPowerDataType | grep -E 'Cycle Count|Condition|Maximum Capacity'
