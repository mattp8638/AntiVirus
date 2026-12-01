#!/bin/bash
# name: Top processes
# description: Processes using the most CPU and memory.
# category: Diagnostics
# platforms: linux, macos
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
echo '== CPU =='
ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu | head -n 11
echo
echo '== Memory =='
ps -eo pid,user,pcpu,pmem,comm --sort=-pmem | head -n 11
