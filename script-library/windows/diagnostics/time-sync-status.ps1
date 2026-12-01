# name: Time sync status
# description: Windows Time source and last successful sync; resyncs now.
# category: Diagnostics
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/time-sync-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
w32tm /query /status | Out-String
w32tm /resync /force | Out-String
