# name: Who is signed in
# description: Users signed in to this device right now (console and remote).
# category: Users
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/who-is-signed-in.ps1. This is an exported copy: edit the source, then run script-library/export.py.
quser 2>&1 | Out-String
