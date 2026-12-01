# name: Lock the workstation
# description: Locks every signed-in session (the user can unlock with their password).
# category: Users
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/lock-the-workstation.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-Process -IncludeUserName explorer -ErrorAction SilentlyContinue | ForEach-Object { tsdiscon.exe $_.SessionId 2>$null }
'Sessions locked.'
