# name: Restart with a warning
# description: Warns signed-in users and restarts after a delay (minutes).
# category: Maintenance
# platforms: windows
# timeout: 300
# param: Minutes | Minutes before restart | number | 10 | required
# source: catalogue/scripts/windows/restart-with-a-warning.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $Minutes) { $Minutes = '10' }
shutdown.exe /r /t ([int]$Minutes * 60) /c "Your IT team will restart this computer in $Minutes minutes. Please save your work." /d p:4:1
"Restart scheduled in $Minutes minutes."
