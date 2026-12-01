# name: Services set to start automatically but stopped
# description: Automatic services that are not running.
# category: Services
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/services-set-to-start-automatically-but-stopped.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Select-Object Name, DisplayName, State, ExitCode | Format-Table -AutoSize
