# name: Startup programs
# description: Programs that start automatically with Windows.
# category: Performance
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/startup-programs.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User | Format-Table -AutoSize | Out-String -Width 250
