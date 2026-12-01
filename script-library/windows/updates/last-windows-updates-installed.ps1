# name: Last Windows updates installed
# description: The 25 most recent updates (hotfixes) and when they were installed.
# category: Updates
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/last-windows-updates-installed.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-HotFix | Sort-Object { $_.InstalledOn -as [datetime] } -Descending | Select-Object -First 25 HotFixID, Description, InstalledOn | Format-Table -AutoSize
