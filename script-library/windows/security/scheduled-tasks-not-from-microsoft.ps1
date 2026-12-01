# name: Scheduled tasks not from Microsoft
# description: Scheduled tasks outside the Microsoft folder: a common place for persistence.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/scheduled-tasks-not-from-microsoft.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | Select-Object TaskPath, TaskName, State, @{n='Action';e={($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '}} | Format-Table -AutoSize | Out-String -Width 300
