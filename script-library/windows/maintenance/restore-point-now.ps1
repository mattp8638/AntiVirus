# name: Restore point now
# description: Creates a System Restore point before making changes.
# category: Maintenance
# platforms: windows
# timeout: 300
# param: Description | Description | string | Before changes (Fenrir) | required
# source: catalogue/scripts/windows/restore-point-now.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $Description) { $Description = 'Before changes (Fenrir)' }
Enable-ComputerRestore -Drive 'C:\' -ErrorAction SilentlyContinue
Checkpoint-Computer -Description $Description -RestorePointType MODIFY_SETTINGS
Get-ComputerRestorePoint | Select-Object -Last 3 | Format-Table SequenceNumber, CreationTime, Description
