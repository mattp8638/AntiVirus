# name: Restart the print spooler and clear the queue
# description: Stops the spooler, deletes stuck print jobs and starts it again.
# category: Printers
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/restart-the-print-spooler-and-clear-the-queue.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Stop-Service Spooler -Force
Remove-Item "$env:windir\System32\spool\PRINTERS\*" -Force -ErrorAction SilentlyContinue
Start-Service Spooler
Get-Service Spooler | Format-List Name, Status
