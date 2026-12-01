# name: Cancel a scheduled restart
# description: Cancels a restart scheduled with shutdown /r.
# category: Maintenance
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/cancel-a-scheduled-restart.ps1. This is an exported copy: edit the source, then run script-library/export.py.
shutdown.exe /a; if ($LASTEXITCODE -eq 0) { 'Restart cancelled.' } else { 'No restart was scheduled.' }
