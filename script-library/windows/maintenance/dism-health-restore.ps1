# name: DISM health restore
# description: Checks and repairs the Windows component store (changes the system).
# category: Maintenance
# platforms: windows
# timeout: 3600
# source: catalogue/scripts/windows/dism-health-restore.ps1. This is an exported copy: edit the source, then run script-library/export.py.
dism.exe /Online /Cleanup-Image /RestoreHealth
"DISM exit code: $LASTEXITCODE"
