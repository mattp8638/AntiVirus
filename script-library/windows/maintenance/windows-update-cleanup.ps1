# name: Windows Update cleanup
# description: Removes superseded update files with DISM component cleanup (changes the system; can take a long time).
# category: Maintenance
# platforms: windows
# timeout: 3600
# source: catalogue/scripts/windows/windows-update-cleanup.ps1. This is an exported copy: edit the source, then run script-library/export.py.
dism.exe /Online /Cleanup-Image /StartComponentCleanup /Quiet
"DISM exit code: $LASTEXITCODE"
