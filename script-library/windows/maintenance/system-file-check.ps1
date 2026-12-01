# name: System file check
# description: Runs SFC to find and repair damaged Windows files.
# category: Maintenance
# platforms: windows
# timeout: 3600
# source: catalogue/scripts/windows/system-file-check.ps1. This is an exported copy: edit the source, then run script-library/export.py.
sfc.exe /scannow | Select-String -Pattern 'Windows Resource Protection' | ForEach-Object { $_.Line }
"SFC exit code: $LASTEXITCODE"
