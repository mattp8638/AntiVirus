# name: Shadow copies
# description: Volume Shadow Copies (restore points for files) present on this device.
# category: Disk
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/shadow-copies.ps1. This is an exported copy: edit the source, then run script-library/export.py.
vssadmin list shadows | Select-String 'Shadow Copy Volume|Creation Time|Original Volume' | ForEach-Object { $_.Line.Trim() }
