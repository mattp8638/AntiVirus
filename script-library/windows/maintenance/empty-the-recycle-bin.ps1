# name: Empty the Recycle Bin
# description: Empties the Recycle Bin on every drive (changes files).
# category: Maintenance
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/empty-the-recycle-bin.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Clear-RecycleBin -Force -ErrorAction SilentlyContinue
'Recycle Bin emptied.'
