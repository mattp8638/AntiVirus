# name: Installed printers
# description: Printers, their drivers and ports.
# category: Printers
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/installed-printers.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-Printer | Select-Object Name, DriverName, PortName, Shared, Default | Format-Table -AutoSize | Out-String -Width 250
