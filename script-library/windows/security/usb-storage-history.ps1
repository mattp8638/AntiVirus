# name: USB storage history
# description: USB storage devices that have been connected to this computer.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/usb-storage-history.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*' -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty $_.PSPath).FriendlyName } | Sort-Object -Unique
