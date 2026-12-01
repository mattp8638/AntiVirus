# name: Devices with problems
# description: Hardware Device Manager reports as not working.
# category: Diagnostics
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/devices-with-problems.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-PnpDevice -PresentOnly | Where-Object Status -ne 'OK' | Select-Object Class, FriendlyName, Status, InstanceId | Format-Table -AutoSize | Out-String -Width 250
