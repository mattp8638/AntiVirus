# name: Driver versions
# description: Display, network and storage drivers with version and date.
# category: Inventory
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/driver-versions.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceClass -in 'DISPLAY','NET','SCSIADAPTER','HDC' } | Select-Object DeviceClass, DeviceName, DriverVersion, DriverDate | Sort-Object DeviceClass | Format-Table -AutoSize | Out-String -Width 250
