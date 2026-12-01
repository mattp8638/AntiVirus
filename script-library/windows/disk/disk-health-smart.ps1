# name: Disk health (SMART)
# description: Physical disk health and wear reported by Windows storage.
# category: Disk
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/disk-health-smart.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, @{n='SizeGB';e={[math]::Round($_.Size/1GB)}} | Format-Table -AutoSize
Get-PhysicalDisk | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue | Select-Object DeviceId, Temperature, Wear, ReadErrorsTotal, WriteErrorsTotal | Format-Table -AutoSize
