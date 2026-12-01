# name: Start a service
# description: Starts a Windows service.
# category: Services
# platforms: windows
# timeout: 300
# param: ServiceName | Service name | string |  | required
# source: catalogue/scripts/windows/start-a-service.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $ServiceName) { $ServiceName = '' }
Start-Service -Name $ServiceName -ErrorAction Stop; Get-Service -Name $ServiceName | Format-List Name, Status
