# name: Stop a service
# description: Stops a Windows service (changes the system).
# category: Services
# platforms: windows
# timeout: 300
# param: ServiceName | Service name | string |  | required
# source: catalogue/scripts/windows/stop-a-service.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $ServiceName) { $ServiceName = '' }
Stop-Service -Name $ServiceName -Force -ErrorAction Stop; Get-Service -Name $ServiceName | Format-List Name, Status
