# name: Restart a service
# description: Restarts a Windows service and reports its status.
# category: Services
# platforms: windows
# param: ServiceName | Service name | string | Spooler | required
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $ServiceName) { $ServiceName = 'Spooler' }
Restart-Service -Name $ServiceName -Force -ErrorAction Stop
Start-Sleep -Seconds 2
Get-Service -Name $ServiceName | Format-List Name, DisplayName, Status, StartType
