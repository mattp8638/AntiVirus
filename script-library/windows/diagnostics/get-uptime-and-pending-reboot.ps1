# name: Get uptime and pending reboot
# description: Last boot time and whether a restart is pending.
# category: Diagnostics
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
$os = Get-CimInstance Win32_OperatingSystem
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
[pscustomobject]@{LastBoot=$os.LastBootUpTime; UptimeDays=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalDays,1); RebootPending=$pending} | Format-List
