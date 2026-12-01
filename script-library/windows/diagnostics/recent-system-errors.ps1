# name: Recent system errors
# description: Errors and critical events from the System and Application logs.
# category: Diagnostics
# platforms: windows
# param: Hours | Look back (hours) | number | 24 | required
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $Hours) { $Hours = '24' }
$since = (Get-Date).AddHours(-[int]$Hours)
Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2; StartTime=$since} -MaxEvents 100 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, LogName, ProviderName, Id, @{n='Message';e={($_.Message -split "`n")[0]}} | Format-Table -Wrap
