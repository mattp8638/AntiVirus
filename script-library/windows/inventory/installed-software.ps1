# name: Installed software
# description: Programs from the uninstall registry keys.
# category: Inventory
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
$keys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName | Sort-Object DisplayName |
  Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Format-Table -AutoSize
