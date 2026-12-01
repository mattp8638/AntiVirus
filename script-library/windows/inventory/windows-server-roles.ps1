# name: Windows Server roles
# description: Installed Windows Server roles and features (servers only).
# category: Inventory
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/windows-server-roles.ps1. This is an exported copy: edit the source, then run script-library/export.py.
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { Get-WindowsFeature | Where-Object Installed | Select-Object Name, DisplayName | Format-Table -AutoSize } else { 'Not a Windows Server.' }
