# name: Shares on this computer
# description: Folders this computer shares, with their permissions.
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/shares-on-this-computer.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object { $_ | Select-Object Name, Path, Description; Get-SmbShareAccess -Name $_.Name | Format-Table AccountName, AccessRight -AutoSize }
