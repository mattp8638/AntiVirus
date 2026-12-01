# name: Local administrators
# description: Members of the local Administrators group.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/local-administrators.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize
