# name: List local administrators
# description: Members of the local Administrators group.
# category: Security
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize
