# name: RDP status
# description: Whether Remote Desktop is enabled, Network Level Authentication is required, and who may connect.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/rdp-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$nla = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
"RDP enabled: $($ts.fDenyTSConnections -eq 0)   NLA required: $($nla.UserAuthentication -eq 1)   Port: $($nla.PortNumber)"
Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction SilentlyContinue | Select-Object Name | Format-Table -AutoSize
