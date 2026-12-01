# name: Firewall status
# description: Windows Firewall state for each profile.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/firewall-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogFileName | Format-Table -AutoSize
