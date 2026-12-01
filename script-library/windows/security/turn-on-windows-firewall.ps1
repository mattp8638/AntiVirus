# name: Turn on Windows Firewall
# description: Enables Windows Firewall on all profiles (changes the system).
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/turn-on-windows-firewall.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
Get-NetFirewallProfile | Format-Table Name, Enabled
