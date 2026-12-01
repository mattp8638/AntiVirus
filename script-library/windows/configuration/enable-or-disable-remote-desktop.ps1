# name: Enable or disable Remote Desktop
# description: Turns RDP on (with Network Level Authentication) or off, and opens or closes the firewall rule.
# category: Configuration
# platforms: windows
# param: State | State | choice | Enable | required
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $State) { $State = 'Enable' }
$deny = if ($State -eq 'Enable') { 0 } else { 1 }
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value $deny
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
if ($State -eq 'Enable') { Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' } else { Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' }
"Remote Desktop: $State" 
