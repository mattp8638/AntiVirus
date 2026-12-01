# name: Flush DNS and renew IP
# description: Clears the DNS client cache and renews DHCP leases.
# category: Network
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
ipconfig /flushdns
ipconfig /renew | Out-Null
Get-NetIPConfiguration | Format-List InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer
