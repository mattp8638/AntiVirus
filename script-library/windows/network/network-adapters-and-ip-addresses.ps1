# name: Network adapters and IP addresses
# description: Adapters, link speed, IP addresses, gateways and DNS servers.
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/network-adapters-and-ip-addresses.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name, InterfaceDescription, LinkSpeed, MacAddress | Format-Table -AutoSize
Get-NetIPConfiguration | Select-Object InterfaceAlias, @{n='IPv4';e={$_.IPv4Address.IPAddress}}, @{n='Gateway';e={$_.IPv4DefaultGateway.NextHop}}, @{n='DNS';e={$_.DNSServer.ServerAddresses -join ', '}} | Format-Table -AutoSize
