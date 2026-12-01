# name: Test connection to a host
# description: Ping, DNS lookup and a TCP port test to a host.
# category: Network
# platforms: windows
# timeout: 300
# param: Target | Host | string | microsoft.com | required
# param: Port | TCP port | number | 443 | required
# source: catalogue/scripts/windows/test-connection-to-a-host.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $Target) { $Target = 'microsoft.com' }
if ($null -eq $Port) { $Port = '443' }
Resolve-DnsName -Name $Target -ErrorAction SilentlyContinue | Select-Object Name, Type, IPAddress | Format-Table -AutoSize
Test-NetConnection -ComputerName $Target -Port ([int]$Port) | Format-List ComputerName, RemoteAddress, PingSucceeded, TcpTestSucceeded
