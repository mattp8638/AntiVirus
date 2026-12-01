# name: Listening ports
# description: Programs listening for network connections, with their ports.
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/listening-ports.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} | Sort-Object LocalPort | Format-Table -AutoSize
