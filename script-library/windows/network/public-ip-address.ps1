# name: Public IP address
# description: The device's public internet address as other sites see it.
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/public-ip-address.ps1. This is an exported copy: edit the source, then run script-library/export.py.
try { (Invoke-RestMethod -UseBasicParsing -Uri 'https://api.ipify.org?format=json' -TimeoutSec 10).ip } catch { "Could not reach the lookup service: $($_.Exception.Message)" }
