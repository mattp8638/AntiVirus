# name: Wi-Fi details
# description: The Wi-Fi network, signal strength and channel.
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/wi-fi-details.ps1. This is an exported copy: edit the source, then run script-library/export.py.
netsh wlan show interfaces | Out-String
