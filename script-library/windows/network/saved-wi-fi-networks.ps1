# name: Saved Wi-Fi networks
# description: Wi-Fi networks this device remembers (names only, no passwords).
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/saved-wi-fi-networks.ps1. This is an exported copy: edit the source, then run script-library/export.py.
netsh wlan show profiles | Select-String 'All User Profile' | ForEach-Object { ($_ -split ':', 2)[1].Trim() }
