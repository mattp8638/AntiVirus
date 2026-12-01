# name: Reset network stack
# description: Resets Winsock and TCP/IP and flushes DNS. A restart is needed afterwards (changes the system).
# category: Network
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/reset-network-stack.ps1. This is an exported copy: edit the source, then run script-library/export.py.
netsh winsock reset; netsh int ip reset; ipconfig /flushdns
'Network stack reset: restart the device to finish.'
