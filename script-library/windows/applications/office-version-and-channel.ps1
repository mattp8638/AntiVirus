# name: Office version and channel
# description: Microsoft 365 Apps version, update channel and last update.
# category: Applications
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/office-version-and-channel.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue | Format-List VersionToReport, CDNBaseUrl, UpdateChannel, Platform, ProductReleaseIds
