# name: Windows activation status
# description: Whether Windows is activated and the licence channel.
# category: Inventory
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/windows-activation-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND Name LIKE 'Windows%'" | Select-Object Name, LicenseStatus, @{n='Channel';e={$_.ProductKeyChannel}} | Format-List
