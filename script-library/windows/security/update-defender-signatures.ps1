# name: Update Defender signatures
# description: Downloads the latest Microsoft Defender signatures.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/update-defender-signatures.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Update-MpSignature -ErrorAction Stop
Get-MpComputerStatus | Format-List AntivirusSignatureVersion, AntivirusSignatureLastUpdated
