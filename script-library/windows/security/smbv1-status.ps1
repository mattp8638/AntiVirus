# name: SMBv1 status
# description: Whether the outdated SMBv1 protocol is enabled.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/smbv1-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-SmbServerConfiguration | Format-List EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue | Format-List FeatureName, State
