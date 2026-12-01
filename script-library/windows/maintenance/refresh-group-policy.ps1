# name: Refresh Group Policy
# description: Applies Group Policy now (gpupdate /force).
# category: Maintenance
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/refresh-group-policy.ps1. This is an exported copy: edit the source, then run script-library/export.py.
gpupdate /force | Out-String
