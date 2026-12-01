# name: Group Policy result
# description: Applied computer and user Group Policy objects (summary).
# category: Diagnostics
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/group-policy-result.ps1. This is an exported copy: edit the source, then run script-library/export.py.
gpresult /r /scope computer | Out-String
