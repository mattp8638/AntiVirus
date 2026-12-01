# name: Audit policy
# description: Which security events Windows records (sign-ins, account changes, process creation).
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/audit-policy.ps1. This is an exported copy: edit the source, then run script-library/export.py.
auditpol /get /category:* | Out-String
