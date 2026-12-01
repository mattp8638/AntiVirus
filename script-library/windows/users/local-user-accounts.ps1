# name: Local user accounts
# description: Local accounts, whether enabled, and when they last signed in.
# category: Users
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/local-user-accounts.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordExpires, Description | Format-Table -AutoSize
