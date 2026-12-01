# name: Domain trust check
# description: Whether this computer's secure channel with the domain works.
# category: Diagnostics
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/domain-trust-check.ps1. This is an exported copy: edit the source, then run script-library/export.py.
try { "Secure channel OK: $(Test-ComputerSecureChannel)" } catch { "Not domain joined or check failed: $($_.Exception.Message)" }
