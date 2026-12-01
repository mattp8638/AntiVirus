# name: Defender quick scan
# description: Runs a Microsoft Defender quick scan and shows what it found.
# category: Security
# platforms: windows
# timeout: 3600
# source: catalogue/scripts/windows/defender-quick-scan.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Start-MpScan -ScanType QuickScan
Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddHours(-2) } | Format-List
