# name: Microsoft Defender status
# description: Defender's protection state, signature age and recent detections.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/microsoft-defender-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-MpComputerStatus | Format-List AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, QuickScanAge, FullScanAge
Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 10 InitialDetectionTime, ThreatID, Resources | Format-List
