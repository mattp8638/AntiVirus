# name: Defender exclusions
# description: Folders, files, processes and extensions excluded from Microsoft Defender: attackers add these.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/defender-exclusions.ps1. This is an exported copy: edit the source, then run script-library/export.py.
$p = Get-MpPreference
'Paths:'; $p.ExclusionPath; ''; 'Processes:'; $p.ExclusionProcess; ''; 'Extensions:'; $p.ExclusionExtension
