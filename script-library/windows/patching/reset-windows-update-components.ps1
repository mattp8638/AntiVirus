# name: Reset Windows Update components
# description: Stops update services, renames SoftwareDistribution and catroot2, and restarts them. Fixes most stuck updates.
# category: Patching
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
$services = 'wuauserv','bits','cryptsvc','msiserver'
Stop-Service $services -Force -ErrorAction SilentlyContinue
$stamp = Get-Date -Format yyyyMMddHHmmss
Rename-Item "$env:windir\SoftwareDistribution" "SoftwareDistribution.$stamp" -ErrorAction SilentlyContinue
Rename-Item "$env:windir\System32\catroot2" "catroot2.$stamp" -ErrorAction SilentlyContinue
Start-Service $services -ErrorAction SilentlyContinue
'Windows Update components reset'
