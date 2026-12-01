# name: Clear Teams cache
# description: Deletes the new Teams client's cache for every user. Teams must be closed.
# category: Applications
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/clear-teams-cache.ps1. This is an exported copy: edit the source, then run script-library/export.py.
Get-Process ms-teams -ErrorAction SilentlyContinue | Stop-Process -Force
Get-ChildItem 'C:\Users\*\AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams' -ErrorAction SilentlyContinue | ForEach-Object { Remove-Item "$($_.FullName)\*" -Recurse -Force -ErrorAction SilentlyContinue; "Cleared $($_.FullName)" }
