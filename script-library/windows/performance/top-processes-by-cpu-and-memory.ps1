# name: Top processes by CPU and memory
# description: The ten busiest processes by CPU time and by memory.
# category: Performance
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/top-processes-by-cpu-and-memory.ps1. This is an exported copy: edit the source, then run script-library/export.py.
'--- CPU ---'; Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, CPU, @{n='MemMB';e={[math]::Round($_.WorkingSet64/1MB)}} | Format-Table -AutoSize
'--- Memory ---'; Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 Name, Id, @{n='MemMB';e={[math]::Round($_.WorkingSet64/1MB)}} | Format-Table -AutoSize
