# name: Hyper-V and virtual machines
# description: Virtual machines on this host and their state (Hyper-V hosts only).
# category: Inventory
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/hyper-v-and-virtual-machines.ps1. This is an exported copy: edit the source, then run script-library/export.py.
if (Get-Command Get-VM -ErrorAction SilentlyContinue) { Get-VM | Select-Object Name, State, CPUUsage, @{n='MemoryGB';e={[math]::Round($_.MemoryAssigned/1GB,1)}}, Uptime | Format-Table -AutoSize } else { 'Hyper-V is not installed.' }
