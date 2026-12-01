# name: Power plan and sleep settings
# description: Active power plan and sleep/hibernate timeouts.
# category: Diagnostics
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/power-plan-and-sleep-settings.ps1. This is an exported copy: edit the source, then run script-library/export.py.
powercfg /getactivescheme
powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE | Select-String 'Current AC|Current DC'
