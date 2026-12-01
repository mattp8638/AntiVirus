# name: Run Disk Cleanup (cleanmgr)
# description: Runs Windows Disk Cleanup silently with the common categories selected.
# category: Maintenance
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches'
foreach ($name in 'Temporary Files','Recycle Bin','Windows Error Reporting Files','Delivery Optimization Files','Thumbnail Cache','Update Cleanup') {
  if (Test-Path "$key\$name") { Set-ItemProperty "$key\$name" -Name StateFlags0099 -Value 2 -Type DWord }
}
Start-Process cleanmgr.exe -ArgumentList '/sagerun:99' -Wait
'Disk Cleanup finished'
