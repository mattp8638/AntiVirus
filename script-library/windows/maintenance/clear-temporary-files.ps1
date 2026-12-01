# name: Clear temporary files
# description: Deletes files older than a set number of days from Windows and user temp folders.
# category: Maintenance
# platforms: windows
# param: OlderThanDays | Older than (days) | number | 2 | required
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $OlderThanDays) { $OlderThanDays = '2' }
$ErrorActionPreference = 'SilentlyContinue'
$cutoff = (Get-Date).AddDays(-[int]$OlderThanDays)
$paths = @("$env:windir\Temp") + (Get-ChildItem 'C:\Users' -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
$freed = 0
foreach ($p in $paths) {
  if (-not (Test-Path $p)) { continue }
  Get-ChildItem $p -Recurse -Force -File | Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object {
    $size = $_.Length; Remove-Item $_.FullName -Force; if ($?) { $freed += $size }
  }
}
"Freed {0:N1} MB" -f ($freed / 1MB)
