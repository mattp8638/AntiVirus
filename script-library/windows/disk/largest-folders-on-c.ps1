# name: Largest folders on C:
# description: The 20 largest top-level folders under a path, to see what is filling a disk.
# category: Disk
# platforms: windows
# timeout: 1800
# param: Path | Folder | string | C:\ | optional
# source: catalogue/scripts/windows/largest-folders-on-c.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $Path) { $Path = 'C:\' }
$root = if ($Path) { $Path } else { 'C:\' }
Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
  $size = (Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
  [pscustomobject]@{ Folder = $_.FullName; SizeGB = [math]::Round($size/1GB, 2) }
} | Sort-Object SizeGB -Descending | Select-Object -First 20 | Format-Table -AutoSize
