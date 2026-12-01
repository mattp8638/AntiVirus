# name: Validate real-time protection (EICAR test)
# description: Writes the harmless EICAR test file to the temp folder and checks that real-time protection (Fenrir or Microsoft Defender) removes it within 60 seconds. Exit code 0 means protection worked. Leaves nothing behind.
# category: Security
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
$ErrorActionPreference = 'SilentlyContinue'
$path = Join-Path $env:TEMP ('fenrir-eicar-test-' + [guid]::NewGuid().ToString('N') + '.com')
$a = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'
$b = '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
try { [IO.File]::WriteAllText($path, $a + $b, [Text.Encoding]::ASCII) } catch { "PASS: protection blocked creating the test file ($($_.Exception.Message))"; exit 0 }
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Seconds 1
  if (-not (Test-Path $path)) { "PASS: the EICAR test file was removed after $($i + 1) seconds"; exit 0 }
  try { $null = Get-Content $path -TotalCount 1 -ErrorAction Stop } catch { "PASS: the test file is blocked from being read"; Remove-Item $path -Force; exit 0 }
}
Remove-Item $path -Force
"FAIL: the EICAR test file was still present after 60 seconds. Check that real-time protection is on."
exit 1
