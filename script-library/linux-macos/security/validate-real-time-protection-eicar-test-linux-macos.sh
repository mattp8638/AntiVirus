#!/bin/bash
# name: Validate real-time protection (EICAR test, Linux/macOS)
# description: Writes the harmless EICAR test file to /tmp and checks that real-time protection removes or blocks it within 60 seconds. Exit code 0 means protection worked. Leaves nothing behind.
# category: Security
# platforms: linux, macos
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
path="/tmp/fenrir-eicar-test-$$.com"
a='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'
b='-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
if ! printf '%s%s' "$a" "$b" > "$path" 2>/dev/null; then echo "PASS: protection blocked creating the test file"; exit 0; fi
for i in $(seq 1 60); do
  sleep 1
  if [ ! -e "$path" ]; then echo "PASS: the EICAR test file was removed after $i seconds"; exit 0; fi
  if ! head -c 1 "$path" >/dev/null 2>&1; then echo "PASS: the test file is blocked from being read"; rm -f "$path"; exit 0; fi
done
rm -f "$path"
echo "FAIL: the EICAR test file was still present after 60 seconds. Check that real-time protection is on."
exit 1
