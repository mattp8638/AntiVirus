#!/bin/sh
# name: FileVault status
# description: Whether FileVault disk encryption is on, recorded in a filevault_on field if you created one.
# category: Security
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/filevault-status.sh. This is an exported copy: edit the source, then run script-library/export.py.
status="$(fdesetup status)"; echo "$status"
case "$status" in *"is On"*) echo "FENRIR-FIELD filevault_on=true" ;; *) echo "FENRIR-FIELD filevault_on=false" ;; esac
