#!/bin/sh
# name: SSH server settings
# description: Whether SSH allows root login and password authentication.
# category: Security
# platforms: linux
# timeout: 300
# source: catalogue/scripts/unix/ssh-server-settings.sh. This is an exported copy: edit the source, then run script-library/export.py.
sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|port) ' || grep -hE '^(PermitRootLogin|PasswordAuthentication|Port)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
