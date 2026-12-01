#!/bin/sh
# name: Gatekeeper and SIP status
# description: Whether Gatekeeper and System Integrity Protection are on.
# category: Security
# platforms: macos
# timeout: 300
# source: catalogue/scripts/unix/gatekeeper-and-sip-status.sh. This is an exported copy: edit the source, then run script-library/export.py.
spctl --status; csrutil status
