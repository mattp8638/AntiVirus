# Fenrir script library (exported copies)

Every script in Fenrir's script library, one file per script: 123 in all (90 PowerShell for Windows, 33 shell for Linux and macOS).

This folder is **not part of the product build**: the Docker image and the agents never read it. Fenrir loads its scripts from the sources below, which stay the source of truth. Change a script there, then regenerate this folder:

```bash
python3 script-library/export.py
```

- **Built-in scripts:** `cloud/fenrir_cloud/rmm_library.py`
- **Community catalogue scripts:** `catalogue/scripts/` (see `catalogue/README.md` for how to add one)

## Running a script on its own

Each file starts with `# key: value` header lines (name, description, category, platforms, timeout, parameters and the source file). Parameters are plain variables. Inside Fenrir they are set from the form when you run the script; here, a short block near the top uses each parameter's default unless you set the variable first:

```powershell
$OlderThanDays = 7; . .\windows\maintenance\clear-temporary-files.ps1
```

```bash
Days=7 sh linux-macos/maintenance/<script>.sh
```

Many scripts need administrator or root rights, as they have when Fenrir runs them on a device.

## Windows (PowerShell)

| Category | Script | File | Source |
| --- | --- | --- | --- |
| Applications | Clear Teams cache | [windows/applications/clear-teams-cache.ps1](windows/applications/clear-teams-cache.ps1) | Community catalogue |
| Applications | Office version and channel | [windows/applications/office-version-and-channel.ps1](windows/applications/office-version-and-channel.ps1) | Community catalogue |
| Applications | Outlook profile and OST sizes | [windows/applications/outlook-profile-and-ost-sizes.ps1](windows/applications/outlook-profile-and-ost-sizes.ps1) | Community catalogue |
| Applications | Update Microsoft 365 Apps | [windows/applications/update-microsoft-365-apps.ps1](windows/applications/update-microsoft-365-apps.ps1) | Community catalogue |
| Configuration | Enable or disable Remote Desktop | [windows/configuration/enable-or-disable-remote-desktop.ps1](windows/configuration/enable-or-disable-remote-desktop.ps1) | Built-in |
| Diagnostics | Battery report | [windows/diagnostics/battery-report.ps1](windows/diagnostics/battery-report.ps1) | Community catalogue |
| Diagnostics | Devices with problems | [windows/diagnostics/devices-with-problems.ps1](windows/diagnostics/devices-with-problems.ps1) | Community catalogue |
| Diagnostics | Domain trust check | [windows/diagnostics/domain-trust-check.ps1](windows/diagnostics/domain-trust-check.ps1) | Community catalogue |
| Diagnostics | Entra ID and Intune join status | [windows/diagnostics/entra-id-and-intune-join-status.ps1](windows/diagnostics/entra-id-and-intune-join-status.ps1) | Community catalogue |
| Diagnostics | Event log errors (last 24 hours) | [windows/diagnostics/event-log-errors-last-24-hours.ps1](windows/diagnostics/event-log-errors-last-24-hours.ps1) | Community catalogue |
| Diagnostics | Get uptime and pending reboot | [windows/diagnostics/get-uptime-and-pending-reboot.ps1](windows/diagnostics/get-uptime-and-pending-reboot.ps1) | Built-in |
| Diagnostics | Group Policy result | [windows/diagnostics/group-policy-result.ps1](windows/diagnostics/group-policy-result.ps1) | Community catalogue |
| Diagnostics | Power plan and sleep settings | [windows/diagnostics/power-plan-and-sleep-settings.ps1](windows/diagnostics/power-plan-and-sleep-settings.ps1) | Community catalogue |
| Diagnostics | Reboot history | [windows/diagnostics/reboot-history.ps1](windows/diagnostics/reboot-history.ps1) | Community catalogue |
| Diagnostics | Recent crashes and errors | [windows/diagnostics/recent-crashes-and-errors.ps1](windows/diagnostics/recent-crashes-and-errors.ps1) | Community catalogue |
| Diagnostics | Recent system errors | [windows/diagnostics/recent-system-errors.ps1](windows/diagnostics/recent-system-errors.ps1) | Built-in |
| Diagnostics | Time sync status | [windows/diagnostics/time-sync-status.ps1](windows/diagnostics/time-sync-status.ps1) | Community catalogue |
| Disk | Disk health (SMART) | [windows/disk/disk-health-smart.ps1](windows/disk/disk-health-smart.ps1) | Community catalogue |
| Disk | Largest folders on C: | [windows/disk/largest-folders-on-c.ps1](windows/disk/largest-folders-on-c.ps1) | Community catalogue |
| Disk | Shadow copies | [windows/disk/shadow-copies.ps1](windows/disk/shadow-copies.ps1) | Community catalogue |
| Inventory | Disk space report | [windows/inventory/disk-space-report.ps1](windows/inventory/disk-space-report.ps1) | Built-in |
| Inventory | Driver versions | [windows/inventory/driver-versions.ps1](windows/inventory/driver-versions.ps1) | Community catalogue |
| Inventory | Hyper-V and virtual machines | [windows/inventory/hyper-v-and-virtual-machines.ps1](windows/inventory/hyper-v-and-virtual-machines.ps1) | Community catalogue |
| Inventory | Installed programs with publishers | [windows/inventory/installed-programs-with-publishers.ps1](windows/inventory/installed-programs-with-publishers.ps1) | Community catalogue |
| Inventory | Installed software | [windows/inventory/installed-software.ps1](windows/inventory/installed-software.ps1) | Built-in |
| Inventory | System summary | [windows/inventory/system-summary.ps1](windows/inventory/system-summary.ps1) | Community catalogue |
| Inventory | Warranty and hardware fields | [windows/inventory/warranty-and-hardware-fields.ps1](windows/inventory/warranty-and-hardware-fields.ps1) | Community catalogue |
| Inventory | Windows 11 readiness | [windows/inventory/windows-11-readiness.ps1](windows/inventory/windows-11-readiness.ps1) | Community catalogue |
| Inventory | Windows activation status | [windows/inventory/windows-activation-status.ps1](windows/inventory/windows-activation-status.ps1) | Community catalogue |
| Inventory | Windows Server roles | [windows/inventory/windows-server-roles.ps1](windows/inventory/windows-server-roles.ps1) | Community catalogue |
| Maintenance | Cancel a scheduled restart | [windows/maintenance/cancel-a-scheduled-restart.ps1](windows/maintenance/cancel-a-scheduled-restart.ps1) | Community catalogue |
| Maintenance | Clear browser caches | [windows/maintenance/clear-browser-caches.ps1](windows/maintenance/clear-browser-caches.ps1) | Community catalogue |
| Maintenance | Clear temporary files | [windows/maintenance/clear-temporary-files.ps1](windows/maintenance/clear-temporary-files.ps1) | Built-in |
| Maintenance | DISM health restore | [windows/maintenance/dism-health-restore.ps1](windows/maintenance/dism-health-restore.ps1) | Community catalogue |
| Maintenance | Empty the Recycle Bin | [windows/maintenance/empty-the-recycle-bin.ps1](windows/maintenance/empty-the-recycle-bin.ps1) | Community catalogue |
| Maintenance | Refresh Group Policy | [windows/maintenance/refresh-group-policy.ps1](windows/maintenance/refresh-group-policy.ps1) | Community catalogue |
| Maintenance | Restart with a warning | [windows/maintenance/restart-with-a-warning.ps1](windows/maintenance/restart-with-a-warning.ps1) | Community catalogue |
| Maintenance | Restore point now | [windows/maintenance/restore-point-now.ps1](windows/maintenance/restore-point-now.ps1) | Community catalogue |
| Maintenance | Run Disk Cleanup (cleanmgr) | [windows/maintenance/run-disk-cleanup-cleanmgr.ps1](windows/maintenance/run-disk-cleanup-cleanmgr.ps1) | Built-in |
| Maintenance | System file check | [windows/maintenance/system-file-check.ps1](windows/maintenance/system-file-check.ps1) | Community catalogue |
| Maintenance | Windows Update cleanup | [windows/maintenance/windows-update-cleanup.ps1](windows/maintenance/windows-update-cleanup.ps1) | Community catalogue |
| Network | Flush DNS and renew IP | [windows/network/flush-dns-and-renew-ip.ps1](windows/network/flush-dns-and-renew-ip.ps1) | Built-in |
| Network | Listening ports | [windows/network/listening-ports.ps1](windows/network/listening-ports.ps1) | Community catalogue |
| Network | Mapped drives | [windows/network/mapped-drives.ps1](windows/network/mapped-drives.ps1) | Community catalogue |
| Network | Network adapters and IP addresses | [windows/network/network-adapters-and-ip-addresses.ps1](windows/network/network-adapters-and-ip-addresses.ps1) | Community catalogue |
| Network | Public IP address | [windows/network/public-ip-address.ps1](windows/network/public-ip-address.ps1) | Community catalogue |
| Network | Reset network stack | [windows/network/reset-network-stack.ps1](windows/network/reset-network-stack.ps1) | Community catalogue |
| Network | Saved Wi-Fi networks | [windows/network/saved-wi-fi-networks.ps1](windows/network/saved-wi-fi-networks.ps1) | Community catalogue |
| Network | Shares on this computer | [windows/network/shares-on-this-computer.ps1](windows/network/shares-on-this-computer.ps1) | Community catalogue |
| Network | Test connection to a host | [windows/network/test-connection-to-a-host.ps1](windows/network/test-connection-to-a-host.ps1) | Community catalogue |
| Network | Wi-Fi details | [windows/network/wi-fi-details.ps1](windows/network/wi-fi-details.ps1) | Community catalogue |
| Patching | Reset Windows Update components | [windows/patching/reset-windows-update-components.ps1](windows/patching/reset-windows-update-components.ps1) | Built-in |
| Performance | Startup programs | [windows/performance/startup-programs.ps1](windows/performance/startup-programs.ps1) | Community catalogue |
| Performance | Top processes by CPU and memory | [windows/performance/top-processes-by-cpu-and-memory.ps1](windows/performance/top-processes-by-cpu-and-memory.ps1) | Community catalogue |
| Printers | Installed printers | [windows/printers/installed-printers.ps1](windows/printers/installed-printers.ps1) | Community catalogue |
| Printers | Restart the print spooler and clear the queue | [windows/printers/restart-the-print-spooler-and-clear-the-queue.ps1](windows/printers/restart-the-print-spooler-and-clear-the-queue.ps1) | Community catalogue |
| Security | Audit policy | [windows/security/audit-policy.ps1](windows/security/audit-policy.ps1) | Community catalogue |
| Security | BitLocker status | [windows/security/bitlocker-status.ps1](windows/security/bitlocker-status.ps1) | Built-in |
| Security | BitLocker status and field | [windows/security/bitlocker-status-and-field.ps1](windows/security/bitlocker-status-and-field.ps1) | Community catalogue |
| Security | Browser extensions (Chrome and Edge) | [windows/security/browser-extensions-chrome-and-edge.ps1](windows/security/browser-extensions-chrome-and-edge.ps1) | Community catalogue |
| Security | Defender exclusions | [windows/security/defender-exclusions.ps1](windows/security/defender-exclusions.ps1) | Community catalogue |
| Security | Defender quick scan | [windows/security/defender-quick-scan.ps1](windows/security/defender-quick-scan.ps1) | Community catalogue |
| Security | Disable SMBv1 | [windows/security/disable-smbv1.ps1](windows/security/disable-smbv1.ps1) | Community catalogue |
| Security | Failed sign-ins | [windows/security/failed-sign-ins.ps1](windows/security/failed-sign-ins.ps1) | Community catalogue |
| Security | Firewall status | [windows/security/firewall-status.ps1](windows/security/firewall-status.ps1) | Community catalogue |
| Security | List local administrators | [windows/security/list-local-administrators.ps1](windows/security/list-local-administrators.ps1) | Built-in |
| Security | Local administrators | [windows/security/local-administrators.ps1](windows/security/local-administrators.ps1) | Community catalogue |
| Security | Microsoft Defender status | [windows/security/microsoft-defender-status.ps1](windows/security/microsoft-defender-status.ps1) | Community catalogue |
| Security | RDP status | [windows/security/rdp-status.ps1](windows/security/rdp-status.ps1) | Community catalogue |
| Security | Recent sign-ins | [windows/security/recent-sign-ins.ps1](windows/security/recent-sign-ins.ps1) | Community catalogue |
| Security | Remote access tools present | [windows/security/remote-access-tools-present.ps1](windows/security/remote-access-tools-present.ps1) | Community catalogue |
| Security | Scheduled tasks not from Microsoft | [windows/security/scheduled-tasks-not-from-microsoft.ps1](windows/security/scheduled-tasks-not-from-microsoft.ps1) | Community catalogue |
| Security | Secure Boot and TPM | [windows/security/secure-boot-and-tpm.ps1](windows/security/secure-boot-and-tpm.ps1) | Community catalogue |
| Security | SMBv1 status | [windows/security/smbv1-status.ps1](windows/security/smbv1-status.ps1) | Community catalogue |
| Security | Turn on Windows Firewall | [windows/security/turn-on-windows-firewall.ps1](windows/security/turn-on-windows-firewall.ps1) | Community catalogue |
| Security | Update Defender signatures | [windows/security/update-defender-signatures.ps1](windows/security/update-defender-signatures.ps1) | Community catalogue |
| Security | USB storage history | [windows/security/usb-storage-history.ps1](windows/security/usb-storage-history.ps1) | Community catalogue |
| Security | Validate real-time protection (EICAR test) | [windows/security/validate-real-time-protection-eicar-test.ps1](windows/security/validate-real-time-protection-eicar-test.ps1) | Built-in |
| Services | Restart a service | [windows/services/restart-a-service.ps1](windows/services/restart-a-service.ps1) | Built-in |
| Services | Services set to start automatically but stopped | [windows/services/services-set-to-start-automatically-but-stopped.ps1](windows/services/services-set-to-start-automatically-but-stopped.ps1) | Community catalogue |
| Services | Start a service | [windows/services/start-a-service.ps1](windows/services/start-a-service.ps1) | Community catalogue |
| Services | Stop a service | [windows/services/stop-a-service.ps1](windows/services/stop-a-service.ps1) | Community catalogue |
| Updates | Last Windows updates installed | [windows/updates/last-windows-updates-installed.ps1](windows/updates/last-windows-updates-installed.ps1) | Community catalogue |
| Updates | Pending reboot check | [windows/updates/pending-reboot-check.ps1](windows/updates/pending-reboot-check.ps1) | Community catalogue |
| Updates | Windows Update settings | [windows/updates/windows-update-settings.ps1](windows/updates/windows-update-settings.ps1) | Community catalogue |
| Users | Local user accounts | [windows/users/local-user-accounts.ps1](windows/users/local-user-accounts.ps1) | Community catalogue |
| Users | Lock the workstation | [windows/users/lock-the-workstation.ps1](windows/users/lock-the-workstation.ps1) | Community catalogue |
| Users | Message the signed-in user | [windows/users/message-the-signed-in-user.ps1](windows/users/message-the-signed-in-user.ps1) | Community catalogue |
| Users | Who is signed in | [windows/users/who-is-signed-in.ps1](windows/users/who-is-signed-in.ps1) | Community catalogue |
| Windows / Patching and updates / Action | Dell Command Update - install updates | [windows/patching-and-updates/action/dell-command-update-install-updates.ps1](windows/patching-and-updates/action/dell-command-update-install-updates.ps1) | Community catalogue |

## Linux and macOS (shell)

| Category | Script | File | Source |
| --- | --- | --- | --- |
| Diagnostics | Battery health (macOS) | [linux-macos/diagnostics/battery-health-macos.sh](linux-macos/diagnostics/battery-health-macos.sh) | Community catalogue |
| Diagnostics | Recent errors in the journal | [linux-macos/diagnostics/recent-errors-in-the-journal.sh](linux-macos/diagnostics/recent-errors-in-the-journal.sh) | Community catalogue |
| Diagnostics | Recent system errors | [linux-macos/diagnostics/recent-system-errors.sh](linux-macos/diagnostics/recent-system-errors.sh) | Built-in |
| Diagnostics | Time sync (Linux) | [linux-macos/diagnostics/time-sync-linux.sh](linux-macos/diagnostics/time-sync-linux.sh) | Community catalogue |
| Diagnostics | Top processes | [linux-macos/diagnostics/top-processes.sh](linux-macos/diagnostics/top-processes.sh) | Built-in |
| Disk | Disk space (Linux/macOS) | [linux-macos/disk/disk-space-linux-macos.sh](linux-macos/disk/disk-space-linux-macos.sh) | Community catalogue |
| Disk | Largest directories | [linux-macos/disk/largest-directories.sh](linux-macos/disk/largest-directories.sh) | Community catalogue |
| Inventory | Disk space report | [linux-macos/inventory/disk-space-report.sh](linux-macos/inventory/disk-space-report.sh) | Built-in |
| Inventory | Docker containers | [linux-macos/inventory/docker-containers.sh](linux-macos/inventory/docker-containers.sh) | Community catalogue |
| Inventory | Installed applications (macOS) | [linux-macos/inventory/installed-applications-macos.sh](linux-macos/inventory/installed-applications-macos.sh) | Community catalogue |
| Inventory | System summary (Linux/macOS) | [linux-macos/inventory/system-summary-linux-macos.sh](linux-macos/inventory/system-summary-linux-macos.sh) | Community catalogue |
| Maintenance | Clean package cache | [linux-macos/maintenance/clean-package-cache.sh](linux-macos/maintenance/clean-package-cache.sh) | Built-in |
| Maintenance | Clean package caches (Linux) | [linux-macos/maintenance/clean-package-caches-linux.sh](linux-macos/maintenance/clean-package-caches-linux.sh) | Community catalogue |
| Network | Flush DNS cache (macOS) | [linux-macos/network/flush-dns-cache-macos.sh](linux-macos/network/flush-dns-cache-macos.sh) | Community catalogue |
| Network | Listening ports (Linux/macOS) | [linux-macos/network/listening-ports-linux-macos.sh](linux-macos/network/listening-ports-linux-macos.sh) | Community catalogue |
| Network | Network configuration (Linux/macOS) | [linux-macos/network/network-configuration-linux-macos.sh](linux-macos/network/network-configuration-linux-macos.sh) | Community catalogue |
| Network | Test connection to a host (Linux/macOS) | [linux-macos/network/test-connection-to-a-host-linux-macos.sh](linux-macos/network/test-connection-to-a-host-linux-macos.sh) | Community catalogue |
| Performance | Top processes (Linux/macOS) | [linux-macos/performance/top-processes-linux-macos.sh](linux-macos/performance/top-processes-linux-macos.sh) | Community catalogue |
| Security | FileVault status | [linux-macos/security/filevault-status.sh](linux-macos/security/filevault-status.sh) | Community catalogue |
| Security | Firewall status (Linux) | [linux-macos/security/firewall-status-linux.sh](linux-macos/security/firewall-status-linux.sh) | Community catalogue |
| Security | Gatekeeper and SIP status | [linux-macos/security/gatekeeper-and-sip-status.sh](linux-macos/security/gatekeeper-and-sip-status.sh) | Community catalogue |
| Security | Login items (macOS) | [linux-macos/security/login-items-macos.sh](linux-macos/security/login-items-macos.sh) | Community catalogue |
| Security | macOS firewall status | [linux-macos/security/macos-firewall-status.sh](linux-macos/security/macos-firewall-status.sh) | Community catalogue |
| Security | Recent logins (Linux/macOS) | [linux-macos/security/recent-logins-linux-macos.sh](linux-macos/security/recent-logins-linux-macos.sh) | Community catalogue |
| Security | SSH server settings | [linux-macos/security/ssh-server-settings.sh](linux-macos/security/ssh-server-settings.sh) | Community catalogue |
| Security | Users with sudo or admin rights | [linux-macos/security/users-with-sudo-or-admin-rights.sh](linux-macos/security/users-with-sudo-or-admin-rights.sh) | Community catalogue |
| Security | Validate real-time protection (EICAR test, Linux/macOS) | [linux-macos/security/validate-real-time-protection-eicar-test-linux-macos.sh](linux-macos/security/validate-real-time-protection-eicar-test-linux-macos.sh) | Built-in |
| Services | Failed systemd services | [linux-macos/services/failed-systemd-services.sh](linux-macos/services/failed-systemd-services.sh) | Community catalogue |
| Services | Restart a service | [linux-macos/services/restart-a-service.sh](linux-macos/services/restart-a-service.sh) | Built-in |
| Services | Restart a systemd service | [linux-macos/services/restart-a-systemd-service.sh](linux-macos/services/restart-a-systemd-service.sh) | Community catalogue |
| Updates | macOS updates available | [linux-macos/updates/macos-updates-available.sh](linux-macos/updates/macos-updates-available.sh) | Community catalogue |
| Updates | Pending package updates (Linux) | [linux-macos/updates/pending-package-updates-linux.sh](linux-macos/updates/pending-package-updates-linux.sh) | Community catalogue |
| Updates | Restart required? (Linux) | [linux-macos/updates/restart-required-linux.sh](linux-macos/updates/restart-required-linux.sh) | Community catalogue |
