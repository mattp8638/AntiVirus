# name: BitLocker status and field
# description: Encryption status of every drive, and records it in a bitlocker_on field if you created one.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/bitlocker-status-and-field.ps1. This is an exported copy: edit the source, then run script-library/export.py.
$vols = Get-BitLockerVolume -ErrorAction SilentlyContinue
$vols | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionPercentage, EncryptionMethod | Format-Table -AutoSize
$os = $vols | Where-Object { $_.VolumeType -eq 'OperatingSystem' }
"FENRIR-FIELD bitlocker_on=$([bool]($os -and $os.ProtectionStatus -eq 'On'))"
