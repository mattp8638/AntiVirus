# name: BitLocker status
# description: Encryption status and protectors for every volume.
# category: Security
# platforms: windows
# source: cloud/fenrir_cloud/rmm_library.py (built-in script). This is an exported copy: edit the source, then run script-library/export.py.
Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, EncryptionPercentage, ProtectionStatus, @{n='Protectors';e={($_.KeyProtector.KeyProtectorType) -join ', '}} | Format-Table -AutoSize
