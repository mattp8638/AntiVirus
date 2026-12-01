# name: Secure Boot and TPM
# description: Whether Secure Boot is on and the TPM is present and ready.
# category: Security
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/secure-boot-and-tpm.ps1. This is an exported copy: edit the source, then run script-library/export.py.
try { "Secure Boot: $(Confirm-SecureBootUEFI)" } catch { 'Secure Boot: not supported or legacy BIOS' }
Get-Tpm | Format-List TpmPresent, TpmReady, TpmEnabled, ManufacturerVersion
