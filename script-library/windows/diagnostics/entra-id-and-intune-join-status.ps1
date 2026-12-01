# name: Entra ID and Intune join status
# description: Whether the device is Entra (Azure AD) joined, hybrid joined or registered, and enrolled in Intune.
# category: Diagnostics
# platforms: windows
# timeout: 300
# source: catalogue/scripts/windows/entra-id-and-intune-join-status.ps1. This is an exported copy: edit the source, then run script-library/export.py.
dsregcmd /status | Select-String -Pattern 'AzureAdJoined|DomainJoined|WorkplaceJoined|TenantName|DeviceId|MdmUrl' | ForEach-Object { $_.Line.Trim() }
