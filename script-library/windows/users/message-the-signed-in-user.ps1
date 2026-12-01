# name: Message the signed-in user
# description: Shows a message box to every signed-in user.
# category: Users
# platforms: windows
# timeout: 300
# param: Message | Message | string | Please save your work: IT maintenance will start shortly. | required
# source: catalogue/scripts/windows/message-the-signed-in-user.ps1. This is an exported copy: edit the source, then run script-library/export.py.
# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself).
if ($null -eq $Message) { $Message = 'Please save your work: IT maintenance will start shortly.' }
msg.exe * /TIME:300 $Message
'Message sent.'
