Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(WScript.ScriptFullName)
svcExe = shell.ExpandEnvironmentStrings("%ProgramFiles%") & "\ProxySwitch\proxyswitch-svc.exe"
If Not fso.FileExists(svcExe) Then svcExe = root & "\rust\dist\proxyswitch-svc.exe"

If fso.FileExists(svcExe) Then
    Set app = CreateObject("Shell.Application")
    app.ShellExecute svcExe, "off --notify", "", "runas", 0
Else
    MsgBox "ProxySwitch recovery files are missing.", vbExclamation, "ProxySwitch"
End If
