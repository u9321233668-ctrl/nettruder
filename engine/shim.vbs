' NetTruder engine shim (legacy).
' Spawns one hidden, short-lived PowerShell worker for a single request file.
' The HTA no longer calls this shim: ui\app.js launches powershell.exe directly,
' because a host with Windows Script Host disabled blocks wscript.exe but still
' allows powershell.exe. This file is kept for WSH-enabled hosts and the
' documented CLI path. It does exactly the same direct PowerShell call.
Option Explicit

Dim fso, sh, here, req, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

here = fso.GetParentFolderName(WScript.ScriptFullName)

If WScript.Arguments.Count < 1 Then
  WScript.Quit 2
End If

req = WScript.Arguments(0)

cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden" & _
      " -File """ & here & "\NetTruder.ps1"" -RequestFile """ & req & """"

sh.Run cmd, 0, False
WScript.Quit 0
