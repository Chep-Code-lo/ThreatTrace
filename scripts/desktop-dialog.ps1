# Automate only native controls belonging to the isolated ThreatTrace smoke-test process.
param(
    [Parameter(Mandatory = $true)][string]$DialogTitle,
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter(Mandatory = $true)][string]$ButtonText,
    [Parameter(Mandatory = $true)][int]$ThreatTraceProcessId
)
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class ThreatTraceDialogInterop {
    private delegate bool WindowVisitor(IntPtr handle, IntPtr state);
    [DllImport("user32.dll")] private static extern bool EnumWindows(WindowVisitor visit, IntPtr state);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, WindowVisitor visit, IntPtr state);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr handle, out uint processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr handle, StringBuilder text, int length);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr handle, StringBuilder text, int length);
    [DllImport("user32.dll")] private static extern IntPtr GetParent(IntPtr handle);
    [DllImport("user32.dll")] private static extern int GetDlgCtrlID(IntPtr handle);
    [DllImport("user32.dll")] private static extern IntPtr GetDlgItem(IntPtr handle, int id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessage(IntPtr handle, uint message, IntPtr parameter, string value);
    [DllImport("user32.dll", EntryPoint = "SendMessageW")] private static extern IntPtr SendCommand(IntPtr handle, uint message, IntPtr parameter, IntPtr value);
    private static string ClassName(IntPtr handle) { var text = new StringBuilder(256); GetClassName(handle, text, text.Capacity); return text.ToString(); }
    public static IntPtr FindDialog(int processId, string title) {
        IntPtr result = IntPtr.Zero;
        EnumWindows((handle, state) => {
            uint owner; GetWindowThreadProcessId(handle, out owner);
            if (owner != (uint)processId) return true;
            var text = new StringBuilder(512); GetWindowText(handle, text, text.Capacity);
            if (text.ToString() == title && ClassName(handle) == "#32770") { result = handle; return false; }
            return true;
        }, IntPtr.Zero);
        return result;
    }
    public static IntPtr FindFilename(IntPtr dialog) {
        IntPtr result = IntPtr.Zero;
        EnumChildWindows(dialog, (handle, state) => {
            if (ClassName(handle) != "Edit") return true;
            if (GetDlgCtrlID(handle) == 1001 && ClassName(GetParent(handle)) == "ComboBox") { result = handle; return false; }
            var parent = handle;
            for (int depth = 0; depth < 16 && parent != IntPtr.Zero && parent != dialog; depth++) {
                if (GetDlgCtrlID(parent) == 1148 || GetDlgCtrlID(parent) == 1152) { result = handle; return false; }
                parent = GetParent(parent);
            }
            return true;
        }, IntPtr.Zero);
        return result;
    }
    public static bool Choose(IntPtr dialog, IntPtr filename, string path) {
        IntPtr accept = GetDlgItem(dialog, 1);
        if (accept == IntPtr.Zero || ClassName(accept) != "Button") return false;
        if (SendMessage(filename, 0x000C, IntPtr.Zero, path) == IntPtr.Zero) return false;
        SendCommand(accept, 0x00F5, IntPtr.Zero, IntPtr.Zero);
        return true;
    }
    public static string Inspect(int processId) {
        var diagnostic = new StringBuilder();
        EnumWindows((handle, state) => {
            uint owner; GetWindowThreadProcessId(handle, out owner);
            if (owner != (uint)processId) return true;
            var text = new StringBuilder(512); GetWindowText(handle, text, text.Capacity);
            diagnostic.Append("Window=").Append(text).Append(" class=").Append(ClassName(handle)).Append("; ");
            if (ClassName(handle) == "#32770") {
                EnumChildWindows(handle, (child, ignored) => {
                    if (ClassName(child).IndexOf("Edit", StringComparison.OrdinalIgnoreCase) < 0) return true;
                    diagnostic.Append("inputClass=").Append(ClassName(child)).Append(" id=").Append(GetDlgCtrlID(child));
                    var parent = GetParent(child);
                    for (int depth = 0; depth < 4 && parent != IntPtr.Zero; depth++) { diagnostic.Append(" parent=").Append(ClassName(parent)).Append(":").Append(GetDlgCtrlID(parent)); parent = GetParent(parent); }
                    diagnostic.Append("; "); return diagnostic.Length < 2000;
                }, IntPtr.Zero);
            }
            return diagnostic.Length < 2000;
        }, IntPtr.Zero);
        return diagnostic.ToString();
    }
}
'@
$threattraceDeadline = [DateTime]::UtcNow.AddSeconds(20)
while ([DateTime]::UtcNow -lt $threattraceDeadline) {
    $threattraceDialog = [ThreatTraceDialogInterop]::FindDialog($ThreatTraceProcessId, $DialogTitle)
    if ($threattraceDialog -ne [IntPtr]::Zero) {
        $threattraceFilename = [ThreatTraceDialogInterop]::FindFilename($threattraceDialog)
        if ($threattraceFilename -ne [IntPtr]::Zero) {
            # The common dialog can reset its folder after the edit first appears.
            # Let initialization finish, then recheck ownership and the edit handle.
            Start-Sleep -Milliseconds 600
            if ([ThreatTraceDialogInterop]::FindDialog($ThreatTraceProcessId, $DialogTitle) -ne $threattraceDialog) { continue }
            if ([ThreatTraceDialogInterop]::FindFilename($threattraceDialog) -ne $threattraceFilename) { continue }
            if (-not [ThreatTraceDialogInterop]::Choose($threattraceDialog, $threattraceFilename, $FilePath)) { throw "Native '$ButtonText' control rejected the filename." }
            exit 0
        }
    }
    Start-Sleep -Milliseconds 100
}
throw "Native dialog '$DialogTitle' or its filename control was unavailable. $([ThreatTraceDialogInterop]::Inspect($ThreatTraceProcessId))"
