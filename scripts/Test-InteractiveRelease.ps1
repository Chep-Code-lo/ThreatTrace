# Read-only app observer for a disposable, offline, standard-user VM.
# The operator controls the installer, app, dialogs and display settings. No CDP.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('msi','nsis')] [string] $Package,
    [Parameter(Mandatory)] [ValidateSet('Clean','Installed','Display','DisplayMatrix','Populated','Changed',
        'Restored','Restarted','Uninstalled','Reinstalled','Reopened','Prior','Upgraded')] [string] $Stage,
    [Parameter(Mandatory)] [string] $Manifest,
    [Parameter(Mandatory)] [string] $Results,
    [Parameter(Mandatory)] [switch] $DisposableGuest,
    [string] $PreviousManifest,
    [ValidateRange(5,999)] [int] $PreviousSchema = 9
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
if (-not $DisposableGuest -or -not [Environment]::Is64BitProcess -or -not [Environment]::UserInteractive -or
    $session -eq 0 -or $identity.IsSystem -or $identity.Groups.Value -contains 'S-1-5-32-544' -or
    (Get-CimInstance Win32_ComputerSystem).Model -notmatch '^(Virtual Machine|VMware Virtual Platform|VirtualBox|KVM|Standard PC.*|QEMU.*)$' -or
    [Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) {
    throw 'Requires a disconnected disposable x64 VM, interactive standard user and 64-bit PowerShell.'
}
$Package = $Package.ToLowerInvariant()
$local = [Environment]::GetFolderPath('LocalApplicationData')
$workspace = Join-Path $local 'app.threattrace.desktop'
$folder = if ($Package -eq 'msi') { $env:ProgramFiles } else { $local }
$app = Join-Path $folder 'ThreatTrace\threattrace.exe'
$Results = (Get-Item -LiteralPath $Results).FullName
if (-not (Test-Path -LiteralPath $Results -PathType Container) -or $Results -notmatch '^[a-z]:\\' -or
    $Results.StartsWith($workspace, [StringComparison]::OrdinalIgnoreCase) -or
    ((Get-Item -LiteralPath $Results).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Use a local, guest-only results directory outside application storage.'
}

function Read-Build([string] $Path) {
    $file = Get-Item -LiteralPath $Path
    $build = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    $item = $build.artifacts.$Package
    $suffix = if ($Package -eq 'msi') { '_en-US.msi' } else { '-setup.exe' }
    if ($build.product -cne 'ThreatTrace' -or $build.version -notmatch '^\d+\.\d+\.\d+$' -or
        $build.artifacts.executable.machine -cne 'x64' -or
        $item.name -cne "ThreatTrace_$($build.version)_x64$suffix" -or
        (Get-FileHash -LiteralPath (Join-Path $file.DirectoryName $item.name) -Algorithm SHA256).Hash -ne $item.sha256) {
        throw 'Wrong release metadata or installer SHA-256.'
    }
    return $build
}
$candidate = Read-Build $Manifest
$build = $candidate
$schema = 9
if ($Stage -in 'Prior','Upgraded') {
    if (-not $PreviousManifest) { throw 'A trusted earlier release of the same installer family is required.' }
    $previous = Read-Build $PreviousManifest
    if ([version]$previous.version -ge [version]$candidate.version -or
        $previous.artifacts.$Package.sha256 -eq $candidate.artifacts.$Package.sha256 -or
        $previous.artifacts.executable.sha256 -eq $candidate.artifacts.executable.sha256 -or
        ($Package -eq 'msi' -and $previous.artifacts.msi.metadata.upgradeCode -ne $candidate.artifacts.msi.metadata.upgradeCode)) {
        throw 'Upgrade requires a distinct, older compatible build. Same-version reinstall is ineligible.'
    }
    if ($Stage -eq 'Prior') { $build = $previous; $schema = $PreviousSchema }
}
$report = [ordered]@{
    stage = $Stage
    package = $Package
    candidateSha256 = $candidate.artifacts.$Package.sha256
    testedSha256 = $build.artifacts.$Package.sha256
    version = $build.version
    windows = [Environment]::OSVersion.Version.ToString()
    observedUtc = [DateTime]::UtcNow.ToString('o')
}
function Read-Checkpoint([string] $Name) {
    $checkpoint = Get-Content -LiteralPath (Join-Path $Results "$Name.json") -Raw | ConvertFrom-Json
    if ($checkpoint.stage -ne $Name -or $checkpoint.package -ne $Package -or
        $checkpoint.candidateSha256 -ne $report.candidateSha256) { throw "Different release or package at $Name." }
    return $checkpoint
}
$before = @{
    Installed='Clean'; Populated='Installed'; Changed='Populated'; Restored='Changed'
    Restarted='Restored'; Uninstalled='Restarted'; Reinstalled='Uninstalled'; Reopened='Reinstalled'
    Prior='Clean'; Upgraded='Prior'
}
if ($before.ContainsKey($Stage)) { $last = Read-Checkpoint $before[$Stage] }
$processes = @(Get-Process -Name threattrace -ErrorAction SilentlyContinue)
if ($Stage -ne 'Display' -and $processes.Count) { throw 'Close ThreatTrace completely before this checkpoint.' }
if ($Stage -eq 'Clean') {
    foreach ($path in @($workspace, (Join-Path $env:ProgramFiles 'ThreatTrace'), (Join-Path $local 'ThreatTrace'))) {
        if (Test-Path -LiteralPath $path) { throw 'Revert to a clean VM snapshot.' }
    }
} elseif ($Stage -eq 'Uninstalled') {
    if (Test-Path -LiteralPath $app) { throw 'The installed executable is still present.' }
} else {
    $exe = Get-Item -LiteralPath $app
    if ($exe.VersionInfo.ProductName -cne 'ThreatTrace' -or $exe.VersionInfo.ProductVersion -ne $build.version -or
        $exe.Length -ne $build.artifacts.executable.bytes) { throw 'Installed product, version or size differs.' }
    $report.installedSha256 = (Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash
    if ($Stage -notin 'Installed','Prior','Upgraded' -and
        $report.installedSha256 -ne (Read-Checkpoint 'Installed').installedSha256) { throw 'The installed payload changed.' }
    if ($Stage -eq 'Upgraded' -and ($last.testedSha256 -ne $previous.artifacts.$Package.sha256 -or
        $last.installedSha256 -eq $report.installedSha256)) { throw 'Upgrade source or installed payload differs from the expected transition.' }
}

$name = $Stage
$resolutions = @('1366x768','1920x1080','2560x1600')
$scales = @(100,125,150,175)
if ($Stage -in 'Installed','Restarted','Reopened','Upgraded') {
    if ($Stage -eq 'Installed' -and (Test-Path -LiteralPath (Join-Path $workspace 'threattrace.db'))) {
        throw 'The first launch has already occurred. Revert to a clean snapshot.'
    }
    $observer = Join-Path $PSScriptRoot 'Measure-ReleaseSession.ps1'
    $report.session = & $observer -Version $build.version -ExpectedPath $app | ConvertFrom-Json
    if ($report.session.installedSha256 -ne $report.installedSha256) { throw 'Unexpected process hash.' }
    Write-Host 'Sampling finished. Review the dashboard and close the application normally within five minutes.'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (Get-Process -Name threattrace -ErrorAction SilentlyContinue) {
        if ($timer.Elapsed.TotalMinutes -ge 5) { throw 'The application is still open.' }
        Start-Sleep -Milliseconds 500
    }
    if (-not (Test-Path -LiteralPath (Join-Path $workspace 'threattrace.db') -PathType Leaf)) {
        throw 'No database was found in this user profile after application exit.'
    }
}
if ($Stage -eq 'DisplayMatrix') {
    foreach ($resolution in $resolutions) {
        foreach ($scale in $scales) {
            $row = Get-Content -LiteralPath (Join-Path $Results "Display-$resolution-$scale.json") -Raw | ConvertFrom-Json
            if ($row.stage -ne 'Display' -or $row.package -ne $Package -or $row.candidateSha256 -ne $report.candidateSha256 -or
                $row.installedSha256 -ne $report.installedSha256 -or $row.display.physicalPixels -ne $resolution -or
                $row.display.windowDpi -ne (96 * $scale / 100)) { throw "Unverified display setting $resolution at $scale percent." }
        }
    }
    $report.combinations = $resolutions.Count * $scales.Count
} elseif ($Stage -eq 'Display') {
    if ($processes.Count -ne 1 -or $processes[0].SessionId -ne $session -or $processes[0].Path -ne $app -or
        -not $processes[0].Responding -or $processes[0].MainWindowHandle -eq 0) { throw 'Open the installed app in this user session.' }
    if (-not ('ThreatTraceMonitor' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ThreatTraceMonitor {
    [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] struct Info { public int Size; public Rect Screen, Work; public uint Flags; }
    [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr value);
    [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr hwnd);
    [DllImport("user32.dll")] static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);
    [DllImport("user32.dll")] static extern bool GetMonitorInfoW(IntPtr monitor, ref Info info);
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr hwnd, out Rect rect);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    public static int[] Measure(IntPtr hwnd) {
        if (IsIconic(hwnd) || !IsWindowVisible(hwnd)) throw new Exception("Show the installed application window.");
        var old = SetThreadDpiAwarenessContext(new IntPtr(-4));
        if (old == IntPtr.Zero) throw new Exception("Unable to query physical pixels.");
        try {
            Info info = new Info { Size = Marshal.SizeOf(typeof(Info)) };
            Rect client;
            if (!GetMonitorInfoW(MonitorFromWindow(hwnd, 0), ref info) || !GetClientRect(hwnd, out client))
                throw new Exception("Unable to measure a visible window.");
            return new int[] {info.Screen.Right-info.Screen.Left, info.Screen.Bottom-info.Screen.Top,
                (int)GetDpiForWindow(hwnd), client.Right-client.Left, client.Bottom-client.Top};
        } finally { SetThreadDpiAwarenessContext(old); }
    }
}
'@
    }
    $pixels = [ThreatTraceMonitor]::Measure($processes[0].MainWindowHandle)
    $resolution = "$($pixels[0])x$($pixels[1])"
    $scale = $pixels[2] * 100 / 96
    if ($resolution -notin $resolutions -or $scale -notin $scales -or
        $pixels[3] -le 0 -or $pixels[4] -le 0) { throw 'Unexpected native resolution, scaling or client area.' }
    $report.display = @{ physicalPixels=$resolution; scalePercent=$scale; windowDpi=$pixels[2]; clientPixels=$pixels[3..4] }
    $name = "Display-$resolution-$scale"
} elseif ($Stage -notin 'Clean','Installed') {
    if ($Stage -notin 'Prior','Upgraded') {
        $archive = Get-Item -LiteralPath (Join-Path $Results 'sample.ttworkspace')
        $stream = $archive.OpenRead()
        try {
            $magic = [byte[]]::new(8)
            if ($stream.Read($magic,0,8) -ne 8 -or [Text.Encoding]::ASCII.GetString($magic) -cne 'TTWORK01') {
                throw 'Expected a full workspace archive.'
            }
        } finally { $stream.Dispose() }
        $report.archiveSha256 = (Get-FileHash -LiteralPath $archive.FullName -Algorithm SHA256).Hash
        if ($Stage -ne 'Populated' -and $report.archiveSha256 -ne $last.archiveSha256) { throw 'Workspace archive changed.' }
    }
    $fixture = Join-Path $PSScriptRoot 'sample-events.evtx'
    $observed = & node.exe (Join-Path $PSScriptRoot 'verify-release-workspace.mjs') --offline-guest $workspace $fixture $Stage $schema
    if ($LASTEXITCODE -ne 0 -or -not $observed) { throw 'Closed workspace verification failed.' }
    $report.workspace = $observed | ConvertFrom-Json
    if ($Stage -notin 'Populated','Prior' -and $report.workspace.logicalSha256 -ne $last.workspace.logicalSha256) {
        throw 'Retained event, analysis, note, evidence or case state changed.'
    }
    $report.databaseSha256 = (Get-FileHash -LiteralPath (Join-Path $workspace 'threattrace.db') -Algorithm SHA256).Hash
    if ($Stage -in 'Uninstalled','Reinstalled' -and $report.databaseSha256 -ne $last.databaseSha256) {
        throw 'The database changed while the app was closed.'
    }
}
$json = $report | ConvertTo-Json -Depth 5
$output = [IO.File]::Open((Join-Path $Results "$name.json"), 'CreateNew', 'Write', 'None')
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $output.Write($bytes, 0, $bytes.Length)
} finally { $output.Dispose() }
$json
