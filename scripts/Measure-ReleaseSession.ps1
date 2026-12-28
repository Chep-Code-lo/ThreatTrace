# Read-only observer. In a disposable guest, run this first, then launch the
# installed application from Start. No process is started or stopped here.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^\d+\.\d+\.\d+$')] [string] $Version,
    [ValidateRange(10,300)] [int] $IdleSeconds = 30,
    [string] $ExpectedPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
function Get-GuestApplication {
    Get-Process -Name threattrace -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -eq $session }
}
function Get-TreeSample([int] $Root) {
    $filter = "SessionId=$session AND (Name='msedgewebview2.exe' OR Name='threattrace.exe')"
    $items = @(Get-CimInstance Win32_Process -Filter $filter -Property ProcessId,ParentProcessId,WorkingSetSize,PrivatePageCount)
    $tree = [Collections.Generic.HashSet[uint32]]::new()
    [void]$tree.Add($Root)
    do {
        $previous = $tree.Count
        foreach ($item in $items) {
            if ($tree.Contains($item.ParentProcessId)) { [void]$tree.Add($item.ProcessId) }
        }
    } while ($tree.Count -gt $previous)
    $members = @($items | Where-Object { $tree.Contains($_.ProcessId) })
    if (-not ($members | Where-Object { $_.ProcessId -eq $Root })) { throw 'Application exited during sampling.' }
    $hostProcess = $members | Where-Object { $_.ProcessId -eq $Root }
    [PSCustomObject]@{
        webViewProcesses = $members.Count - 1
        hostWorkingSetBytes = [long]$hostProcess.WorkingSetSize
        hostPrivateBytes = [long]$hostProcess.PrivatePageCount
        treeWorkingSetBytes = [long]($members | Measure-Object WorkingSetSize -Sum).Sum
        treePrivateBytes = [long]($members | Measure-Object PrivatePageCount -Sum).Sum
    }
}

if (Get-GuestApplication) { throw 'A ThreatTrace process is already running in this session.' }
Write-Host 'Launch the installed ThreatTrace from Start in the disposable guest. Leave the dashboard idle.'
$deadline = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep -Milliseconds 50
    if ($deadline.Elapsed.TotalSeconds -ge 120) { throw 'Timed out awaiting a responsive window.' }
    $found = @(Get-GuestApplication)
    if ($found.Count -gt 1) { throw 'Expected one application in this session.' }
} until ($found.Count -eq 1 -and $found[0].MainWindowHandle -ne 0 -and $found[0].Responding)
$app = $found[0]
$windowMs = [Math]::Round(([DateTime]::UtcNow - $app.StartTime.ToUniversalTime()).TotalMilliseconds)
if ($ExpectedPath -and $app.Path -ne $ExpectedPath) { throw 'The observed process is not the expected installed executable.' }
if ($app.MainModule.FileVersionInfo.ProductName -cne 'ThreatTrace' -or
    $app.MainModule.FileVersionInfo.ProductVersion -cne $Version) { throw 'Unexpected application version.' }
$hash = (Get-FileHash -LiteralPath $app.Path -Algorithm SHA256).Hash
Start-Sleep -Seconds 5
$samples = @()
$timer = [Diagnostics.Stopwatch]::StartNew()
do {
    if ($app.HasExited) { throw 'Application exited during sampling.' }
    $samples += Get-TreeSample $app.Id
    Start-Sleep -Milliseconds 1000
} while ($timer.Elapsed.TotalSeconds -lt $IdleSeconds)
if (($samples | Measure-Object webViewProcesses -Minimum).Minimum -lt 1) {
    throw 'WebView2 was missing during at least one sample. Discard this measurement.'
}
$summary = [ordered]@{}
foreach ($key in 'hostWorkingSetBytes','hostPrivateBytes','treeWorkingSetBytes','treePrivateBytes','webViewProcesses') {
    $values = @($samples.$key | Sort-Object)
    $summary[$key] = [ordered]@{
        median = ($values[[int][Math]::Floor(($values.Count-1)/2)] + $values[[int][Math]::Floor($values.Count/2)]) / 2
        maximum = $values[-1]
    }
}
[PSCustomObject]@{
    version = $Version
    installedSha256 = $hash
    processStartToResponsiveWindowMs = $windowMs
    samples = $samples.Count
    sampleDurationSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 2)
    idle = $summary
} | ConvertTo-Json -Depth 4
