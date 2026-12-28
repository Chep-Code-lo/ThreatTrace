# Measure an already built release example on Windows. No analyst data paths are used.
[CmdletBinding()]
param(
    [ValidateRange(1000, 1000000)]
    [int] $Count = 10000,
    [ValidateSet("mixed","distinct")] [string] $Distribution = "mixed",
    [switch] $InspectStorage,
    [string] $ExecutablePath = (Join-Path $PSScriptRoot '..\target\release\examples\evtx_benchmark.exe')
)
$ErrorActionPreference = 'Stop'
$binary = $ExecutablePath
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw 'Run cargo build --release -p threattrace-core --example evtx_benchmark first.'
}
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = (Resolve-Path -LiteralPath $binary).Path
$info.Arguments = "$Count $Distribution"
if ($InspectStorage) { $info.Arguments += ' storage' }
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$watch = [Diagnostics.Stopwatch]::StartNew()
$worker = [Diagnostics.Process]::Start($info)
try {
    $output = $worker.StandardOutput.ReadToEndAsync()
    $diagnostic = $worker.StandardError.ReadToEndAsync()
    $peak = [long]0
    $cpu = 0.0
    $peakPrivate = [long]0
    $samples = [Collections.Generic.List[object]]::new()
    $nextSample = 0.0
    while (-not $worker.WaitForExit(100)) {
        $worker.Refresh()
        try {
            $peak = [Math]::Max($peak, $worker.PeakWorkingSet64)
            $cpu = $worker.TotalProcessorTime.TotalSeconds
            $peakPrivate = [Math]::Max($peakPrivate, $worker.PrivateMemorySize64)
            if ($watch.Elapsed.TotalSeconds -ge $nextSample) {
                $samples.Add(@{ seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2); working_set = $worker.WorkingSet64; private_bytes = $worker.PrivateMemorySize64 })
                $nextSample += 5
            }
        } catch [InvalidOperationException] {
            if (-not $worker.HasExited) { throw }
        }
    }
    $watch.Stop()
    $worker.WaitForExit()
    if ($worker.ExitCode -ne 0) { throw $diagnostic.GetAwaiter().GetResult() }
    $result = $output.GetAwaiter().GetResult() | ConvertFrom-Json
    if (-not $result.release -or $result.events -ne $Count) { throw 'Unexpected benchmark results.' }
    if ($Distribution -eq 'distinct' -and $result.distribution -ne 'distinct') {
        throw 'The selected benchmark does not support the distinct distribution.'
    }
    if ($InspectStorage -and -not $result.storage.logical_sha256) {
        throw 'The selected benchmark does not support storage inspection.'
    }
    [PSCustomObject]@{
        measurement = $result
        sampled_peak_private_bytes = $peakPrivate
        memory_samples = $samples
        peak_working_set_bytes = $peak
        sampled_cpu_seconds = $cpu
        wall_seconds = $watch.Elapsed.TotalSeconds
        logical_processors = [Environment]::ProcessorCount
        average_cpu_percent = 100 * $cpu / ($watch.Elapsed.TotalSeconds * [Environment]::ProcessorCount)
        executable_sha256 = (Get-FileHash -LiteralPath $info.FileName -Algorithm SHA256).Hash
    } | ConvertTo-Json -Depth 8
} finally {
    $worker.Dispose()
}
