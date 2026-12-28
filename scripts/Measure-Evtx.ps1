# Measure an already built release example on Windows. No analyst data paths are used.
[CmdletBinding()]
param(
    [ValidateRange(1000, 1000000)]
    [int] $Count = 10000
)
$ErrorActionPreference = 'Stop'
$binary = Join-Path $PSScriptRoot '..\target\release\examples\evtx_benchmark.exe'
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw 'Run cargo build --release -p threattrace-core --example evtx_benchmark first.'
}
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = (Resolve-Path -LiteralPath $binary).Path
$info.Arguments = $Count.ToString([Globalization.CultureInfo]::InvariantCulture)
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
    while (-not $worker.WaitForExit(100)) {
        $worker.Refresh()
        try {
            $peak = [Math]::Max($peak, $worker.PeakWorkingSet64)
            $cpu = $worker.TotalProcessorTime.TotalSeconds
        } catch [InvalidOperationException] {
            if (-not $worker.HasExited) { throw }
        }
    }
    $watch.Stop()
    $worker.WaitForExit()
    if ($worker.ExitCode -ne 0) { throw $diagnostic.GetAwaiter().GetResult() }
    $result = $output.GetAwaiter().GetResult() | ConvertFrom-Json
    if (-not $result.release -or $result.events -ne $Count) { throw 'Unexpected benchmark results.' }
    [PSCustomObject]@{
        measurement = $result
        peak_working_set_bytes = $peak
        sampled_cpu_seconds = $cpu
        wall_seconds = $watch.Elapsed.TotalSeconds
        logical_processors = [Environment]::ProcessorCount
        average_cpu_percent = 100 * $cpu / ($watch.Elapsed.TotalSeconds * [Environment]::ProcessorCount)
        executable_sha256 = (Get-FileHash -LiteralPath $info.FileName -Algorithm SHA256).Hash
    } | ConvertTo-Json -Depth 4
} finally {
    $worker.Dispose()
}
