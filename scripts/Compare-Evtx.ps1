# Manual local A/B comparison of trusted release benchmark executables.
# Each sample generates its own synthetic input and disposable workspace.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Before,
    [Parameter(Mandatory)] [string] $After,
    [ValidateRange(1000,1000000)] [int] $Count = 10000,
    [ValidateRange(1,20)] [int] $Pairs = 3,
    [ValidateSet('mixed','distinct')] [string] $Distribution = 'mixed',
    [switch] $InspectStorage
)
$ErrorActionPreference = 'Stop'
function Get-SampleSummary([object[]] $Results) {
    $sorted = @($Results | ForEach-Object { $_.measurement.events_per_second } | Sort-Object)
    $low = [int][Math]::Floor(($sorted.Count - 1) / 2)
    $high = [int][Math]::Floor($sorted.Count / 2)
    [PSCustomObject]@{
        median_eps = ($sorted[$low] + $sorted[$high]) / 2
        min_eps = $sorted[0]
        max_eps = $sorted[-1]
    }
}
$paths = @{ before = $Before; after = $After }
$hashes = @{}
foreach ($name in $paths.Keys) {
    $hashes[$name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $paths[$name]).Hash
}
if ($hashes.before -eq $hashes.after) { throw 'Select two different release binaries.' }
$rows = [Collections.Generic.List[object]]::new()
for ($pair = 1; $pair -le $Pairs; $pair++) {
    $order = if ($pair % 2) { 'before','after' } else { 'after','before' }
    foreach ($name in $order) {
        $sample = & (Join-Path $PSScriptRoot 'Measure-Evtx.ps1') -Count $Count -Distribution $Distribution -InspectStorage:$InspectStorage -ExecutablePath $paths[$name] | ConvertFrom-Json
        if ($sample.executable_sha256 -ne $hashes[$name]) { throw 'A benchmark executable changed.' }
        if ($rows.Count) {
            $reference = $rows[0].measurement
            if ($reference.source_bytes -ne $sample.measurement.source_bytes -or
                [bool]$reference.stages -ne [bool]$sample.measurement.stages) {
                throw 'Inconsistent input size or profiling feature.'
            }
            if ($InspectStorage -and $reference.storage.logical_sha256 -ne $sample.measurement.storage.logical_sha256) {
                throw 'The ordered forensic results differ. Inspect both builds before comparing speed.'
            }
        }
        $sample | Add-Member -NotePropertyName variant -NotePropertyValue $name
        $rows.Add($sample)
    }
}
$old = Get-SampleSummary @($rows | Where-Object variant -eq 'before')
$new = Get-SampleSummary @($rows | Where-Object variant -eq 'after')
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
[PSCustomObject]@{
    os = "$($os.Caption) $($os.Version)"
    processor = $cpu.Name
    total_physical_bytes = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    count = $Count
    distribution = $Distribution
    before = $old
    after = $new
    median_throughput_ratio = $new.median_eps / $old.median_eps
    samples = $rows
} | ConvertTo-Json -Depth 12
