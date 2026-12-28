# Read-only validation of locally built packages. This script never runs an installer.
[CmdletBinding()]
param(
    [string] $ReleaseDir = (Join-Path $PSScriptRoot '..\target\release'),
    [string] $ExpectedManifest
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-PeMachine([string] $Path) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw "No DOS header in $Path" }
        $reader.BaseStream.Position = 60
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550) { throw "No PE header in $Path" }
        return $reader.ReadUInt16()
    } finally {
        $reader.Dispose()
    }
}

function Read-InstallerRows($Database, [string] $Sql) {
    $view = $Database.OpenView($Sql)
    try {
        [void]$view.Execute()
        while ($record = $view.Fetch()) {
            [PSCustomObject]@{ Key = $record.StringData(1); Value = $record.StringData(2) }
        }
    } finally {
        [void]$view.Close()
    }
}

function Test-PackageDatabase([string] $Path, [string] $Name, [string] $Version, [long] $AppSize) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($Path, 0)
    try {
        $platform = $db.SummaryInformation(0).Property(7)
        if ($platform -notmatch '^x64;') { throw "Unexpected MSI platform $platform" }
        $properties = @{}
        foreach ($row in Read-InstallerRows $db 'SELECT Property, Value FROM Property') {
            $properties[$row.Key] = $row.Value
        }
        if ($properties.ProductName -cne $Name -or $properties.ProductVersion -ne $Version -or
            $properties.ALLUSERS -ne '1') { throw 'Wrong MSI name, version or installation scope.' }
        $files = @(Read-InstallerRows $db 'SELECT FileName, FileSize FROM File' |
            Where-Object { ($_.Key -split '\|')[-1] -eq 'threattrace.exe' })
        if ($files.Count -ne 1 -or [long]$files[0].Value -ne $AppSize) {
            throw 'MSI must contain one matching application File row with the expected size.'
        }
        $media = @(Read-InstallerRows $db 'SELECT DiskId, Cabinet FROM Media')
        if ($media.Count -ne 1 -or $media[0].Value -notmatch '^#.+\.cab$') {
            throw 'Expected one embedded MSI cabinet.'
        }
        $upgrade = @(Read-InstallerRows $db 'SELECT UpgradeCode, VersionMin FROM Upgrade' |
            Where-Object { $_.Key -eq $properties.UpgradeCode })
        if (-not $upgrade.Count) { throw 'No matching MSI upgrade rule.' }
        [PSCustomObject]@{
            platform = $platform
            cabinet = $media[0].Value
            productCode = [guid]::Parse($properties.ProductCode).ToString('B')
            upgradeCode = [guid]::Parse($properties.UpgradeCode).ToString('B')
            scope = 'perMachine'
        }
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json
$name = $config.productName
$version = $config.version
if ($name -cne 'ThreatTrace' -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Unexpected application metadata.' }
$prefix = "$($name)_$($version)_x64"
$paths = [ordered]@{
    executable = 'threattrace.exe'
    msi = "bundle\msi\$($prefix)_en-US.msi"
    nsis = "bundle\nsis\$prefix-setup.exe"
}
$expected = $null
if ($ExpectedManifest) {
    $expected = Get-Content -LiteralPath $ExpectedManifest -Raw | ConvertFrom-Json
    if ($expected.version -cne $version -or $expected.product -cne $name) {
        throw 'Expected manifest belongs to a different product or version.'
    }
}
$artifacts = [ordered]@{}
foreach ($key in $paths.Keys) {
    $file = Get-Item -LiteralPath (Join-Path $ReleaseDir $paths[$key])
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular file for $key."
    }
    $digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    if ($expected -and ($expected.artifacts.$key.name -cne $file.Name -or
        $expected.artifacts.$key.sha256 -ne $digest)) { throw "SHA-256 or filename mismatch for $key." }
    $status = (Get-AuthenticodeSignature -LiteralPath $file.FullName).Status.ToString()
    if ($status -ne 'NotSigned') { throw "Unexpected Authenticode state for $key ($status)." }
    $item = [ordered]@{name = $file.Name; bytes = $file.Length; sha256 = $digest; signature = $status}
    if ($key -eq 'msi') {
        $item.metadata = Test-PackageDatabase $file.FullName $name $version $artifacts.executable.bytes
    } else {
        if ($file.VersionInfo.ProductName -cne $name -or $file.VersionInfo.ProductVersion -ne $version) {
            throw "Unexpected version resource in $key."
        }
        $machine = Read-PeMachine $file.FullName
        # Tauri's NSIS wrapper is x86 even when its payload is x64.
        if ($machine -eq 0x8664) { $item.machine = 'x64' }
        elseif ($key -eq 'nsis' -and $machine -eq 0x14c) { $item.machine = 'x86' }
        else { throw "Unexpected PE architecture for $key." }
    }
    $artifacts[$key] = $item
}
[PSCustomObject]@{
    product = $name
    version = $version
    expectedDigestsChecked = [bool]$expected
    artifacts = $artifacts
} | ConvertTo-Json -Depth 6
