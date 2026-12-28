# Local release qualification. Only wsb.exe is invoked on the host.
# Each run creates its own offline guest and shares two files read-only.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('msi','nsis')] [string] $Package,
    [Parameter(Mandatory)] [string] $ExpectedManifest,
    [string] $ReleaseDir = (Join-Path $PSScriptRoot '..\target\release')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$wsb = (Get-Command wsb.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$Package = $Package.ToLowerInvariant()
$manifest = & (Join-Path $PSScriptRoot 'Test-WindowsPackages.ps1') -ReleaseDir $ReleaseDir -ExpectedManifest $ExpectedManifest |
    ConvertFrom-Json
$packageInfo = $manifest.artifacts.$Package
$source = Join-Path $ReleaseDir "bundle\$Package\$($packageInfo.name)"
$extension = if ($Package -eq 'msi') { 'msi' } else { 'exe' }
$id = [guid]::NewGuid().ToString()
$guest = "C:\ThreatTrace-$id"
$staging = Join-Path ([IO.Path]::GetTempPath()) "threattrace-qualification-$id"
$marker = Join-Path $staging 'guest-id.txt'
$payload = Join-Path $staging "package.$extension"
if ((Test-Path -LiteralPath $guest) -or (Test-Path -LiteralPath $staging)) {
    throw 'Expected fresh sandbox-only locations.'
}
function Invoke-WsbJson([string[]] $Arguments) {
    $result = & $wsb @Arguments --raw
    if ($LASTEXITCODE -ne 0) { throw "Windows Sandbox CLI failed during $($Arguments[0])." }
    if ($result) { $result | ConvertFrom-Json }
}
# All guest commands are fixed below. Only the locally generated ID, validated
# metadata and SHA-256 values are substituted. No staged script is executed.
$guard = @'
$ErrorActionPreference = 'Stop'
if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {exit 10}
if (-not [Environment]::Is64BitOperatingSystem -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine') {exit 11}
if (-not (Get-LocalUser -Name WDAGUtilityAccount -ErrorAction SilentlyContinue)) {exit 12}
if ([Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) {exit 13}
if (-not (Test-Path -Path 'C:\Program Files (x86)\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe' -PathType Leaf)) {exit 14}
if (-not (Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -Name pv -ErrorAction SilentlyContinue)) {exit 15}
'@
function Invoke-GuestCheck([string] $Code, [string] $Step) {
    $command = 'powershell.exe -NoLogo -NoProfile -NonInteractive -Command ' + $guard + [Environment]::NewLine + $Code
    $response = Invoke-WsbJson @('exec','--id',$id,'--run-as','System','--command',$command)
    if ($response.ExitCode -ne 230) {
        throw "Sandbox check '$Step' failed with guest exit code $($response.ExitCode). See docs/release-checklist.md."
    }
    Write-Verbose "Sandbox check passed: $Step"
}

$sequence = @'
$stage = 'C:\ThreatTrace-__ID__'
if ((Get-Content -LiteralPath ($stage + '\guest-id.txt') -Raw).Trim() -cne '__ID__') {exit 16}
$installer = 'C:\ThreatTrace-setup.__EXT__'
Copy-Item -LiteralPath ($stage + '\package.__EXT__') -Destination $installer
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne '__HASH__') {exit 17}
$msi = '__EXT__' -eq 'msi'
$local = [Environment]::GetFolderPath('LocalApplicationData')
if (-not $local) {exit 18}
$workspace = Join-Path $local 'app.threattrace.desktop'
$sentinel = Join-Path $workspace 'qualification.txt'
$folder = if ($msi) { Join-Path $env:ProgramFiles 'ThreatTrace' } else { 'C:\ThreatTrace-NSIS' }
$app = Join-Path $folder 'threattrace.exe'
if ((Test-Path -LiteralPath $workspace) -or (Test-Path -LiteralPath $folder)) {exit 19}
function Invoke-GuestSetup([bool]$remove) {
    if ($msi) {
        $exe = Join-Path $env:WINDIR 'System32\msiexec.exe'
        $mode = if ($remove) { '/x' } else { '/i' }
        $arguments = @($mode, $installer, '/qn', '/norestart', '/l*v!', 'C:\qualification-msi.log')
    } else {
        $exe = if ($remove) { Join-Path $folder 'uninstall.exe' } else { $installer }
        $arguments = @('/S')
        # Avoid x86 WOW64 redirection of the noninteractive system profile.
        if (-not $remove) { $arguments += '/D=C:\ThreatTrace-NSIS' }
    }
    $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
    if (-not $process.WaitForExit(300000)) {
        if ($remove) {exit 28}
        if (Test-Path -LiteralPath $sentinel) {exit 29}
        if ($msi -and (Test-Path -LiteralPath 'C:\qualification-msi.log')) {
            $last = Get-Content -LiteralPath 'C:\qualification-msi.log' -Tail 1
            if ($last -match 'SOFTWARE RESTRICTION POLICY.*Verifying') {exit 30}
        }
        exit 20
    }
    if ($process.ExitCode -ne 0) {exit (10000 + $process.ExitCode)}
    for ($i = 0; $i -lt 100; $i++) {
        if ((Test-Path -LiteralPath $app -PathType Leaf) -ne $remove) {break}
        Start-Sleep -Milliseconds 200
    }
    if ($remove) {
        if (Test-Path -LiteralPath $app) {exit 21}
        return
    }
    if (-not (Test-Path -LiteralPath $app -PathType Leaf)) {exit 22}
    $file = Get-Item -LiteralPath $app
    if ($file.Length -ne [long]'__SIZE__' -or $file.VersionInfo.ProductName -cne 'ThreatTrace' -or $file.VersionInfo.ProductVersion -ne '__VERSION__') {exit 23}
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($app))
    try {
        $reader.BaseStream.Position = 60
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {exit 24}
    } finally { $reader.Dispose() }
}
Invoke-GuestSetup $false
$installedHash = (Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash
[void][IO.Directory]::CreateDirectory($workspace)
[IO.File]::WriteAllText($sentinel,'__ID__')
Invoke-GuestSetup $true
if (-not (Test-Path -LiteralPath $sentinel) -or [IO.File]::ReadAllText($sentinel) -cne '__ID__') {exit 25}
Invoke-GuestSetup $false
if ((Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash -ne $installedHash) {exit 26}
if (-not (Test-Path -LiteralPath $sentinel) -or [IO.File]::ReadAllText($sentinel) -cne '__ID__') {exit 27}
exit 230
'@
$sequence = $sequence.Replace('__ID__',$id).Replace('__EXT__',$extension).Replace('__HASH__',$packageInfo.sha256)
$sequence = $sequence.Replace('__VERSION__',$manifest.version).Replace('__SIZE__',[string]$manifest.artifacts.executable.bytes)
$started = $false
$staged = $false
try {
    [void](New-Item -ItemType Directory -Path $staging)
    $staged = $true
    [IO.File]::WriteAllText($marker, $id)
    Copy-Item -LiteralPath $source -Destination $payload
    if ((Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash -ne $packageInfo.sha256) {
        throw 'The selected package changed during staging.'
    }
    $config = '<Configuration><Networking>Disable</Networking><ClipboardRedirection>Disable</ClipboardRedirection><AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput><PrinterRedirection>Disable</PrinterRedirection><vGPU>Disable</vGPU><MemoryInMB>4096</MemoryInMB></Configuration>'
    $created = Invoke-WsbJson @('start','--id',$id,'--config',$config)
    if ($created.Id -ne $id) { throw 'Unexpected sandbox identity.' }
    $started = $true
    Invoke-GuestCheck 'exit 230' 'offline x64 guest and WebView2'
    # The CLI grants read-only access unless --allow-write is specified.
    $null = Invoke-WsbJson @('share','--id',$id,'--host-path',$staging,'--sandbox-path',$guest)
    Invoke-GuestCheck $sequence 'install, uninstall and reinstall'
    $outcome = [PSCustomObject]@{
        package = $packageInfo.name
        sha256 = $packageInfo.sha256
        identity = 'Windows Sandbox SYSTEM (noninteractive)'
        installedX64 = $true
        uninstalled = $true
        reinstalledSamePayload = $true
        localDataSentinelRetained = $true
        interactiveWorkflow = 'NOT RUN'
    }
} finally {
    try {
        if ($started) { $null = Invoke-WsbJson @('stop','--id',$id) }
    } finally {
        if ($staged) {
            foreach ($path in @($payload,$marker)) {
                if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
            }
            if (Test-Path -LiteralPath $staging -PathType Container) { [IO.Directory]::Delete($staging,$false) }
        }
    }
}
$outcome | ConvertTo-Json
