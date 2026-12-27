# Import the installed MSVC environment without hard-coding a developer machine path.
$ErrorActionPreference = 'Stop'
if ($IsLinux -or $IsMacOS) { return }
$threattraceVswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $threattraceVswhere)) { return }
$threattraceVsRoot = & $threattraceVswhere -latest -products '*' -property installationPath
if (-not $threattraceVsRoot) { return }
$threattraceVcvars = Join-Path $threattraceVsRoot 'Common7\Tools\VsDevCmd.bat'
if (-not (Test-Path -LiteralPath $threattraceVcvars)) { return }
$threattraceEnvLines = & $env:ComSpec /d /s /c "`"`"$threattraceVcvars`" -arch=x64 -host_arch=x64 >nul && set`""
if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the MSVC build environment.' }
foreach ($threattraceEnvLine in $threattraceEnvLines) {
    if ($threattraceEnvLine -match '^([^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process')
    }
}
