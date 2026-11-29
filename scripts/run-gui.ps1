#Requires -Version 5.1
<#
.SYNOPSIS
    Launches the AegisJ Studio desktop GUI.

.DESCRIPTION
    Requires build\aegisj-gui.jar, produced by scripts\build-gui.ps1.

    The GUI runs the protector in a child JVM. Its own classpath is reused for that child, so
    the protector sees exactly the dependencies recorded by the build script.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$cpFile = Join-Path $root 'build\gui-cp.txt'
if (-not (Test-Path -LiteralPath $cpFile)) {
    throw 'build\gui-cp.txt missing: run scripts\build-gui.ps1 first'
}
$classpath = (Get-Content -LiteralPath $cpFile -Raw).Trim()
& java -cp $classpath com.aegisj.gui.AegisGui
exit $LASTEXITCODE
