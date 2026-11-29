#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the AegisJ Studio desktop GUI (gui/src/main/java) into build\aegisj-gui.jar.

.DESCRIPTION
    The GUI lives in its own source tree so it never participates in the product build or in
    scripts\verify.ps1. It is compiled against the freshly built build\aegisj.jar and the same
    dependency set the CLI uses.

    Usage:
        scripts\build-gui.ps1            # build the protector, then the GUI
        scripts\build-gui.ps1 -SkipBuild # only rebuild the GUI
#>
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $SkipBuild) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'the protector build failed' }
}

$asm = Join-Path $env:USERPROFILE '.m2\repository\org\ow2\asm'
$parts = @(
    (Join-Path $root 'build\aegisj.jar'),
    (Join-Path $asm 'asm\9.7.1\asm-9.7.1.jar'),
    (Join-Path $asm 'asm-tree\9.7.1\asm-tree-9.7.1.jar'),
    (Join-Path $asm 'asm-commons\9.7.1\asm-commons-9.7.1.jar'),
    (Join-Path $asm 'asm-analysis\9.5\asm-analysis-9.5.jar'),
    (Join-Path $asm 'asm-util\9.5\asm-util-9.5.jar'),
    (Join-Path $env:USERPROFILE '.m2\repository\org\yaml\snakeyaml\1.32\snakeyaml-1.32.jar')
)
Get-ChildItem (Join-Path $root 'lib\*.jar') | ForEach-Object { $parts += $_.FullName }
$classpath = ($parts | Where-Object { Test-Path -LiteralPath $_ }) -join ';'

$classes = Join-Path $root 'build\gui-classes'
Remove-Item -Recurse -Force $classes -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $classes | Out-Null

$sources = @(Get-ChildItem (Join-Path $root 'gui\src\main\java') -Recurse -Filter *.java |
    ForEach-Object { $_.FullName })
if ($sources.Count -eq 0) { throw 'no GUI sources found under gui\src\main\java' }

Write-Host "[gui] compiling $($sources.Count) source file(s)"
& javac --release 21 -encoding UTF-8 -cp $classpath -d $classes @sources
if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }

$guiJar = Join-Path $root 'build\aegisj-gui.jar'
Remove-Item -LiteralPath $guiJar -Force -ErrorAction SilentlyContinue
& jar --create --file $guiJar --main-class com.aegisj.gui.AegisGui -C $classes .
if ($LASTEXITCODE -ne 0) { throw "jar failed with exit code $LASTEXITCODE" }

# One downloadable file with both entry points: the CLI from the protector jar plus the
# Studio classes. `java -jar` stays the CLI; `java -cp ... com.aegisj.gui.AegisGui` is
# the window.
$studioJar = Join-Path $root 'build\aegisj-studio.jar'
Remove-Item -LiteralPath $studioJar -Force -ErrorAction SilentlyContinue
Copy-Item -LiteralPath (Join-Path $root 'build\aegisj.jar') -Destination $studioJar -Force
& jar --update --file $studioJar -C $classes .
if ($LASTEXITCODE -ne 0) { throw "studio jar failed with exit code $LASTEXITCODE" }

# The launcher reads this: the GUI prepends its own classpath, so the child process runs the
# protector with exactly these dependencies.
Set-Content -Path (Join-Path $root 'build\gui-cp.txt') -Value ($guiJar + ';' + $classpath) -NoNewline

Write-Host "[gui] PASS -> $guiJar"
Write-Host "[gui] studio -> $studioJar"
Write-Host "[gui] launch with: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run-gui.ps1"
