#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the native root of trust with Zig only (no MSVC required).

.DESCRIPTION
    Produces:
        native/build/aegisj.dll          Windows x64 JNI library
        native/build/libaegisj.so        Linux x64 JNI library
    and copies each next to the source and into build/classes/native for the
    packaging path.

    The same C source is used for both targets. The Java fallback in
    com.aegisj.nativebridge.NativeRoot stays bit-identical, so an artifact without
    the library still runs; FORTRESS can require it with
    -Daegisj.native.path=... -Daegisj.native.strict=true.
#>
param(
    [string]$Jdk = $env:JAVA_HOME
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$nativeDir = Join-Path $root 'native'
$source = Join-Path $nativeDir 'aegisj_native.c'
$buildDir = Join-Path $nativeDir 'build'
$classesNative = Join-Path $root 'build\classes\native'

if (-not $Jdk) {
    $java = Get-Command java -ErrorAction SilentlyContinue
    if ($java) {
        $Jdk = Split-Path -Parent (Split-Path -Parent $java.Source)
    }
}
if (-not $Jdk -or -not (Test-Path -LiteralPath (Join-Path $Jdk 'include\jni.h'))) {
    throw "A JDK with include/jni.h is required; pass -Jdk <path>"
}

$zig = Get-Command zig.exe -ErrorAction SilentlyContinue
if (-not $zig) {
    $zig = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages') `
        -Recurse -Filter zig.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($zig) { $zig = $zig.FullName }
}
if (-not $zig) { throw 'zig.exe not found on PATH or under the WinGet package cache' }
$zigExe = if ($zig -is [string]) { $zig } else { $zig.Source }

New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
New-Item -ItemType Directory -Force -Path $classesNative | Out-Null

$dll = Join-Path $buildDir 'aegisj.dll'
Write-Host "[native] zig = $zigExe"
Write-Host "[native] target x86_64-windows-gnu"
& $zigExe cc -target x86_64-windows-gnu -shared -O2 `
    "-I$(Join-Path $Jdk 'include')" "-I$(Join-Path $Jdk 'include\win32')" `
    $source -o $dll
if ($LASTEXITCODE -ne 0) { throw "zig cc (windows) failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $dll)) { throw "zig did not produce $dll" }

$so = Join-Path $buildDir 'libaegisj.so'
$posixInclude = Join-Path $nativeDir 'posix'
if (-not (Test-Path -LiteralPath (Join-Path $posixInclude 'jni_md.h'))) {
    throw "missing $posixInclude\jni_md.h"
}
Write-Host "[native] target x86_64-linux-gnu"
& $zigExe cc -target x86_64-linux-gnu -shared -fPIC -O2 `
    "-I$(Join-Path $Jdk 'include')" "-I$posixInclude" $source -o $so
if ($LASTEXITCODE -ne 0) { throw "zig cc (linux) failed with exit code $LASTEXITCODE" }

Copy-Item -LiteralPath $dll -Destination (Join-Path $nativeDir 'aegisj.dll') -Force
Copy-Item -LiteralPath $so -Destination (Join-Path $nativeDir 'libaegisj.so') -Force
Copy-Item -LiteralPath $dll -Destination (Join-Path $classesNative 'aegisj.dll') -Force
Copy-Item -LiteralPath $so -Destination (Join-Path $classesNative 'libaegisj.so') -Force

Write-Host "[native] PASS -> $dll"
Write-Host "[native] PASS -> $so"
Write-Host "[native] copied -> native/ and build/classes/native/"
