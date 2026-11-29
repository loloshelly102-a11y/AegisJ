#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the AegisJ native root-of-trust DLL (ITEM A) with MSVC cl.exe.
.DESCRIPTION
    Locates cl.exe, sets INCLUDE/LIB for MSVC + Windows SDK + JDK, compiles
    native/aegisj_native.c into native/build/aegisj.dll, then copies the DLL to
    <root>/native/aegisj.dll and <root>/build/classes/native/aegisj.dll.
#>
$ErrorActionPreference = 'Stop'

$root        = Split-Path -Parent $PSScriptRoot
$nativeDir   = Join-Path $root 'native'
$source      = Join-Path $nativeDir 'aegisj_native.c'
$buildDir    = Join-Path $nativeDir 'build'
$dllPath     = Join-Path $buildDir 'aegisj.dll'
$objPath     = Join-Path $buildDir 'aegisj.obj'
$copyRoot    = Join-Path $root 'native\aegisj.dll'
$copyClasses = Join-Path $root 'build\classes\native\aegisj.dll'

$msvcRoot = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207'
$cl       = Join-Path $msvcRoot 'bin\Hostx64\x64\cl.exe'
$sdkRoot  = 'C:\Program Files (x86)\Windows Kits\10'
$sdkVer   = '10.0.26100.0'
$jdk      = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.4.101-hotspot'

if (-not (Test-Path -LiteralPath $cl)) {
    $discovered = Get-Command cl.exe -ErrorAction SilentlyContinue
    if ($discovered) { $cl = $discovered.Source }
    else { throw "cl.exe not found at $cl and not on PATH" }
}
foreach ($required in @(
    (Join-Path $msvcRoot 'include'),
    (Join-Path $msvcRoot 'lib\x64'),
    (Join-Path $sdkRoot "Include\$sdkVer\um"),
    (Join-Path $sdkRoot "Include\$sdkVer\ucrt"),
    (Join-Path $sdkRoot "Include\$sdkVer\shared"),
    (Join-Path $sdkRoot "Lib\$sdkVer\um\x64"),
    (Join-Path $sdkRoot "Lib\$sdkVer\ucrt\x64"),
    (Join-Path $jdk 'include'),
    (Join-Path $jdk 'include\win32'),
    (Join-Path $jdk 'lib\jvm.lib'),
    $source
)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required native build input is missing: $required"
    }
}

# MSVC and the Windows SDK are discovered through INCLUDE/LIB; the JDK headers
# through /I below. jvm.lib is on LIB for completeness but a JNI DLL does not
# link it (only an embedding host needs the invocation API).
$env:INCLUDE = @(
    (Join-Path $msvcRoot 'include'),
    (Join-Path $sdkRoot "Include\$sdkVer\um"),
    (Join-Path $sdkRoot "Include\$sdkVer\ucrt"),
    (Join-Path $sdkRoot "Include\$sdkVer\shared")
) -join ';'
$env:LIB = @(
    (Join-Path $msvcRoot 'lib\x64'),
    (Join-Path $sdkRoot "Lib\$sdkVer\um\x64"),
    (Join-Path $sdkRoot "Lib\$sdkVer\ucrt\x64"),
    (Join-Path $jdk 'lib')
) -join ';'

New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
if (Test-Path -LiteralPath $dllPath) { Remove-Item -LiteralPath $dllPath -Force }
if (Test-Path -LiteralPath $objPath) { Remove-Item -LiteralPath $objPath -Force }

$clArgs = @(
    '/nologo', '/LD', '/O2', '/MD', '/EHsc', '/std:c11',
    ('/I' + (Join-Path $jdk 'include')),
    ('/I' + (Join-Path $jdk 'include\win32')),
    ('/Fo:' + $objPath),
    ('/Fe:' + $dllPath),
    $source
)
Write-Host "[native] cl.exe = $cl"
Write-Host "[native] compiling $source"
& $cl @clArgs
if ($LASTEXITCODE -ne 0) { throw "cl.exe failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $dllPath)) { throw "cl.exe did not produce $dllPath" }

Copy-Item -LiteralPath $dllPath -Destination $copyRoot -Force
New-Item -ItemType Directory -Path (Split-Path -Parent $copyClasses) -Force | Out-Null
Copy-Item -LiteralPath $dllPath -Destination $copyClasses -Force

Write-Host "[native] PASS -> $dllPath"
Write-Host "[native] copied -> $copyRoot"
Write-Host "[native] copied -> $copyClasses"

# --- POSIX .so via Zig cross-compilation ----------------------------------
# Zig is a single portable cross-compiler; this produces a real Linux ELF
# libaegisj.so from the same #ifdef-tagged source without needing gcc/make.
$soPath = Join-Path $buildDir 'libaegisj.so'
$posixInclude = Join-Path $nativeDir 'posix'
$zig = Get-Command zig.exe -ErrorAction SilentlyContinue
if (-not $zig) {
    $zig = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages') `
        -Recurse -Filter zig.exe -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($zig) { $zig = $zig.FullName }
}
if ($zig -and (Test-Path -LiteralPath (Join-Path $posixInclude 'jni_md.h'))) {
    $zigExe = if ($zig -is [string]) { $zig } else { $zig.Source }
    Write-Host "[native] zig = $zigExe"
    & $zigExe cc -target x86_64-linux-gnu -shared -fPIC -O2 `
        "-I$jdk\include" "-I$posixInclude" $source -o $soPath
    if ($LASTEXITCODE -ne 0) { throw "zig cc failed with exit code $LASTEXITCODE" }
    Write-Host "[native] PASS -> $soPath"
} else {
    Write-Host "[native] SKIP POSIX .so (zig.exe or native/posix/jni_md.h not found); native/Makefile builds it on POSIX hosts"
}
