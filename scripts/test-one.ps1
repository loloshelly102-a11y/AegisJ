#Requires -Version 5.1
<#
.SYNOPSIS
    Runs one or more plain-Java test suites against the fast build (build/classes-fast).
.DESCRIPTION
    Usage: scripts\test-one.ps1 com.aegisj.SomeTest [more classes...]

    Compiles src/main/java and src/test/java into build/classes-fast and
    build/test-classes-fast, then runs the named suites with the classpath
    recorded by scripts\test-run.ps1 (build/test-cp.txt).

    Both source trees are recompiled on every run: a suite that links against a
    stale build/classes-fast would otherwise test the previous revision of the
    protector, not the current one.
#>
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)]
    [string[]]$TestClass
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$cpFile = Join-Path $root 'build\test-cp.txt'
if (-not (Test-Path -LiteralPath $cpFile)) {
    throw 'build/test-cp.txt missing: run scripts\test-run.ps1 once first'
}
$cp = (Get-Content -LiteralPath $cpFile -Raw).Trim()

$classesDir = Join-Path $root 'build\classes-fast'
$testClassesDir = Join-Path $root 'build\test-classes-fast'
New-Item -ItemType Directory -Path $classesDir -Force | Out-Null
New-Item -ItemType Directory -Path $testClassesDir -Force | Out-Null

$previousPreference = $ErrorActionPreference

# ---- main sources ----------------------------------------------------------
$mainSources = @(Get-ChildItem -Path (Join-Path $root 'src\main\java') -Recurse -Filter *.java |
    ForEach-Object { $_.FullName })
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -cp $cp -d $classesDir @mainSources 2>&1 |
    ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
if ($LASTEXITCODE -ne 0) { throw "main javac failed with exit code $LASTEXITCODE" }

# ---- test sources ----------------------------------------------------------
$testSources = @(Get-ChildItem -Path (Join-Path $root 'src\test\java') -Recurse -Filter *.java |
    ForEach-Object { $_.FullName })
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -cp $cp -d $testClassesDir @testSources 2>&1 |
    ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
if ($LASTEXITCODE -ne 0) { throw "test javac failed with exit code $LASTEXITCODE" }

$failed = 0
foreach ($test in $TestClass) {
    Write-Host "[test-one] running $test"
    # Soot/SLF4J write harmless warnings to stderr; do not let the strict error
    # preference turn them into a failed run.
    $ErrorActionPreference = 'Continue'
    & java -cp $cp $test 2>&1 | ForEach-Object { Write-Host $_ }
    $ErrorActionPreference = $previousPreference
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[test-one] FAILED $test (exit $LASTEXITCODE)"
        $failed++
    }
}
if ($failed -gt 0) { exit 1 }
Write-Host '[test-one] PASS'
exit 0
