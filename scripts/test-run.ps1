#Requires -Version 5.1
<#
.SYNOPSIS
    Compiles the main and test sources and runs one plain-Java test suite.
.DESCRIPTION
    Usage: scripts\test-run.ps1 <TestClassName> [extra JVM args...]
    Compiles src/main/java and src/test/java into build/classes-fast and
    build/test-classes-fast, then runs the named test class.
#>
param(
    [Parameter(Mandatory = $true)][string]$TestClass,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$JavaArgs
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$classesDir = Join-Path $root 'build\classes-fast'
$testClassesDir = Join-Path $root 'build\test-classes-fast'
$repo = Join-Path $env:USERPROFILE '.m2\repository'

function Resolve-CachedJar {
    param(
        [Parameter(Mandatory = $true)][string]$GroupId,
        [Parameter(Mandatory = $true)][string]$ArtifactId,
        [Parameter(Mandatory = $true)][string]$Version
    )
    $groupPath = $GroupId -replace '\.', '\'
    $exact = Join-Path $repo "$groupPath\$ArtifactId\$Version\$ArtifactId-$Version.jar"
    if (Test-Path -LiteralPath $exact) { return $exact }
    $artifactRoot = Join-Path $repo "$groupPath\$ArtifactId"
    if (Test-Path -LiteralPath $artifactRoot) {
        $candidates = Get-ChildItem -LiteralPath $artifactRoot -Recurse -Filter "$ArtifactId-*.jar" |
            Sort-Object -Property { [version](($_.BaseName -replace "^$ArtifactId-", '') -split '-')[0] } -Descending
        if ($candidates.Count -gt 0) { return $candidates[0].FullName }
    }
    throw "Missing cached dependency $GroupId`:$ArtifactId`:$Version under $repo"
}

$asm = '9.7.1'
$libDir = Join-Path $root 'lib'
$libJars = @()
if (Test-Path -LiteralPath $libDir) {
    $libJars = @(Get-ChildItem -LiteralPath $libDir -Filter *.jar -File |
        Sort-Object -Property Name | ForEach-Object { $_.FullName })
}
$depJars = @(
    (Resolve-CachedJar 'org.yaml' 'snakeyaml' '1.32')
    (Resolve-CachedJar 'org.ow2.asm' 'asm' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-tree' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-analysis' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-commons' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-util' $asm)
) + $libJars
$depCp = @($depJars) -join ';'

# ---- main sources ----------------------------------------------------------
if (Test-Path -LiteralPath $classesDir) { Remove-Item -LiteralPath $classesDir -Recurse -Force }
New-Item -ItemType Directory -Path $classesDir -Force | Out-Null
$mainSources = @(Get-ChildItem -Path (Join-Path $root 'src\main\java') -Recurse -Filter *.java |
    ForEach-Object { $_.FullName })
$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -cp $depCp -d $classesDir @mainSources 2>&1 |
    ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
if ($LASTEXITCODE -ne 0) { throw "main javac failed with exit code $LASTEXITCODE" }

# ---- test sources ----------------------------------------------------------
if (Test-Path -LiteralPath $testClassesDir) { Remove-Item -LiteralPath $testClassesDir -Recurse -Force }
New-Item -ItemType Directory -Path $testClassesDir -Force | Out-Null
$testSources = @(Get-ChildItem -Path (Join-Path $root 'src\test\java') -Recurse -Filter *.java |
    ForEach-Object { $_.FullName })
$testCp = (@($classesDir) + $depJars) -join ';'
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -cp $testCp -d $testClassesDir @testSources 2>&1 |
    ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
if ($LASTEXITCODE -ne 0) { throw "test javac failed with exit code $LASTEXITCODE" }

# ---- run -------------------------------------------------------------------
$runCp = (@($testClassesDir, $classesDir) + $depJars) -join ';'
Set-Content -Path (Join-Path $root 'build\test-cp.txt') -Value $runCp
if ($JavaArgs -and $JavaArgs.Count -gt 0) {
    & java -cp $runCp $TestClass @JavaArgs
} else {
    & java -cp $runCp $TestClass
}
exit $LASTEXITCODE
