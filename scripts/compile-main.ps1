#Requires -Version 5.1
<#
.SYNOPSIS
    Fast main-source compile for iteration. No dependency staging, no JAR packaging.
.DESCRIPTION
    Compiles src/main/java/**/*.java into build/classes-fast and writes the resulting
    classpath into build/main-cp.txt. scripts/build.ps1 remains the authoritative build;
    this script only exists so a test iteration does not have to unpack every dependency
    JAR again.
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$sourceRoot = Join-Path $root 'src\main\java'
$classesDir = Join-Path $root 'build\classes-fast'
$repo = Join-Path $env:USERPROFILE '.m2\repository'

function Resolve-CachedJar {
    param(
        [Parameter(Mandatory = $true)][string]$GroupId,
        [Parameter(Mandatory = $true)][string]$ArtifactId,
        [Parameter(Mandatory = $true)][string]$Version
    )
    $groupPath = $GroupId -replace '\.', '\'
    $exact = Join-Path $repo "$groupPath\$ArtifactId\$Version\$ArtifactId-$Version.jar"
    if (Test-Path -LiteralPath $exact) {
        return $exact
    }
    $artifactRoot = Join-Path $repo "$groupPath\$ArtifactId"
    if (Test-Path -LiteralPath $artifactRoot) {
        $candidates = Get-ChildItem -LiteralPath $artifactRoot -Recurse -Filter "$ArtifactId-*.jar" |
            Sort-Object -Property { [version](($_.BaseName -replace "^$ArtifactId-", '') -split '-')[0] } -Descending
        if ($candidates.Count -gt 0) {
            Write-Warning "$ArtifactId $Version is not cached; using $($candidates[0].FullName)"
            return $candidates[0].FullName
        }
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
$jarPaths = @(
    (Resolve-CachedJar 'org.yaml' 'snakeyaml' '1.32')
    (Resolve-CachedJar 'org.ow2.asm' 'asm' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-tree' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-analysis' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-commons' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-util' $asm)
) + $libJars

if (Test-Path -LiteralPath $classesDir) {
    Remove-Item -LiteralPath $classesDir -Recurse -Force
}
New-Item -ItemType Directory -Path $classesDir -Force | Out-Null

$sources = @(Get-ChildItem -Path $sourceRoot -Recurse -Filter *.java | ForEach-Object { $_.FullName })
$cp = @($jarPaths) -join ';'
$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -cp $cp -d $classesDir @sources 2>&1 | ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
if ($LASTEXITCODE -ne 0) {
    throw "javac failed with exit code $LASTEXITCODE"
}
Set-Content -Path (Join-Path $root 'build\main-cp.txt') -Value $cp
Write-Host "[compile-main] PASS -> $classesDir"
