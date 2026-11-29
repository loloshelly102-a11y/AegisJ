#Requires -Version 5.1
<#
.SYNOPSIS
    Fast compile-only check of src/main/java (and optionally src/test/java).
.DESCRIPTION
    Runs javac against the same dependency classpath as build.ps1 but skips the
    dependency-staging / jar-packaging steps, which are the slow part. Used for the
    edit-compile-fix loop; scripts\build.ps1 remains the real build.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\typecheck.ps1
#>
param(
    [switch]$Tests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$repo = Join-Path $env:USERPROFILE '.m2\repository'
$asm = '9.7.1'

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

$picocli = Join-Path $repo 'info\picocli\picocli\4.7.6\picocli-4.7.6.jar'
if (Test-Path -LiteralPath $picocli) { $jarPaths += $picocli }
$cp = @($jarPaths) -join ';'

$outDir = Join-Path $root "build\typecheck-$PID"
Remove-Item -LiteralPath $outDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

$sources = @(Get-ChildItem -Path (Join-Path $root 'src\main\java') -Recurse -Filter *.java |
    ForEach-Object { $_.FullName })
if ($Tests) {
    $sources += @(Get-ChildItem -Path (Join-Path $root 'src\test\java') -Recurse -Filter *.java |
        ForEach-Object { $_.FullName })
}

$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -nowarn -cp $cp -d $outDir @sources 2>&1 |
    ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
$code = $LASTEXITCODE
Remove-Item -LiteralPath $outDir -Recurse -Force -ErrorAction SilentlyContinue
if ($code -ne 0) { Write-Host "[typecheck] FAIL exit=$code"; exit $code }
Write-Host "[typecheck] PASS ($($sources.Count) files)"
