#Requires -Version 5.1
<#
.SYNOPSIS
    Offline AegisJ build: javac --release 21 + jar, no Maven required.
.DESCRIPTION
    Compiles every src/main/java/**/*.java against the jars already cached in
    %USERPROFILE%\.m2\repository, then packages build/aegisj.jar with
    com.aegisj.AegisJ as the Main-Class. Cached dependency classes are staged
    into build/classes so the resulting jar is directly runnable with java -jar.
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$sourceRoot = Join-Path $root 'src\main\java'
# Compile into a per-process directory: other parallel subagents also build this
# repository and must not be able to delete our classes mid-compile or mid-jar.
$classesDir = Join-Path $root "build\classes-$PID"
$sharedClassesDir = Join-Path $root 'build\classes'
# A per-process staging directory keeps parallel builds from deleting each other's
# unpacked dependencies mid-copy.
$stageDir = Join-Path $root "build\deps-stage-$PID"
$jarPath = Join-Path $root "build\aegisj-$PID.jar"
$sharedJarPath = Join-Path $root 'build\aegisj.jar'
$repo = Join-Path $env:USERPROFILE '.m2\repository'

function Remove-DirWithRetry {
    param([Parameter(Mandatory = $true)][string]$Path)
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        }
        catch {
            Start-Sleep -Milliseconds 400
        }
    }
    # Last resort: leave a clearly-labelled stale directory rather than silently
    # compiling on top of it.
    throw "Cannot clear $Path after 50 attempts"
}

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
            $fallback = $candidates[0].FullName
            Write-Warning "$ArtifactId $Version is not cached; using $fallback"
            return $fallback
        }
    }
    throw "Missing cached dependency $GroupId`:$ArtifactId`:$Version under $repo"
}

# ITEM B: analysis/codegen jars live in lib/ (fetched by fetch-analysis-deps.ps1).
# ASM 9.7.1 stays in ~/.m2: Soot 4.6.0 uses the same version and the AegisJ emitters
# are compiled against it; ASM 9.9 (transitive from newer Soot) is not used.
$asm = '9.7.1'
$libDir = Join-Path $root 'lib'
$libJars = @()
if (Test-Path -LiteralPath $libDir) {
    $libJars = @(Get-ChildItem -LiteralPath $libDir -Filter *.jar -File |
        Sort-Object -Property Name | ForEach-Object { $_.FullName })
}
if ($libJars.Count -eq 0) {
    Write-Warning '[build] lib/ is empty: run scripts\fetch-analysis-deps.ps1 to enable the SOOT backend and Byte Buddy codegen'
}
$jarPaths = @(
    (Resolve-CachedJar 'org.yaml' 'snakeyaml' '1.32')
    (Resolve-CachedJar 'org.ow2.asm' 'asm' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-tree' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-analysis' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-commons' $asm)
    (Resolve-CachedJar 'org.ow2.asm' 'asm-util' $asm)
) + $libJars

# picocli is optional (see pom.xml); include it when present so the CLI works too.
$picocli = Join-Path $repo 'info\picocli\picocli\4.7.6\picocli-4.7.6.jar'
if (Test-Path -LiteralPath $picocli) {
    $jarPaths += $picocli
}

$cp = @($jarPaths) -join ';'
Write-Host "[build] classpath: $cp"

foreach ($tool in @('javac', 'jar')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required JDK tool '$tool' is not on PATH. Install a JDK 21 or newer."
    }
}

if (-not (Test-Path -LiteralPath $sourceRoot)) {
    throw "No sources at $sourceRoot"
}

Remove-DirWithRetry -Path $classesDir
New-Item -ItemType Directory -Path $classesDir -Force | Out-Null

$sources = @(Get-ChildItem -Path $sourceRoot -Recurse -Filter *.java | ForEach-Object { $_.FullName })
if ($sources.Count -eq 0) {
    throw "No .java files found under $sourceRoot"
}
Write-Host "[build] compiling $($sources.Count) source files with --release 21"
# javac notes (e.g. unchecked warnings in unrelated passes) write to stderr; with
# ErrorActionPreference=Stop PowerShell would otherwise abort on a successful compile.
$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& javac --release 21 -encoding UTF-8 -cp $cp -d $classesDir @sources 2>&1 | ForEach-Object { Write-Host $_ }
$ErrorActionPreference = $previousPreference
if ($LASTEXITCODE -ne 0) {
    throw "javac failed with exit code $LASTEXITCODE"
}

# Stage cached dependency classes into build/classes so java -jar works without -cp.
Remove-DirWithRetry -Path $stageDir
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
Push-Location -LiteralPath $stageDir
try {
    foreach ($dependency in $jarPaths) {
        & jar xf $dependency
        if ($LASTEXITCODE -ne 0) {
            throw "Cannot unpack $dependency"
        }
    }
}
finally {
    Pop-Location
}
Get-ChildItem -LiteralPath $stageDir -Force |
    Where-Object { $_.Name -ne 'META-INF' } |
    ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $classesDir -Recurse -Force }

$buildDir = Split-Path -Parent $jarPath
New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
if (Test-Path -LiteralPath $jarPath) {
    Remove-Item -LiteralPath $jarPath -Force
}
& jar --create --file $jarPath --main-class com.aegisj.AegisJ -C $classesDir .
if ($LASTEXITCODE -ne 0) {
    throw "jar failed with exit code $LASTEXITCODE"
}

Remove-DirWithRetry -Path $stageDir

# Publish this build's classes for other scripts. verify.ps1 reads the pointer so it
# always compiles against the exact tree this build produced, even if another
# parallel build touches the shared build\classes directory afterwards.
try {
    Remove-DirWithRetry -Path $sharedClassesDir
    Copy-Item -LiteralPath $classesDir -Destination $sharedClassesDir -Recurse -Force
}
catch {
    Write-Warning "[build] could not refresh shared build\classes: $($_.Exception.Message)"
}
try {
    Copy-Item -LiteralPath $jarPath -Destination $sharedJarPath -Force
}
catch {
    Write-Warning "[build] could not refresh shared build\aegisj.jar: $($_.Exception.Message)"
}
Set-Content -LiteralPath (Join-Path $root 'build\last-build-dir.txt') -Value $classesDir -Encoding UTF8

Write-Host "[build] PASS -> $sharedJarPath (classes: $classesDir)"
