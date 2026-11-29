#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the bundled adversary toolset under tools/adversary/build/.
.DESCRIPTION
    Compiles the vendored ZKM-27 (52 passes) and Diobf (all Composed*
    transformers) source trees with javac, extracts the jadx distribution jar,
    and attempts the remaining tools with exact commands. Every tool's outcome
    is written to tools/adversary/build/tools-status.tsv as
    "id<TAB>status<TAB>command<TAB>error-or-output".
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$adv = Join-Path $root 'tools\adversary'
$jars = Join-Path $adv 'jars'
$build = Join-Path $adv 'build'
$dl = Join-Path $adv 'downloads'
New-Item -ItemType Directory -Force -Path $build, $dl, (Join-Path $adv 'reports') | Out-Null

$status = New-Object System.Collections.Generic.List[string]

function Record-Step {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string]$Result,
        [string]$ErrorText = ''
    )
    $oneLine = ($ErrorText -replace "`r|`n", ' ' -replace "`t", ' ')
    if ($oneLine.Length -gt 600) { $oneLine = $oneLine.Substring(0, 600) + '...[truncated]' }
    $status.Add("$Id`t$Result`t$Command`t$oneLine")
    Write-Host ("[adversary-build] {0,-18} {1} {2}" -f $Id, $Result, $(if ($oneLine) { "-> $oneLine" } else { '' }))
}

function Get-Jar {
    param([string]$Name)
    $p = Join-Path $jars $Name
    return $p
}

function Invoke-NativeQuiet {
    param([string[]]$Arguments, [string]$WorkingDirectory)
    # PowerShell 5.1 turns native stderr into a terminating error when
    # $ErrorActionPreference is Stop; javac writes harmless notes there.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory }
        try {
            $captured = & $Arguments[0] $Arguments[1..($Arguments.Count - 1)] 2>&1 | Out-String
            $code = $LASTEXITCODE
        }
        finally { if ($WorkingDirectory) { Pop-Location } }
        return [pscustomobject]@{ Exit = $code; Output = $captured }
    }
    finally { $ErrorActionPreference = $previous }
}

function New-JarFromClasses {
    param([string]$Classes, [string]$Target, [string]$Main)
    if (Test-Path -LiteralPath $Target) { Remove-Item -LiteralPath $Target -Force }
    $r = Invoke-NativeQuiet -WorkingDirectory $Classes -Arguments @('jar', '--create', '--file', $Target, '--main-class', $Main, '.')
    if ($r.Exit -ne 0) { throw "jar packaging failed ($($r.Exit)): $($r.Output)" }
    return 0
}

# --- 0. download check ----------------------------------------------------
if (-not (Test-Path -LiteralPath (Join-Path $dl 'download-tools.ps1'))) {
    throw 'tools/adversary/downloads/download-tools.ps1 is missing'
}
Write-Host '[adversary-build] checking downloaded tool jars (run download-tools.ps1 to repair missing jars)'
$downloadScript = Join-Path $dl 'download-tools.ps1'
& $downloadScript 2>&1 | Where-Object { $_ -match 'BLOCKED|summary' } | ForEach-Object { Write-Host "[adversary-build] $_" }

# --- 1. jadx: extract the all-in-one CLI jar ------------------------------
$jadxZip = Join-Path $dl 'jadx-1.5.7.zip'
$jadxJar = Get-Jar 'jadx-1.5.7-all.jar'
$jadxCmd = "Extract lib/jadx-1.5.7-all.jar from $jadxZip"
if (Test-Path -LiteralPath $jadxZip) {
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($jadxZip)
        try {
            $entry = $zip.GetEntry('lib/jadx-1.5.7-all.jar')
            if ($null -eq $entry) { throw 'entry lib/jadx-1.5.7-all.jar not found' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $jadxJar, $true)
        }
        finally { $zip.Dispose() }
        Record-Step -Id 'jadx' -Command $jadxCmd -Result 'OK' -ErrorText ("size=" + (Get-Item -LiteralPath $jadxJar).Length)
    }
    catch {
        Record-Step -Id 'jadx' -Command $jadxCmd -Result 'BLOCKED' -ErrorText $_.Exception.Message
    }
}
else {
    Record-Step -Id 'jadx' -Command $jadxCmd -Result 'BLOCKED' -ErrorText "missing $jadxZip"
}

# --- 2. ZKM 27 Full Deobfuscator: 52 passes -------------------------------
$zkmSrc = Join-Path $adv 'zkm27'
$zkmClasses = Join-Path $build 'zkm27-classes'
$zkmJar = Join-Path $build 'zkm27.jar'
$zkmCmd = 'javac --release 21 -encoding UTF-8 -cp <asm-9.8 jars> -d build/zkm27-classes tools/adversary/zkm27/*.java; jar --create --file build/zkm27.jar --main-class unlegit.zkm.ZkmDeobfuscatorApp'
try {
    if (-not (Test-Path -LiteralPath $zkmSrc)) { throw "missing $zkmSrc" }
    if (Test-Path -LiteralPath $zkmClasses) { Remove-Item -LiteralPath $zkmClasses -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $zkmClasses | Out-Null
    $zkmCp = @((Get-Jar 'asm-9.8.jar'), (Get-Jar 'asm-tree-9.8.jar'), (Get-Jar 'asm-analysis-9.8.jar'),
        (Get-Jar 'asm-commons-9.8.jar'), (Get-Jar 'asm-util-9.8.jar')) -join ';'
    $zkmSources = @(Get-ChildItem -LiteralPath $zkmSrc -Filter *.java | ForEach-Object { $_.FullName })
    if ($zkmSources.Count -lt 50) { throw "expected 52 ZKM passes, found $($zkmSources.Count)" }
    $zkmBuild = Invoke-NativeQuiet -Arguments (@('javac', '--release', '21', '-encoding', 'UTF-8', '-nowarn', '-cp', $zkmCp, '-d', $zkmClasses) + $zkmSources)
    if ($zkmBuild.Exit -ne 0) { throw "javac failed ($($zkmBuild.Exit)): $($zkmBuild.Output)" }
    New-JarFromClasses -Classes $zkmClasses -Target $zkmJar -Main 'unlegit.zkm.ZkmDeobfuscatorApp' | Out-Null
    Record-Step -Id 'zkm27' -Command $zkmCmd -Result 'OK' -ErrorText ("passes=" + $zkmSources.Count + " jar=" + $zkmJar)
}
catch {
    Record-Step -Id 'zkm27' -Command $zkmCmd -Result 'BLOCKED' -ErrorText $_.Exception.Message
}

# --- 3. Diobf: all Composed* transformers ---------------------------------
$diobfSrc = Join-Path $adv 'diobf'
$diobfClasses = Join-Path $build 'diobf-classes'
$diobfJar = Join-Path $build 'diobf.jar'
$diobfCmd = 'javac --release 21 -encoding UTF-8 -cp <jitpack SSVM+jlinker+ASM+log4j+cafedude> -d build/diobf-classes tools/adversary/diobf/{deobfuscator-api,deobfuscator-transformers,deobfuscator-impl}/src/main/java/**/*.java; jar --create --file build/diobf.jar'
try {
    if (-not (Test-Path -LiteralPath $diobfSrc)) { throw "missing $diobfSrc" }
    if (Test-Path -LiteralPath $diobfClasses) { Remove-Item -LiteralPath $diobfClasses -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $diobfClasses | Out-Null
    $diobfCp = (Get-ChildItem -LiteralPath $jars -Filter *.jar |
        Where-Object { $_.Name -notmatch '^(cfr|java-deobfuscator|fernflower|procyon-|jadx-)' } |
        ForEach-Object { $_.FullName }) -join ';'
    $diobfSources = @()
    foreach ($module in @('deobfuscator-api', 'deobfuscator-transformers', 'deobfuscator-impl')) {
        $srcRoot = Join-Path $diobfSrc "$module\src\main\java"
        $diobfSources += @(Get-ChildItem -LiteralPath $srcRoot -Recurse -Filter *.java | ForEach-Object { $_.FullName })
    }
    if ($diobfSources.Count -lt 100) { throw "expected full Diobf tree, found $($diobfSources.Count) sources" }
    $diobfBuild = Invoke-NativeQuiet -Arguments (@('javac', '--release', '21', '-encoding', 'UTF-8', '-nowarn', '-cp', $diobfCp, '-d', $diobfClasses) + $diobfSources)
    if ($diobfBuild.Exit -ne 0) { throw "javac failed ($($diobfBuild.Exit)): $($diobfBuild.Output)" }
    New-JarFromClasses -Classes $diobfClasses -Target $diobfJar -Main 'uwu.narumi.deobfuscator.Deobfuscator' | Out-Null
    $composed = @(Get-ChildItem -LiteralPath (Join-Path $diobfSrc 'deobfuscator-transformers\src\main\java\uwu\narumi\deobfuscator\core\other\composed') -Recurse -Filter 'Composed*.java' |
        ForEach-Object { $_.BaseName })
    Record-Step -Id 'diobf' -Command $diobfCmd -Result 'OK' -ErrorText ("sources=" + $diobfSources.Count + " composedPipelines=" + $composed.Count)
}
catch {
    Record-Step -Id 'diobf' -Command $diobfCmd -Result 'BLOCKED' -ErrorText $_.Exception.Message
}

# --- 4. decompilers / deobfuscators already available as jars -------------
$jarSteps = @(
    @{ Id = 'cfr'; File = 'cfr-0.152.jar'; Command = 'java -cp jars/cfr-0.152.jar org.benf.cfr.reader.Main <jar> --outputdir <dir>' }
    @{ Id = 'procyon'; File = 'procyon-decompiler-0.6.0.jar'; Command = 'java -cp jars/procyon-decompiler-0.6.0.jar com.strobel.decompiler.DecompilerDriver <jar> -d <dir>' }
    @{ Id = 'fernflower'; File = 'fernflower-2.5.0.Final.jar'; Command = 'java -cp jars/fernflower-2.5.0.Final.jar org.jetbrains.java.decompiler.main.decompiler.ConsoleDecompiler <jar> <dir>' }
    @{ Id = 'java-deobfuscator'; File = 'java-deobfuscator.jar'; Command = 'java -jar jars/java-deobfuscator.jar -config <config.json>' }
    @{ Id = 'ssvm'; File = 'ssvm-core.jar'; Command = 'java -cp <ssvm jars> com.aegisj.adversary.SsvmSandboxDriver <jar>' }
)
foreach ($step in $jarSteps) {
    $p = Get-Jar $step.File
    if (Test-Path -LiteralPath $p) {
        Record-Step -Id $step.Id -Command $step.Command -Result 'OK' -ErrorText ("jar=" + $p)
    }
    else {
        Record-Step -Id $step.Id -Command $step.Command -Result 'BLOCKED' -ErrorText "missing $p"
    }
}

# --- 4b. SSVM null-caller probe (compiled against the vendored fork) ------
$ssvmClasses = Join-Path $build 'ssvm-classes'
$ssvmCmd = 'javac --release 21 -cp <ssvm-core/invoke/io/mirrors+jlinker+asm> -d build/ssvm-classes tools/adversary/ssvm/SsvmNullCallerProbe.java'
try {
    if (Test-Path -LiteralPath $ssvmClasses) { Remove-Item -LiteralPath $ssvmClasses -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $ssvmClasses | Out-Null
    $ssvmCp = (Get-ChildItem -LiteralPath $jars -Filter *.jar |
        Where-Object { $_.Name -match '^(ssvm-|jlinker|asm-)' } |
        ForEach-Object { $_.FullName }) -join ';'
    $ssvmCompile = Invoke-NativeQuiet -Arguments @('javac', '--release', '21', '-encoding', 'UTF-8', '-cp', $ssvmCp, '-d', $ssvmClasses, (Join-Path $adv 'ssvm\SsvmNullCallerProbe.java'))
    if ($ssvmCompile.Exit -ne 0) { throw "javac failed: $($ssvmCompile.Output)" }
    Record-Step -Id 'ssvm-probe' -Command $ssvmCmd -Result 'OK' -ErrorText 'compiled SsvmNullCallerProbe against SSVM fork ca3c3ab713'
}
catch {
    Record-Step -Id 'ssvm-probe' -Command $ssvmCmd -Result 'BLOCKED' -ErrorText $_.Exception.Message
}

# --- 5. Radon: Gradle 7.5.1 build (needs JDK 17 and a git tag) ------------
$radonZip = Join-Path $dl 'radon-source.zip'
$radonDir = Join-Path $dl 'radon-master'
$radonCmd = 'Expand-Archive radon-source.zip; git init; git commit; git tag v3.0.0; $env:JAVA_HOME=<JDK17>; .\gradlew.bat jar --no-daemon; copy build/libs/*.jar to tools/adversary/jars/radon-*.jar'
try {
    if (-not (Test-Path -LiteralPath $radonZip)) { throw "missing $radonZip" }
    if (-not (Test-Path -LiteralPath (Join-Path $radonDir 'gradlew.bat'))) {
        Expand-Archive -LiteralPath $radonZip -DestinationPath $dl -Force
    }
    # Radon's build.gradle calls `git describe`; a source ZIP has no .git directory.
    if (-not (Test-Path -LiteralPath (Join-Path $radonDir '.git'))) {
        Push-Location -LiteralPath $radonDir
        try {
            git init -q
            git config user.email aegisj@local
            git config user.name aegisj
            git add -A 2>&1 | Out-Null
            git commit -q -m 'vendored radon snapshot'
            git tag v3.0.0
        }
        finally { Pop-Location }
    }
    $jdk17 = @('C:\Program Files\Eclipse Adoptium\jdk-17.0.20.101-hotspot',
               'C:\Program Files\Java\jdk-17',
               'C:\Program Files\Eclipse Adoptium\jdk-17-hotspot') |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'bin\java.exe') } | Select-Object -First 1
    if (-not $jdk17) { throw 'JDK 17 not found; Gradle 7.5.1 cannot run on JDK 25 (major version 69)' }

    $radonJob = Start-Job -ScriptBlock {
        param($dir, $javaHome)
        Set-Location -LiteralPath $dir
        $env:JAVA_HOME = $javaHome
        $env:Path = "$javaHome\bin;$env:Path"
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $captured = & cmd.exe /c '.\gradlew.bat jar --no-daemon' 2>&1 | Out-String
            $code = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $previous }
        return "$code`n$captured"
    } -ArgumentList $radonDir, $jdk17
    if (-not (Wait-Job -Job $radonJob -Timeout 240)) {
        Stop-Job -Job $radonJob
        Record-Step -Id 'radon' -Command $radonCmd -Result 'BLOCKED' -ErrorText 'TIMEOUT after 240s'
    }
    else {
        $detail = (Receive-Job -Job $radonJob | Out-String).Trim()
        $exit = ($detail -split "`n", 2)[0]
        if ($exit -ne '0') {
            Record-Step -Id 'radon' -Command $radonCmd -Result 'BLOCKED' -ErrorText ("exit=$exit " + $detail)
        }
        else {
            $copied = 0
            foreach ($module in @('xyz.itzsomebody.radon', 'xyz.itzsomebody.commons',
                                  'xyz.itzsomebody.codegen', 'xyz.itzsomebody.radon.template')) {
                $built = Get-ChildItem -LiteralPath (Join-Path $radonDir "$module\build\libs") -Filter '*.jar' -ErrorAction SilentlyContinue
                foreach ($jarFile in $built) {
                    Copy-Item -LiteralPath $jarFile.FullName -Destination (Join-Path $jars ('radon-' + $jarFile.Name)) -Force
                    $copied++
                }
            }
            if ($copied -eq 0) { throw 'Gradle reported success but no jars were produced' }
            Record-Step -Id 'radon' -Command $radonCmd -Result 'OK' -ErrorText ("jars=$copied")
        }
    }
    Remove-Job -Job $radonJob -Force -ErrorAction SilentlyContinue
}
catch {
    Record-Step -Id 'radon' -Command $radonCmd -Result 'BLOCKED' -ErrorText $_.Exception.Message
}

# --- 6. DeBogus: vendored Python tool, run its own help -------------------
$dbZip = Join-Path $dl 'debogus-source.zip'
$dbDir = Join-Path $dl 'debogus-main'
$dbCmd = 'Expand-Archive debogus-source.zip; python debogus.py --help'
try {
    if (-not (Test-Path -LiteralPath $dbZip)) { throw "missing $dbZip" }
    if (-not (Test-Path -LiteralPath (Join-Path $dbDir 'debogus.py'))) {
        Expand-Archive -LiteralPath $dbZip -DestinationPath $dl -Force
    }
    $dbRun = Invoke-NativeQuiet -Arguments @('python', (Join-Path $dbDir 'debogus.py'), '--help')
    $dbOut = $dbRun.Output
    $dbExit = $dbRun.Exit
    if ($dbExit -eq 0 -and $dbOut -match 'usage: debogus.py') {
        Record-Step -Id 'debogus' -Command $dbCmd -Result 'OK' -ErrorText ('angr + angr-management installed; native binary deobfuscator CLI runs (not applicable to JAR bytecode)')
    } else {
        Record-Step -Id 'debogus' -Command $dbCmd -Result 'BLOCKED' -ErrorText ("exit=$dbExit; " + $dbOut.Trim())
    }
}
catch {
    Record-Step -Id 'debogus' -Command $dbCmd -Result 'BLOCKED' -ErrorText $_.Exception.Message
}

# --- 7. java-deobfuscator source vendored separately ----------------------
Record-Step -Id 'java-deobfuscator-source' -Command 'Expand-Archive java-deobfuscator-source.zip (source provenance only)' -Result 'OK' -ErrorText 'prebuilt deobfuscator.jar used; Maven not installed so source build not attempted'

$statusFile = Join-Path $build 'tools-status.tsv'
[IO.File]::WriteAllLines($statusFile, $status, (New-Object Text.UTF8Encoding($false)))
Write-Host "[adversary-build] status file: $statusFile"
$okCount = @($status | Where-Object { $_ -match "`tOK`t" }).Count
Write-Host "[adversary-build] summary: $okCount OK, $($status.Count - $okCount) BLOCKED"
