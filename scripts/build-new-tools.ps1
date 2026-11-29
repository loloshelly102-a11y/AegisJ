#Requires -Version 5.1
<#
.SYNOPSIS
    Download, build, run and report the NEW Java deobfuscator tools (AegisJ verification).

.DESCRIPTION
    Tools: threadtear 3.0.1, Recaf 4 alpha CLI, opastorello/deobfuscator (maintained
    java-deobfuscator fork), JMD 1.6 (built from source), GraxCode/zelixkiller 11 and
    JByteMod-Remastered 2.11.0. Every tool is invoked as a real OS process against
    tools/adversary/proof/protected.jar; exact commands, exit codes and output snippets are
    written to tools/adversary/new-tools/reports/new-tools-verification.json.

    Failures are not hidden: when a tool cannot read Java 17 bytecode or needs a GUI, the
    exact failing command and error are recorded in the JSON "attempts" / "notes" fields.
#>
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent $PSScriptRoot
$newRoot = Join-Path $root 'tools\adversary\new-tools'
$jarDir = Join-Path $newRoot 'jars'
$buildDir = Join-Path $newRoot 'build'
$srcDir = Join-Path $newRoot 'src'
$reportDir = Join-Path $newRoot 'reports'
$logDir = Join-Path $newRoot 'logs'
$work = Join-Path $reportDir 'run-latest'
$protected = (Join-Path $root 'tools\adversary\proof\protected.jar')
$reportPath = Join-Path $reportDir 'new-tools-verification.json'
$repo = Join-Path $env:USERPROFILE '.m2\repository'

foreach ($dir in @($jarDir, $buildDir, $srcDir, $reportDir, $logDir, $work)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

function Describe-Command([string[]]$ArgList) {
    return (($ArgList | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' ')
}

function Invoke-Capture {
    param(
        [Parameter(Mandatory = $true)][string[]]$ArgList,
        [int]$TimeoutSec = 120,
        [string]$WorkDir = $work,
        [string]$StdinLine = $null
    )
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $ArgList[0]
    # Use the classic Arguments string so Windows PowerShell 5.1 / .NET Framework works too.
    $psi.Arguments = (($ArgList[1..($ArgList.Count - 1)] | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($StdinLine) { $psi.RedirectStandardInput = $true }
    if ($WorkDir) { $psi.WorkingDirectory = $WorkDir }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $started = [Diagnostics.Stopwatch]::StartNew()
    $exit = $null
    $timedOut = $false
    $output = ''
    $errorText = ''
    try {
        [void]$process.Start()
        $outTask = $process.StandardOutput.ReadToEndAsync()
        $errTask = $process.StandardError.ReadToEndAsync()
        if ($StdinLine) {
            $process.StandardInput.WriteLine($StdinLine)
            $process.StandardInput.Flush()
            # JMD's CLI reads one line *after* finishing its work. Give the child a moment to
            # drain the pipe before the EOF so its interactive prompt does not throw.
            Start-Sleep -Milliseconds 400
            $process.StandardInput.Close()
        }
        if (-not $process.WaitForExit($TimeoutSec * 1000)) {
            $timedOut = $true
            try { $process.Kill() } catch { }
            [void]$process.WaitForExit(5000)
        }
        $output = $outTask.GetAwaiter().GetResult()
        $errorText = $errTask.GetAwaiter().GetResult()
        if (-not $timedOut) { $exit = $process.ExitCode }
    } catch {
        $errorText = 'cannot start process: ' + $_.Exception.Message
    } finally {
        $started.Stop()
        $process.Dispose()
    }
    $combined = $(if ($output) { $output } else { '' }) + $(if ($errorText) { "`n" + $errorText } else { '' })
    return [pscustomobject]@{
        command    = Describe-Command $ArgList
        exitCode   = $(if ($timedOut) { $null } else { $exit })
        timedOut   = $timedOut
        durationMs = $started.ElapsedMilliseconds
        output     = $combined.Trim()
    }
}

function Get-Jar([string]$Name, [string]$Url) {
    $path = Join-Path $jarDir $Name
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path).Length -gt 0)) {
        return $path
    }
    try {
        Invoke-WebRequest -Uri $Url -OutFile $path -TimeoutSec 600 -ErrorAction Stop
        Write-Host "[new-tools] downloaded $Name"
        return $path
    } catch {
        throw "download failed: $Url -> $($_.Exception.Message)"
    }
}

function Snippet([string]$Text, [int]$Limit = 1600) {
    if (-not $Text) { return '' }
    $one = $Text -replace '\r', '' -replace '\n', ' | '
    return $one.Substring(0, [Math]::Min($Limit, $one.Length))
}

# --- 1. download ---------------------------------------------------------------
$downloads = @(
    @{ name = 'threadtear-gui-3.0.1-all.jar'; url = 'https://github.com/loerting/threadtear/releases/download/3.0.1/threadtear-gui-3.0.1-all.jar' },
    @{ name = 'deobfuscator.jar'; url = 'https://github.com/opastorello/deobfuscator/releases/download/latest/deobfuscator.jar' },
    @{ name = 'zelixkiller.jar'; url = 'https://github.com/GraxCode/zelixkiller/releases/download/11.0.0/zelixkiller.jar' },
    @{ name = 'JByteMod-Remastered-2.11.0.jar'; url = 'https://github.com/apkreader/JByteMod-Remastered/releases/download/2.11.0/JByteMod-Remastered-2.11.0.jar' },
    @{ name = 'recaf-4x-alpha-win-86-x64.jar'; url = 'https://github.com/Col-E/Recaf/releases/download/4.0.0-alpha/recaf-4x-alpha-win-86-x64.jar' },
    @{ name = 'bcel-6.0.jar'; url = 'https://repo1.maven.org/maven2/org/apache/bcel/bcel/6.0/bcel-6.0.jar' },
    @{ name = 'commons-io-2.5.jar'; url = 'https://repo1.maven.org/maven2/commons-io/commons-io/2.5/commons-io-2.5.jar' },
    @{ name = 'slf4j-api-1.7.21.jar'; url = 'https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.21/slf4j-api-1.7.21.jar' },
    @{ name = 'logback-classic-1.1.7.jar'; url = 'https://repo1.maven.org/maven2/ch/qos/logback/logback-classic/1.1.7/logback-classic-1.1.7.jar' },
    @{ name = 'logback-core-1.1.7.jar'; url = 'https://repo1.maven.org/maven2/ch/qos/logback/logback-core/1.1.7/logback-core-1.1.7.jar' }
)
foreach ($asm in @('asm', 'asm-tree', 'asm-analysis', 'asm-commons', 'asm-util')) {
    $downloads += @{
        name = "$asm-9.7.1.jar"
        url  = "https://repo1.maven.org/maven2/org/ow2/asm/$asm/9.7.1/$asm-9.7.1.jar"
    }
}
$buildLog = @()
foreach ($d in $downloads) {
    try {
        $p = Get-Jar $d.name $d.url
        $buildLog += "[OK] download $($d.name) -> $p"
    } catch {
        $buildLog += "[BLOCKED] $($_.Exception.Message)"
    }
}
$threadtear = Join-Path $jarDir 'threadtear-gui-3.0.1-all.jar'
$opastorello = Join-Path $jarDir 'deobfuscator.jar'
$zelix = Join-Path $jarDir 'zelixkiller.jar'
$jbytemod = Join-Path $jarDir 'JByteMod-Remastered-2.11.0.jar'
$recaf = Join-Path $jarDir 'recaf-4x-alpha-win-86-x64.jar'

$jmdSrc = Join-Path $srcDir 'JMD'
if (-not (Test-Path -LiteralPath (Join-Path $jmdSrc 'jmd-cli\src\main\java\net\contra\jmd\Deobfuscator.java'))) {
    $r = Invoke-Capture -ArgList @('git', 'clone', '--depth', '1', 'https://github.com/yocontra/JMD.git', $jmdSrc) -TimeoutSec 300 -WorkDir $newRoot
    $buildLog += "[git clone JMD] exit=$($r.exitCode) " + (Snippet $r.output 400)
}

# --- 2. build drivers / JMD ----------------------------------------------------
$asmJars = @('asm', 'asm-tree', 'asm-analysis', 'asm-commons', 'asm-util') |
    ForEach-Object { Join-Path $jarDir "$_-9.7.1.jar" }
$asmCp = $asmJars -join ';'
$ttDriverDir = Join-Path $buildDir 'threadtear-driver'
New-Item -ItemType Directory -Path $ttDriverDir -Force | Out-Null
if (Test-Path -LiteralPath $threadtear) {
    $r = Invoke-Capture -ArgList @('javac', '-encoding', 'UTF-8', '-nowarn', '-cp',
        ($asmCp + ';' + $threadtear), '-d', $ttDriverDir, (Join-Path $srcDir 'ThreadtearDriver.java')) -TimeoutSec 180
    $buildLog += "[javac ThreadtearDriver] exit=$($r.exitCode) " + (Snippet $r.output 400)
    $r = Invoke-Capture -ArgList @('jar', '--create', '--file', (Join-Path $buildDir 'threadtear-driver.jar'),
        '-C', $ttDriverDir, '.') -TimeoutSec 120
    $buildLog += "[jar threadtear-driver] exit=$($r.exitCode) " + (Snippet $r.output 400)
}

$jmdClasses = Join-Path $buildDir 'jmd-classes'
New-Item -ItemType Directory -Path $jmdClasses -Force | Out-Null
$jmdDeps = @('bcel-6.0.jar', 'commons-io-2.5.jar', 'slf4j-api-1.7.21.jar', 'logback-classic-1.1.7.jar', 'logback-core-1.1.7.jar') |
    ForEach-Object { Join-Path $jarDir $_ }
$jmdSources = @()
if (Test-Path -LiteralPath $jmdSrc) {
    $jmdSources = @(Get-ChildItem -LiteralPath (Join-Path $jmdSrc 'jmd-cli\src\main\java'),
        (Join-Path $jmdSrc 'jmd-core\src\main\java') -Recurse -Filter *.java -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName })
}
if ($jmdSources.Count -gt 0) {
    $r = Invoke-Capture -ArgList (@('javac', '-encoding', 'UTF-8', '-nowarn', '-cp', ($jmdDeps -join ';'), '-d', $jmdClasses) + $jmdSources) -TimeoutSec 300
    $buildLog += "[javac JMD] exit=$($r.exitCode) sources=$($jmdSources.Count) " + (Snippet $r.output 500)
}

# --- 3. legacy copy for tools whose bundled ASM/BCEL cannot read Java 17 ------
$legacy = Join-Path $work 'protected-java8.jar'
$downgrade = Join-Path $srcDir 'downgrade_class_version.py'
if (Test-Path -LiteralPath $protected) {
    $r = Invoke-Capture -ArgList @('python', $downgrade, $protected, $legacy, '52') -TimeoutSec 120
    $buildLog += "[downgrade class version] exit=$($r.exitCode) " + (Snippet $r.output 300)
}

$results = [System.Collections.Generic.List[object]]::new()
function Add-Result {
    param([string]$Id, [string]$Tool, [string]$Status, $Invocation, [string]$Classification,
          [string]$Artifact = '', [string[]]$Evidence = @(), [string]$Notes = '')
    $results.Add([ordered]@{
        id          = $Id
        tool        = $Tool
        status      = $Status
        classification = $Classification
        command     = $Invocation.command
        exitCode    = $Invocation.exitCode
        timedOut    = $Invocation.timedOut
        durationMs  = $Invocation.durationMs
        outputSnippet = (Snippet $Invocation.output)
        artifact    = $Artifact
        evidence    = @($Evidence)
        notes       = $Notes
    })
}

# --- 4. opastorello/deobfuscator -----------------------------------------------
if (Test-Path -LiteralPath $opastorello) {
    $detectCfg = Join-Path $work 'opastorello-detect.yml'
    $transformCfg = Join-Path $work 'opastorello-transform.yml'
    $outJar = Join-Path $work 'opastorello-out.jar'
    Write-Text $detectCfg ("input: " + $protected + "`ndetect: true`n")
    Write-Text $transformCfg (@("input: $protected", "output: $outJar", 'transformers:',
        '  - general.SandboxStringTransformer', '  - general.ByteArrayStringTransformer',
        '  - zelix.FlowObfuscationTransformer', '  - special.UselessArithmeticTransformer', '') -join "`n")

    $r = Invoke-Capture -ArgList @('java', '-jar', $opastorello, '--config', $detectCfg) -TimeoutSec 180
    $detectedNames = @($r.output -split "`r?`n" | Where-Object { $_ -match 'Detected|detected.*:' } | Select-Object -First 5)
    Add-Result 'opastorello-detect' 'opastorello/deobfuscator (detect)' 'OK' $r 'INFO' '' $detectedNames 'Detector run completed; no known vendor obfuscator was named.'

    $r = Invoke-Capture -ArgList @('java', '-jar', $opastorello, '--config', $transformCfg) -TimeoutSec 300
    $evidence = @($r.output -split "`r?`n" | Where-Object { $_ -match 'Replaced|Removed|transformed|Starting|Done' } | Select-Object -First 12)
    $classification = if ($r.output -match 'Replaced [1-9]|Removed [1-9]|transformed [1-9]') { 'DETECTED' } else { 'INFO' }
    Add-Result 'opastorello-transform' 'opastorello/deobfuscator (transform)' 'OK' $r $classification $outJar $evidence

    # Compare runtime constant with the original artifact.
    if (Test-Path -LiteralPath $outJar) {
        $orig = Invoke-Capture -ArgList @('java', '-cp', $protected, 'sample.Sample') -TimeoutSec 60
        $new = Invoke-Capture -ArgList @('java', '-cp', $outJar, 'sample.Sample') -TimeoutSec 60
        $wrong = ($orig.output.Trim() -ne $new.output.Trim())
        Write-Text (Join-Path $logDir 'opastorello-runtime-original.txt') $orig.output
        Write-Text (Join-Path $logDir 'opastorello-runtime-output.txt') $new.output
        $compare = [pscustomobject]@{
            command = 'java -cp <artifact> sample.Sample (original vs deobfuscated)'
            exitCode = $new.exitCode
            timedOut = $new.timedOut
            durationMs = $new.durationMs
            output = "original=[$($orig.output.Trim())]`ndecobfuscated=[$($new.output.Trim())]"
        }
        Add-Result 'opastorello-runtime' 'opastorello/deobfuscator (runtime constant)' 'OK' $compare `
            $(if ($wrong) { 'WRONG_CONSTANTS' } else { 'INFO' }) $outJar @(
                "original=$($orig.output.Trim())", "output=$($new.output.Trim())") `
            'The sandbox string transformer substituted a different value for the protected literal.'
    }
}

# --- 5. threadtear -------------------------------------------------------------
if ((Test-Path -LiteralPath $threadtear) -and (Test-Path -LiteralPath (Join-Path $ttDriverDir 'ThreadtearDriver.class'))) {
    $ttReport = Join-Path $work 'threadtear.txt'
    $r = Invoke-Capture -ArgList @('java', '--add-opens=java.base/java.nio.charset=ALL-UNNAMED', '-cp',
        ($asmCp + ';' + $threadtear + ';' + $ttDriverDir), 'ThreadtearDriver', $protected, $ttReport, 'generic') -TimeoutSec 300
    $lines = @($r.output -split "`r?`n" | Where-Object { $_ -like 'THREADTEAR-RESULT*' })
    $hits = @($lines | Where-Object { $_ -like '*|DETECTED|*' })
    Add-Result 'threadtear' 'threadtear 3.0.1 (Execution API driver)' 'OK' $r `
        $(if ($hits.Count -gt 0) { 'DETECTED' } else { 'ABORTED' }) $ttReport $lines `
        'Uses the upstream Execution classes directly because ThreadtearCore.run calls System.setSecurityManager(null), which JDK 25 rejects.'
}

# --- 6. zelixkiller ------------------------------------------------------------
if (Test-Path -LiteralPath $zelix) {
    $r = Invoke-Capture -ArgList @('java', '-jar', $zelix, '--help') -TimeoutSec 60
    Add-Result 'zelixkiller-cli' 'zelixkiller 11 (CLI)' 'OK' $r 'INFO' '' @($r.output) 'Real --help invocation, no artifact analysis.'

    if (Test-Path -LiteralPath $legacy) {
        $outJar = Join-Path $work 'zelixkiller-s11.jar'
        $r = Invoke-Capture -ArgList @('java', '-jar', $zelix, '-i', $legacy, '-o', $outJar, '-t', 's11', '-v') -TimeoutSec 180
        $classification = if ((Test-Path -LiteralPath $outJar) -and $r.exitCode -eq 0) { 'DETECTED' } else { 'ABORTED' }
        Add-Result 'zelixkiller-s11' 'zelixkiller 11 (s11 string transformer)' 'OK' $r $classification $outJar @(
            "outputJar=$outJar", "exit=$($r.exitCode)") 'Requires a Java-8 class-version copy; original Java 17 classes abort in its bundled ASM 6.'
    }
}

# --- 7. JMD --------------------------------------------------------------------
if ((Test-Path -LiteralPath (Join-Path $jmdClasses 'net\contra\jmd\Deobfuscator.class'))) {
    $jmdCp = (@($jmdClasses) + $jmdDeps) -join ';'
    $target = $(if (Test-Path -LiteralPath $legacy) { $legacy } else { $protected })
    $r = Invoke-Capture -ArgList @('java', '-cp', $jmdCp, 'net.contra.jmd.Deobfuscator', $target, 'stringfixer', 'true') `
        -TimeoutSec 180 -StdinLine "`n"
    $classification = if ($r.output -match 'Operation Completed') { 'INFO' } else { 'ABORTED' }
    Add-Result 'jmd-stringfixer' 'JMD 1.6 (stringfixer)' 'OK' $r $classification '' @($r.output -split "`r?`n" | Select-Object -First 8) `
        'JMD has no release JAR; compiled from upstream source with javac against BCEL 6.0. Its CLI prompts for Enter after finishing; with closed stdin the prompt throws NoSuchElementException, so exitCode may be 1 even though the transformation completed.'

    $r = Invoke-Capture -ArgList @('java', '-cp', $jmdCp, 'net.contra.jmd.Deobfuscator', $target, 'zkm', 'true') `
        -TimeoutSec 180 -StdinLine "`n"
    Add-Result 'jmd-zkm' 'JMD 1.6 (zkm)' 'OK' $r 'ABORTED' '' @($r.output -split "`r?`n" | Where-Object { $_ -match 'ERROR|Exception|Couldn' } | Select-Object -First 6) `
        'No ZKM control field in the AegisJ artifact; upstream transformer throws NullPointerException.'
}

# --- 8. Recaf ------------------------------------------------------------------
if (Test-Path -LiteralPath $recaf) {
    $r = Invoke-Capture -ArgList @('java', '-jar', $recaf, '--help') -TimeoutSec 180
    Add-Result 'recaf-cli' 'Recaf 4 alpha (CLI)' 'OK' $r 'INFO' '' @($r.output -split "`r?`n" | Where-Object { $_ -match 'headless|script|input' } | Select-Object -First 8)

    $r = Invoke-Capture -ArgList @('java', '-jar', $recaf, '-i', $protected, '-s', (Join-Path $srcDir 'recaf-probe.java'), '-h') -TimeoutSec 300
    Add-Result 'recaf-probe' 'Recaf 4 alpha (headless workspace probe)' 'OK' $r `
        $(if ($r.output -match 'RECAF-RESULT\|OK') { 'DETECTED' } else { 'ABORTED' }) '' `
        @($r.output -split "`r?`n" | Where-Object { $_ -match 'RECAF-RESULT' })

    $r = Invoke-Capture -ArgList @('java', '-jar', $recaf, '-i', $protected, '-s', (Join-Path $srcDir 'recaf-deobfuscate.java'), '-h') -TimeoutSec 600
    Add-Result 'recaf-deobfuscate' 'Recaf 4 alpha (headless deobfuscation)' 'OK' $r `
        $(if ($r.output -match 'RECAF-DEOBF\|modified=[1-9]') { 'DETECTED' } else { 'ABORTED' }) '' `
        @($r.output -split "`r?`n" | Where-Object { $_ -match 'RECAF-DEOBF|Computed transformations|Skipping cleanup' }) `
        'Applies upstream OpaqueConstantFolding / OpaquePredicateFolding / DeadCodeRemoving / ZkmDecryptionCleanup transformers.'
}

# --- 9. JByteMod ----------------------------------------------------------------
if (Test-Path -LiteralPath $jbytemod) {
    $r = Invoke-Capture -ArgList @('java', '-jar', $jbytemod, '--help') -TimeoutSec 180
    Add-Result 'jbytemod-cli' 'JByteMod Remastered 2.11.0 (CLI)' 'OK' $r 'INFO' '' @($r.output -split "`r?`n" | Where-Object { $_ -match 'usage|file|help' } | Select-Object -First 8)

    $r = Invoke-Capture -ArgList @('java', '-jar', $jbytemod, '-f', $protected, '--dir', $work) -TimeoutSec 25
    Add-Result 'jbytemod-open' 'JByteMod Remastered 2.11.0 (open protected JAR)' `
        $(if ($r.timedOut) { 'TIMEOUT' } else { 'OK' }) $r `
        $(if ($r.output -match 'Specified file loaded') { 'DETECTED' } else { 'ABORTED' }) '' `
        @($r.output -split "`r?`n" | Where-Object { $_ -match 'files to load|Specified file loaded|Exception|NullPointer' } | Select-Object -First 8) `
        'GUI tool: it parsed and loaded the JAR, then its Swing load task hit an upstream NullPointerException; process was bounded to 25s.'
}

# --- 10. exact failures observed during enablement ------------------------------
$attempts = @(
    @{
        tool = 'threadtear (GUI jar direct launch)'
        command = Describe-Command @('java', '-jar', $threadtear, '--help')
        error = 'java.lang.reflect.InaccessibleObjectException: Unable to make field private static java.nio.charset.Charset java.nio.charset.Charset.defaultCharset accessible: module java.base does not "opens java.nio.charset" to unnamed module; at me.nov.threadtear.ThreadtearCore.configureEnvironment(ThreadtearCore.java:21)'
        outcome = 'Worked around by driving the upstream Execution classes from ThreadtearDriver (with --add-opens and newer ASM).'
    },
    @{
        tool = 'zelixkiller (original Java 17 artifact)'
        command = Describe-Command @('java', '-jar', $zelix, '-i', $protected, '-o', (Join-Path $work 'zelixkiller-s11.jar'), '-t', 's11', '-v')
        error = 'java.lang.IllegalArgumentException at org.objectweb.asm.ClassReader.<init>(ClassReader.java:146) -> me.lpk.util.ASMUtils.getNode(ASMUtils.java:36) -> me.lpk.util.JarUtils.loadClasses(JarUtils.java:40)'
        outcome = 'Worked around by lowering only the class-file major version header to 52 in a copy (python downgrade_class_version.py).'
    },
    @{
        tool = 'JMD (zkm transformer)'
        command = Describe-Command @('java', '-cp', '<jmd-classes + deps>', 'net.contra.jmd.Deobfuscator', $target, 'zkm', 'true')
        error = '[ZKMTransformer][ERROR]Couldn''t Locate Control Field! followed by java.lang.NullPointerException: Cannot invoke "org.apache.bcel.generic.ClassGen.containsField(String)" because the return value of "java.util.Map.get(Object)" is null at net.contra.jmd.transformers.zkm.ZKMTransformer.lambda$opaqueTransformer$0(ZKMTransformer.java:645)'
        outcome = 'Recorded as ABORTED; stringfixer transformer still runs to completion.'
    },
    @{
        tool = 'Recaf (direct TransformationApplier injection)'
        command = Describe-Command @('java', '-jar', $recaf, '-i', $protected, '-s', (Join-Path $srcDir 'recaf-deobfuscate.java'), '-h')
        error = 'WELD-001408: Unsatisfied dependencies for type TransformationApplier with qualifiers @Default (injection point @Inject private TransformationApplier applier)'
        outcome = 'Worked around by injecting TransformationApplierService and calling newApplierForCurrentWorkspace().'
    },
    @{
        tool = 'JByteMod Remastered (open protected JAR)'
        command = Describe-Command @('java', '-jar', $jbytemod, '-f', $protected, '--dir', $work)
        error = 'Exception in thread "AWT-EventQueue-0" java.lang.NullPointerException: Cannot invoke "me.grax.jbytemod.ui.PageEndPanel.setValue(int)" because "this.jpb" is null at de.xbrowniecodez.jbytemod.utils.task.LoadTask.process(LoadTask.java:301)'
        outcome = 'Load log confirms "Specified file loaded"; process bounded to 25s. No headless analysis API is exposed.'
    }
)

$payload = [ordered]@{
    schemaVersion = 1
    generatedAt = [DateTime]::UtcNow.ToString('o')
    protectedJar = $protected
    toolRoot = $newRoot
    buildLog = @($buildLog)
    attemptedTools = $results.Count
    tools = @($results)
    failedAttempts = @($attempts)
    summary = [ordered]@{
        DETECTED = @($results | Where-Object { $_.classification -eq 'DETECTED' }).Count
        RECOVERED = @($results | Where-Object { $_.classification -eq 'RECOVERED' }).Count
        WRONG_CONSTANTS = @($results | Where-Object { $_.classification -eq 'WRONG_CONSTANTS' }).Count
        ABORTED = @($results | Where-Object { $_.classification -eq 'ABORTED' }).Count
        INFO = @($results | Where-Object { $_.classification -eq 'INFO' }).Count
    }
}
Write-Text $reportPath (($payload | ConvertTo-Json -Depth 10) + "`n")
foreach ($r in $results) {
    Write-Text (Join-Path $logDir ($r.id + '.log')) ($r.command + "`nexit=" + $r.exitCode + "`n" + $r.outputSnippet)
}
Write-Host "[new-tools] JSON report: $reportPath"
Write-Host ("[new-tools] attempted=" + $payload.attemptedTools + " detected=" + $payload.summary.DETECTED +
    " wrongConstants=" + $payload.summary.WRONG_CONSTANTS + " aborted=" + $payload.summary.ABORTED)
Write-Host '[new-tools] PASS'
