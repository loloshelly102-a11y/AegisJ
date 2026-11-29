param(
    [Parameter(Mandatory = $true)][string]$Label,
    # A single string may carry several directives separated by ';' or ','.
    # (powershell -File binds only the first element of an array argument, so the
    #  array form is unusable from the command line.)
    [string]$Skip = '',
    [string]$Cfg = '',
    # A file with one directive per line, e.g. "cfg:controlFlow.mba=false".
    # NOTE: PowerShell variable names are case-insensitive, so the local list below must
    # NOT be called $directives - it would overwrite this parameter.
    [string]$DirectivesFile = '',
    # The application's own self-test needs enough turns for the bot to finish a run:
    # with a small value it runs out of turns and its own assertion fails (the
    # UNPROTECTED jar fails the same way, so it is not a protector defect).
    [int]$Iterations = 2000,
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
$root = 'C:\Users\SkibidiDario\Documents\Default Project\AegisJ'
$work = 'C:\Users\SkibidiDario\AppData\Local\Temp\opencode\aegisj-ashen'
$configPath = Join-Path $work 'ashen-probe.yaml'
$jar = Join-Path $work ("AshenDepths-" + $Label + ".jar")

$asm = 'C:\Users\SkibidiDario\.m2\repository\org\ow2\asm'
$cp = @(
    "$asm\asm\9.7.1\asm-9.7.1.jar",
    "$asm\asm-tree\9.7.1\asm-tree-9.7.1.jar",
    "$asm\asm-commons\9.7.1\asm-commons-9.7.1.jar",
    "$asm\asm-analysis\9.5\asm-analysis-9.5.jar",
    "$asm\asm-util\9.5\asm-util-9.5.jar",
    'C:\Users\SkibidiDario\.m2\repository\org\yaml\snakeyaml\1.32\snakeyaml-1.32.jar',
    (Join-Path $root 'build\aegisj.jar')
) -join ';'
Get-ChildItem (Join-Path $root 'lib\*.jar') | ForEach-Object { $cp = $cp + ';' + $_.FullName }
$cp = (Join-Path $root 'Temp\bisect') + ';' + $cp

$probeArgs = @($configPath, 'C:\Users\SkibidiDario\Downloads\AshenDepths.jar', $jar)
$directiveFile = Join-Path $root ("Temp\probe-" + $Label + ".directives")
$directives = @()
if ($DirectivesFile -ne '') {
    foreach ($line in [System.IO.File]::ReadAllLines($DirectivesFile)) {
        $trimmed = $line.Trim()
        if ($trimmed -ne '') { $directives += $trimmed }
    }
}
if ($Skip -ne '') {
    foreach ($s in ($Skip -split '[;,]')) {
        $t = $s.Trim()
        if ($t -ne '') { $directives += "pass:$t" }
    }
}
if ($Cfg -ne '') {
    foreach ($c in ($Cfg -split '[;,]')) {
        $t = $c.Trim()
        if ($t -ne '') { $directives += "cfg:$t" }
    }
}
# Set-Content with an ARRAY writes one element per line; a joined string is
# written verbatim and would concatenate the directives into a single line.
Set-Content -LiteralPath $directiveFile -Value $directives -Encoding ASCII

Remove-Item -LiteralPath $jar -Force -ErrorAction SilentlyContinue
$buildOut = Join-Path $root ("Temp\probe-" + $Label + ".build")
$ErrorActionPreference = 'Continue'
& java '-Daegisj.key=ashen-deployment-secret-7f3a91c4' "-Daegisj.probe.directives=$directiveFile" `
    -cp $cp AshenProbe @probeArgs *> $buildOut
$buildExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($buildExit -ne 0) {
    Write-Host "[probe] $Label : BUILD FAILED ($buildExit)"
    Get-Content $buildOut | Select-String -Pattern 'error|Exception|probe\]' | Select-Object -First 12 | ForEach-Object { Write-Host "    $($_.Line)" }
    exit 1
}

$runOut = Join-Path $work ("probe-" + $Label + ".out")
$runErr = $runOut + '.err'
# NOTE: `Start-Process -PassThru` returns a Process object whose ExitCode is NEVER
# populated in this PowerShell (verified: it stays empty even for `java -version`).
# A System.Diagnostics.Process created directly does report the exit code, so the
# runner uses that. Both streams are drained asynchronously to avoid a pipe deadlock.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = 'java'
$psi.Arguments = "-Daegisj.key=ashen-deployment-secret-7f3a91c4 -jar `"$jar`" --selftest $Iterations"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$p = New-Object System.Diagnostics.Process
$p.StartInfo = $psi
[void]$p.Start()
$stdoutTask = $p.StandardOutput.ReadToEndAsync()
$stderrTask = $p.StandardError.ReadToEndAsync()
if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
    try { $p.Kill() } catch { }
    Write-Host "[probe] $Label : HANG (timeout ${TimeoutSeconds}s)"
    exit 3
}
$p.WaitForExit()
$out = $stdoutTask.Result
$err = $stderrTask.Result
Set-Content -LiteralPath $runOut -Value $out -Encoding UTF8
Set-Content -LiteralPath $runErr -Value $err -Encoding UTF8
# The program has to finish cleanly AND report success. Accepting the intermediate
# "all 15 floors generate" line alone accepted a program that crashed two lines later
# (a lambda whose call-site name was corrupted), so the exit code and the final
# "SELF-TEST PASSED" marker are both required.
if ($p.ExitCode -eq 0 -and $out -match 'SELF-TEST PASSED') {
    Write-Host "[probe] $Label : OK (self-test passed, exit 0)"
    exit 0
}
Write-Host "[probe] $Label : FAILED (exit $($p.ExitCode))"
Get-Content $runOut -ErrorAction SilentlyContinue | Select-Object -Last 12 | ForEach-Object { Write-Host "    $_" }
Get-Content $runErr -ErrorAction SilentlyContinue | Select-Object -Last 12 | ForEach-Object { Write-Host "    $_" }
exit 4
