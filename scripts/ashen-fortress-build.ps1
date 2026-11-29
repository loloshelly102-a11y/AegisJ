param(
    [int]$Iterations = 6000,
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
$root = 'C:\Users\SkibidiDario\Documents\Default Project\AegisJ'
$work = 'C:\Users\SkibidiDario\AppData\Local\Temp\opencode\aegisj-ashen'
$cfg = Join-Path $work 'ashen-fortress.yaml'
$jar = Join-Path $work 'AshenDepths-fortress.jar'
$secret = 'ashen-deployment-secret-7f3a91c4'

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

Write-Host "=== BUILD (full FORTRESS) ==="
Remove-Item -LiteralPath $jar -Force -ErrorAction SilentlyContinue
$buildOut = Join-Path $work 'fortress.build.log'
$ErrorActionPreference = 'Continue'
# The verifier's regression command runs the candidate artifact in a *separate* JVM.
# That JVM does not inherit the '-Daegisj.key' system property, so the deployment
# secret is also exported as an environment variable for the child process.
$env:AEGISJ_KEY = $secret
& java "-Daegisj.key=$secret" -cp $cp com.aegisj.AegisJ -c $cfg `
    -i 'C:\Users\SkibidiDario\Downloads\AshenDepths.jar' -o $jar *> $buildOut
$buildExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
Get-Content $buildOut | Select-Object -Last 25 | ForEach-Object { Write-Host "    $_" }
if ($buildExit -ne 0) {
    Write-Host "[fortress] BUILD FAILED ($buildExit)"
    exit 1
}
Write-Host "[fortress] build ok -> $jar"

Write-Host "=== ARTIFACT ==="
Get-Item $jar | Select-Object Name, Length, LastWriteTime | Format-List | Out-String | ForEach-Object { Write-Host $_ }

# No source resources may survive (P24).
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [System.IO.Compression.ZipFile]::OpenRead($jar)
$srcCount = @($z.Entries | Where-Object { $_.FullName -match '\.(java|kt|kts|scala|groovy|gradle)$' }).Count
$entryCount = $z.Entries.Count
$z.Dispose()
Write-Host "[fortress] entries=$entryCount sourceEntries=$srcCount"
if ($srcCount -ne 0) {
    Write-Host "[fortress] FAIL: source resources survived"
    exit 2
}

Write-Host "=== RUN ==="
$runOut = Join-Path $work 'fortress.run.log'
$runErr = Join-Path $work 'fortress.run.err.log'
# `Start-Process -PassThru` never populates ExitCode in this PowerShell, so the
# runner uses System.Diagnostics.Process directly.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = 'java'
$psi.Arguments = "-Daegisj.key=$secret -jar `"$jar`" --selftest $Iterations"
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
    Write-Host "[fortress] FAILED (timeout ${TimeoutSeconds}s)"
    exit 3
}
$p.WaitForExit()
$out = $stdoutTask.Result
$err = $stderrTask.Result
Set-Content -LiteralPath $runOut -Value $out -Encoding UTF8
Set-Content -LiteralPath $runErr -Value $err -Encoding UTF8
Write-Host $out
Write-Host $err
if ($p.ExitCode -eq 0 -and $out -match 'SELF-TEST PASSED') {
    Write-Host "[fortress] OK (self-test passed, exit 0)"
    exit 0
}
Write-Host "[fortress] FAILED (exit $($p.ExitCode))"
exit 4
