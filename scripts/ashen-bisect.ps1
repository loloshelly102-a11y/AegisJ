param(
    [Parameter(Mandatory = $true)][string]$Label,
    [string[]]$Disable = @(),
    [string[]]$Off = @(),
    [int]$Iterations = 200,
    [int]$TimeoutSeconds = 150
)

$ErrorActionPreference = 'Stop'
$root = 'C:\Users\SkibidiDario\Documents\Default Project\AegisJ'
$work = 'C:\Users\SkibidiDario\AppData\Local\Temp\opencode\aegisj-ashen'
$base = Join-Path $work 'ashen-probe.yaml'
$cfg = Join-Path $work ("ashen-" + $Label + ".yaml")

$text = Get-Content -LiteralPath $base -Raw
foreach ($d in $Disable) {
    # Set the "enabled" flag of the named section to false.
    $pattern = '(?m)^(' + [regex]::Escape($d) + ':\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+enabled:[ \t]*)true'
    $new = [regex]::Replace($text, $pattern, '${1}false')
    if ($new -eq $text) {
        Write-Host "[bisect] section '${d}' not found in the base config"
        exit 2
    }
    $text = $new
}
foreach ($o in $Off) {
    $parts = $o.Split(':')
    $section = $parts[0]
    $flag = $parts[1]
    # Set the named flag inside the named section to false.
    $pattern = '(?m)^(' + [regex]::Escape($section) + ':\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+' +
        [regex]::Escape($flag) + ':[ \t]*)true'
    $new = [regex]::Replace($text, $pattern, '${1}false')
    if ($new -eq $text) {
        Write-Host "[bisect] flag '${section}:${flag}' not found in the base config"
        exit 2
    }
    $text = $new
}
# A different output name so the runs do not overwrite each other.
$text = $text -replace 'AshenDepths-probe\.jar', ("AshenDepths-" + $Label + ".jar")
$text = $text -replace 'ashen-probe-mapping\.txt', ("ashen-" + $Label + "-mapping.txt")
$text = $text -replace 'ashen-probe-canary\.txt', ("ashen-" + $Label + "-canary.txt")
Set-Content -LiteralPath $cfg -Value $text -Encoding UTF8

Push-Location $root
try {
    $jar = Join-Path $work ("AshenDepths-" + $Label + ".jar")
    Remove-Item -LiteralPath $jar -Force -ErrorAction SilentlyContinue
    $buildOut = Join-Path $root ("Temp\bisect-" + $Label + ".build")
    $ErrorActionPreference = 'Continue'
    & java '-Daegisj.key=ashen-deployment-secret-7f3a91c4' -jar build\aegisj.jar --config $cfg `
        --input 'C:\Users\SkibidiDario\Downloads\AshenDepths.jar' --output $jar *> $buildOut
    $buildExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($buildExit -ne 0) {
        Write-Host "[bisect] $Label : BUILD FAILED ($buildExit)"
        Get-Content $buildOut | Select-String -Pattern 'error|Exception|processing error' | Select-Object -First 5 | ForEach-Object { $_.Line }
        exit 1
    }
    $runOut = Join-Path $work ("bisect-" + $Label + ".out")
    $p = Start-Process -FilePath java -ArgumentList '-Daegisj.key=ashen-deployment-secret-7f3a91c4', '-jar', $jar, '--selftest', "$Iterations" `
        -NoNewWindow -PassThru -RedirectStandardOutput $runOut -RedirectStandardError ($runOut + '.err')
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        $p.Kill()
        Write-Host "[bisect] $Label : HANG (timeout ${TimeoutSeconds}s)"
        exit 3
    }
    $out = Get-Content $runOut -Raw -ErrorAction SilentlyContinue
    if ($out -match 'SELF-TEST PASSED') {
        Write-Host "[bisect] $Label : OK (self-test passed)"
        exit 0
    }
    Write-Host "[bisect] $Label : FAILED (exit $($p.ExitCode))"
    Get-Content $runOut -ErrorAction SilentlyContinue | Select-Object -Last 14 | ForEach-Object { Write-Host "    $_" }
    exit 4
}
finally {
    Pop-Location
}
