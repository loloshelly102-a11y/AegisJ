param(
    [Parameter(Mandatory = $true)][string]$Label,
    [int]$Iterations = 20,
    [int]$WaitSeconds = 25
)

$ErrorActionPreference = 'Stop'
$work = 'C:\Users\SkibidiDario\AppData\Local\Temp\opencode\aegisj-ashen'
$jar = Join-Path $work ("AshenDepths-" + $Label + ".jar")
$jdk = 'C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin'

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Join-Path $jdk 'java.exe')
$psi.Arguments = "-Daegisj.key=ashen-deployment-secret-7f3a91c4 -jar `"$jar`" --selftest $Iterations"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$p = New-Object System.Diagnostics.Process
$p.StartInfo = $psi
[void]$p.Start()
$stdoutTask = $p.StandardOutput.ReadToEndAsync()
$stderrTask = $p.StandardError.ReadToEndAsync()
Write-Host "[dump] pid=$($p.Id) label=$Label"

Start-Sleep -Seconds $WaitSeconds
if ($p.HasExited) {
    Write-Host "[dump] process already exited with code $($p.ExitCode)"
} else {
    $jstack = Join-Path $jdk 'jstack.exe'
    $dump = & $jstack $p.Id 2>&1
    $dump | Out-File -Encoding utf8 (Join-Path $work "stack-$Label.txt")
    Write-Host "[dump] wrote stack-$Label.txt"
    # The first 120 lines of the main thread's stack are what matters.
    $lines = $dump -split "`r?`n"
    $idx = 0
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -match '^"main"') { $idx = $i; break }
    }
    $lines[$idx..([Math]::Min($idx + 60, $lines.Length - 1))] | ForEach-Object { Write-Host $_ }
    try { $p.Kill() } catch { }
}
$p.WaitForExit()
Write-Host "--- stdout tail:"
Write-Host (($stdoutTask.Result -split "`r?`n") | Select-Object -Last 8)
Write-Host "--- stderr tail:"
Write-Host (($stderrTask.Result -split "`r?`n") | Select-Object -Last 8)
