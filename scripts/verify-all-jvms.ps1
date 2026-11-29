#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the end-to-end, safety, and bytecode regressions on every local Java 21+ JVM.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\verify.ps1')
if ($LASTEXITCODE -ne 0) { throw 'baseline verify.ps1 failed' }

$asm  = Get-ChildItem (Join-Path $env:USERPROFILE '.m2\repository\org\ow2\asm') -Recurse -Filter '*.jar' |
        Select-Object -ExpandProperty FullName
$libs = Get-ChildItem (Join-Path $root 'lib') -Filter '*.jar' -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty FullName
$cp = (@('build\test-classes', 'build\aegisj.jar') + $asm + $libs) -join ';'

$defaultJava = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\java.exe' }
               else { (Get-Command java.exe -ErrorAction SilentlyContinue).Source }
# Every locally installed JDK 21+ is exercised: HotSpot (Adoptium), OpenJ9 (Semeru) and
# GraalVM-based Liberica NIK. The list is expanded at runtime so a new installation is picked
# up without editing this file.
$jvms = @(
    $defaultJava,
    'C:\Program Files\Semeru\jdk-21.0.13.0-openj9\bin\java.exe',
    'C:\Program Files\BellSoft\LibericaNIK-23-OpenJDK-21\bin\java.exe'
)
foreach ($rootDir in @('C:\Program Files\Eclipse Adoptium', 'C:\Program Files\Java')) {
    if (Test-Path -LiteralPath $rootDir) {
        $jvms += Get-ChildItem -LiteralPath $rootDir -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '(jdk|java)-(2[1-9]|3\d)' } |
            ForEach-Object { Join-Path $_.FullName 'bin\java.exe' }
    }
}
$jvms = $jvms | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

$failed = 0
$tests = @(
    'com.aegisj.TestMain',
    'com.aegisj.SafetyRegressionTest',
    'com.aegisj.BytecodeVerificationRegressionTest',
    'com.aegisj.MbaEmitterTest',
    'com.aegisj.AiHardeningTest',
    'com.aegisj.DecoderSiteTest',
    'com.aegisj.PolymorphicDecoderTest',
    'com.aegisj.NativeFlagParityTest',
    'com.aegisj.StatefulDecoderTest',
    'com.aegisj.module.StatefulDecoderPassSealJarTest',
    'com.aegisj.IntegrityEnforcementTest',
    'com.aegisj.BaitReachabilityTest',
    'com.aegisj.SemanticBaitTest',
    'com.aegisj.NewToolPatchTest',
    'com.aegisj.StructureHidingTest',
    'com.aegisj.StructureLayoutPassTest',
    'com.aegisj.DecompilerTrapPassTest',
    'com.aegisj.JnicInspiredHardeningTest',
    'com.aegisj.RuntimeNameNeutralizationTest',
    'com.aegisj.RuntimeMemberScrubTest',
    'com.aegisj.RuntimeStringScrubTest',
    'com.aegisj.ParameterPackingTest',
    'com.aegisj.PayloadSecretBindingTest',
    'com.aegisj.SiteRegistrationDefenseTest',
    'com.aegisj.ProfileYamlParityTest',
    'com.aegisj.Round2HardeningTest',
    'com.aegisj.AnalysisBackendTest',
    'com.aegisj.HiddenClassTest',
    'com.aegisj.GovernorTest',
    'com.aegisj.ConfigFlagsNamingTest',
    'com.aegisj.ObfuscationEnhancementTest',
    'com.aegisj.AiResistanceTest',
    'com.aegisj.StaticWriteDuplicationTest',
    'com.aegisj.ExternalContractRenameTest',
    'com.aegisj.LambdaContractRenameTest',
    'com.aegisj.RuntimePerformanceTest',
    'com.aegisj.HotMethodOverheadTest',
    'com.aegisj.EncryptedConstantHotPathTest',
    'com.aegisj.AbiContractTest',
    'com.aegisj.CodeSizeBudgetTest',
    'com.aegisj.ArtifactFingerprintTest',
    'com.aegisj.KeyDispatchTest',
    'com.aegisj.KeyedCffTest',
    'com.aegisj.AccessIndirectionTest',
    'com.aegisj.ConstantFieldStripperTest',
    'com.aegisj.ProtectionProfileTest',
    'com.aegisj.ConcatRecipeTest',
    'com.aegisj.ConstantCoverageTest',
    'com.aegisj.SsaSlotSplittingTest',
    'com.aegisj.CompatibilityCorpusTest',
    'com.aegisj.J2cNativeTest',
    'com.aegisj.MetadataScrubTest',
    'com.aegisj.LoaderApiGateTest',
    'com.aegisj.DecoyCallGraphTest',
    'com.aegisj.TimeWasterTest',
    'com.aegisj.TimeWasterHotLoopTest',
    'com.aegisj.TamperLayerTest',
    'com.aegisj.KeyedIndexTest',
    'com.aegisj.AntiTamperHardeningTest'
)
foreach ($java in $jvms) {
    Write-Host "=== $java ==="
    # java -version writes to stderr; don't let ErrorActionPreference=Stop kill the loop.
    $oldPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    (& $java -version 2>&1 | Select-Object -First 1)
    $ErrorActionPreference = $oldPref
    foreach ($test in $tests) {
        $oldPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        if ($test -eq 'com.aegisj.NativeFlagParityTest') {
            $nativeScratch = Join-Path $root ("build\native-flags-" + [guid]::NewGuid())
            $out = & $java '-Daegisj.native.disabled=true' -cp $cp $test $nativeScratch 2>&1
        }
        else {
            $out = & $java -cp $cp $test 2>&1
        }
        $ErrorActionPreference = $oldPref
        $out | Select-String -Pattern 'checks,|^PASS$|^FAIL$'
        if ($LASTEXITCODE -ne 0) {
            Write-Host "$test failed on $java"
            $failed++
        }
    }
}
if ($failed -gt 0) { Write-Error "$failed JVM(s) failed"; exit 1 }
Write-Host 'ALL-JVMS PASS'
