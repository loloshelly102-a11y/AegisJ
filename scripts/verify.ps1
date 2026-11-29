#Requires -Version 5.1
<#
.SYNOPSIS
    Builds AegisJ and runs the plain-Java end-to-end self-test.
.DESCRIPTION
    Calls scripts/build.ps1, compiles src/test/java/**/*.java into build/test-classes,
    and runs the end-to-end, safety, and bytecode-verification regressions. The final
    line is PASS or FAIL; the process exits nonzero on failure.
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$buildScript = Join-Path $PSScriptRoot 'build.ps1'
$classesDir = Join-Path $root 'build\classes'
$testClassesDir = Join-Path $root 'build\test-classes'
$testSourceDir = Join-Path $root 'src\test\java'
$libDir = Join-Path $root 'lib'
$libJars = @()
if (Test-Path -LiteralPath $libDir) {
    $libJars = @(Get-ChildItem -LiteralPath $libDir -Filter *.jar -File | ForEach-Object { $_.FullName })
}
# Test sources use ASM directly; add the cached ASM jars so test compilation does not
# depend on build.ps1's dependency-staging step (which other parallel builds may touch).
$repo = Join-Path $env:USERPROFILE '.m2\repository'
$asmJars = @()
foreach ($artifact in @('asm', 'asm-tree', 'asm-analysis', 'asm-commons', 'asm-util')) {
    $artifactRoot = Join-Path $repo "org\ow2\asm\$artifact"
    $exact = Join-Path $artifactRoot "9.7.1\$artifact-9.7.1.jar"
    if (Test-Path -LiteralPath $exact) {
        $asmJars += $exact
    }
    elseif (Test-Path -LiteralPath $artifactRoot) {
        $candidate = Get-ChildItem -LiteralPath $artifactRoot -Recurse -Filter "$artifact-*.jar" |
            Sort-Object -Property { [version](($_.BaseName -replace "^$artifact-", '') -split '-')[0] } -Descending |
            Select-Object -First 1
        if ($candidate) { $asmJars += $candidate.FullName }
    }
}
$testDeps = @($libJars) + @($asmJars)

try {
    Write-Host '[verify] building AegisJ ...'
    & $buildScript
    if ($LASTEXITCODE -ne 0) {
        throw "build.ps1 exited with code $LASTEXITCODE"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $root 'build\aegisj.jar'))) {
        throw 'build.ps1 did not produce build/aegisj.jar'
    }
    # Use the per-process classes directory recorded by build.ps1 so a parallel
    # build cannot invalidate our test classpath halfway through verification.
    $pointer = Join-Path $root 'build\last-build-dir.txt'
    if (Test-Path -LiteralPath $pointer) {
        $recorded = (Get-Content -LiteralPath $pointer -Raw).Trim()
        if ($recorded -and (Test-Path -LiteralPath $recorded)) {
            $classesDir = $recorded
        }
    }

    for ($attempt = 0; $attempt -lt 50 -and (Test-Path -LiteralPath $testClassesDir); $attempt++) {
        try {
            Remove-Item -LiteralPath $testClassesDir -Recurse -Force -ErrorAction Stop
        }
        catch {
            Start-Sleep -Milliseconds 400
        }
    }
    New-Item -ItemType Directory -Path $testClassesDir -Force | Out-Null

    $testSources = @(Get-ChildItem -Path $testSourceDir -Recurse -Filter *.java |
        ForEach-Object { $_.FullName })
    if ($testSources.Count -eq 0) {
        throw "No test sources under $testSourceDir"
    }
    Write-Host "[verify] compiling $($testSources.Count) test source files"
    $testCompileCp = @($classesDir) + $testDeps -join ';'
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & javac --release 21 -encoding UTF-8 -cp $testCompileCp -d $testClassesDir @testSources 2>&1 |
        ForEach-Object { Write-Host $_ }
    $ErrorActionPreference = $previousPreference
    if ($LASTEXITCODE -ne 0) {
        throw "javac (tests) failed with exit code $LASTEXITCODE"
    }

    $testClasspath = @($testClassesDir, $classesDir) + $testDeps -join ';'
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
        # --- ported feature suites (structure hiding, traps, extraction, secrets) ---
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
        # --- suites that cover the round-3 hardening work ---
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
        # --- port round 2: external access indirection, field constants, profiles ---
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
        # --- round 5: decoy call graph, time-wasters, tamper layers ---
        'com.aegisj.DecoyCallGraphTest',
        'com.aegisj.TimeWasterTest',
        'com.aegisj.TimeWasterHotLoopTest',
        'com.aegisj.TamperLayerTest',
        'com.aegisj.KeyedIndexTest',
        'com.aegisj.AntiTamperHardeningTest'
    )
    foreach ($test in $tests) {
        Write-Host "[verify] running $test"
        # Soot/SLF4J write harmless warnings to stderr; do not let PowerShell's
        # ErrorActionPreference=Stop turn those into a failed verification.
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        if ($test -eq 'com.aegisj.NativeFlagParityTest') {
            $nativeScratch = Join-Path $testClassesDir ("native-flags-" + [guid]::NewGuid())
            & java '-Daegisj.native.disabled=true' -cp $testClasspath $test $nativeScratch 2>&1 |
                ForEach-Object { Write-Host $_ }
        }
        else {
            & java -cp $testClasspath $test 2>&1 | ForEach-Object { Write-Host $_ }
        }
        $ErrorActionPreference = $previousPreference
        $testExit = $LASTEXITCODE
        if ($testExit -ne 0) {
            throw "$test exited with code $testExit"
        }
    }
}
catch {
    Write-Host "[verify] error: $($_.Exception.Message)"
    Write-Host 'FAIL'
    exit 1
}

Write-Host 'PASS'
