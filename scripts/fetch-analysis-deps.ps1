#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads the analysis/codegen backend dependencies into AegisJ\lib.
.DESCRIPTION
    Fetches Soot 4.6.0 (whole-program CHA/call-graph analysis), its runtime
    transitive dependencies, and Byte Buddy 1.18.17 (build-time runtime helper
    generation) from Maven Central. Every URL and its HTTP result is printed.
    Existing non-empty files are skipped.

    AegisJ deliberately keeps ASM 9.7.1 in ~/.m2: ASM 9.9 (pulled by newer Soot)
    breaks unrelated AegisJ emitters. Soot 4.6.0 runs on ASM 9.7.1; the analysis
    backend supplies JDK-21-shaped stub classes so Soot never has to parse the
    Java 25 class files in the running JDK's module image.
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$libDir = Join-Path $root 'lib'
New-Item -ItemType Directory -Path $libDir -Force | Out-Null

$central = 'https://repo1.maven.org/maven2'

# groupId, artifactId, version
$artifacts = @(
    @('org.soot-oss', 'soot', '4.6.0'),
    @('de.upb.cs.swt', 'axml', '2.1.3'),
    @('de.upb.cs.swt', 'heros', '1.2.3'),
    @('commons-io', 'commons-io', '2.17.0'),
    @('org.slf4j', 'slf4j-api', '2.0.16'),
    @('org.smali', 'dexlib2', '2.5.2'),
    @('xmlpull', 'xmlpull', '1.1.3.4d_b4_min'),
    @('ca.mcgill.sable', 'polyglot', '2006'),
    @('ca.mcgill.sable', 'jasmin', '3.0.3'),
    @('jakarta.annotation', 'jakarta.annotation-api', '3.0.0'),
    @('jakarta.xml.bind', 'jakarta.xml.bind-api', '4.0.2'),
    @('jakarta.activation', 'jakarta.activation-api', '2.1.3'),
    @('org.glassfish.jaxb', 'jaxb-runtime', '4.0.5'),
    @('org.glassfish.jaxb', 'jaxb-core', '4.0.5'),
    @('org.glassfish.jaxb', 'txw2', '4.0.5'),
    @('com.sun.istack', 'istack-commons-runtime', '4.1.2'),
    @('org.eclipse.angus', 'angus-activation', '2.0.2'),
    @('com.google.protobuf', 'protobuf-java', '3.25.5'),
    @('com.google.protobuf', 'protobuf-java-util', '3.25.5'),
    @('com.google.code.gson', 'gson', '2.8.9'),
    @('com.google.guava', 'guava', '32.0.1-jre'),
    @('com.google.guava', 'failureaccess', '1.0.2'),
    @('com.google.code.findbugs', 'jsr305', '3.0.2'),
    @('com.google.errorprone', 'error_prone_annotations', '2.18.0'),
    @('com.google.j2objc', 'j2objc-annotations', '2.8'),
    @('net.bytebuddy', 'byte-buddy', '1.18.17')
)

$failed = @()
foreach ($a in $artifacts) {
    $group = $a[0]; $artifact = $a[1]; $version = $a[2]
    $groupPath = $group -replace '\.', '/'
    $fileName = "$artifact-$version.jar"
    $url = "$central/$groupPath/$artifact/$version/$fileName"
    $target = Join-Path $libDir $fileName

    if ((Test-Path -LiteralPath $target) -and ((Get-Item -LiteralPath $target).Length -gt 0)) {
        Write-Host "[fetch] SKIP (cached) $url"
        continue
    }
    Write-Host "[fetch] GET $url"
    try {
        Invoke-WebRequest -Uri $url -OutFile $target -UseBasicParsing -TimeoutSec 120
        $size = (Get-Item -LiteralPath $target).Length
        if ($size -le 0) { throw 'downloaded file is empty' }
        Write-Host "[fetch] OK   $fileName ($size bytes)"
    }
    catch {
        Write-Host "[fetch] FAIL $url -> $($_.Exception.Message)"
        $failed += $url
    }
}

if ($failed.Count -gt 0) {
    Write-Host "[fetch] $($failed.Count) artifact(s) failed:"
    $failed | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "[fetch] PASS -> $libDir"
