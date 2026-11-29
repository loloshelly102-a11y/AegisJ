# ITEM C — bundled adversary harness (real tools, real processes)

Scope: `docs/LIMITATIONS.md` §5, `plan.md` Part 4 (lines 837–856) and §8.
This report supersedes the "external tools are not bundled" statement in `LIMITATIONS.md` §5
**for CI builds**: the tools below are vendored, built and actually invoked by
`com.aegisj.verify.VerificationHarness`. Non-CI builds keep the old fast path.

## 1. What was added

| Area | Files |
|---|---|
| Harness | `src/main/java/com/aegisj/adversary/**` — `AdversaryRunner`, `AdversaryReport`, `ToolResult`, `Finding`, `ToolDiscovery`, `ProcessRunner`, `ProtectedMethodFinder`, `SourceReadability`, `WrongConstantDetector`, `DiobfDriver`, `SsvmSandboxDriver`(via `tools/adversary/ssvm`), `AgentDumper`, `AdversaryCli`, `Json` |
| Verify integration | `src/main/java/com/aegisj/verify/VerificationHarness.java`, `VerificationResult.java` (CI gate: `failOnReadableDecompilation`) |
| Vendored tools | `tools/adversary/diobf/**` (526 files, all `Composed*` pipelines), `tools/adversary/zkm27/**` (52 passes + `ANTI_BYPASS.md` + `antibypass.patch`), `tools/adversary/ssvm/SsvmNullCallerProbe.java`, `tools/adversary/harness/**` (proof fixture/driver) |
| Jars / sources | `tools/adversary/jars/**`, `tools/adversary/downloads/**` |
| Build | `scripts/build-adversary.ps1`, `tools/adversary/downloads/download-tools.ps1` |
| Reports | `tools/adversary/reports/<artifact>-adversary.latest.json` (stable) and a timestamped copy |
| This report | `docs/reports/ITEM-C.md` |

Ground truth was copied verbatim from the local trees named in the task; the originals were not modified.

## 2. CI-mode activation (real behaviour, not plan text)

`AdversaryRunner.ciMode(config)` returns true when **env `CI=true`** or **`verify.ciMode=true`**
(or `-Daegisj.ciMode=true`). In that case `VerificationHarness.verify()` sets
`config.verify.runExternalTools = true` before doing any verification, and calls
`AdversaryRunner.run(...)`. The result feeds `VerificationResult.passed()`:

```
passed = score >= threshold && regressionOk && (!tamperSimulated || tamperOk)
         && !(failOnReadableDecompilation && readableDecompilation)
```

Evidence from the CI proof run (`CI=true java ... ProofDriver ...`):

```
[aegisj-adversary] artifact=...\tools\adversary\proof\protected.jar ciMode=true protectedMethods=8 expectedConstants=2
[aegisj-adversary] summary: 16 detected, 4 aborted, 14 wrong constants, 5 readable -> verdict FAIL
[aegisj] verification: VerificationResult{passed=false, score=20/90, regression=ok, tamper=skipped,
         readableDecompilation=true, adversaryReport=...\tools\adversary\reports\protected-adversary.latest.json}
```

JSON header from that run:

```json
"ciMode": true,
"runExternalTools": true,
"failOnReadableDecompilation": true,
```

## 3. Proof 1 — `scripts\build-adversary.ps1`

Command:

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-adversary.ps1
```

Full transcript: `tools/adversary/downloads/build-adversary.log`.
Machine-readable per-tool outcomes: `tools/adversary/build/tools-status.tsv`
(`id<TAB>status<TAB>exact command<TAB>error-or-output`).

Final summary line: **`summary: 11 OK, 1 BLOCKED`**.

| Tool | Build result | Notes |
|---|---|---|
| `jadx` | OK | extracted `lib/jadx-1.5.7-all.jar` (80,716,359 bytes) from the 74 MB release ZIP |
| `zkm27` | OK | `javac --release 21` compiled all **52** passes → `build/zkm27.jar` |
| `diobf` | OK | `javac --release 21` compiled **152** sources (api + transformers + impl) with JitPack SSVM, jlinker, cafedude, log4j and ASM 9.8 → `build/diobf.jar`; **13** `Composed*` pipelines discovered |
| `cfr` | OK | `cfr-0.152.jar` (already cached, copied to `tools/adversary/jars`) |
| `procyon` | OK | `procyon-decompiler-0.6.0.jar` from the mstrobel/procyon v0.6.0 GitHub release |
| `fernflower` | OK | `org.jboss.windup.decompiler.fernflower:fernflower:2.5.0.Final` |
| `java-deobfuscator` | OK | prebuilt `deobfuscator.jar` from the `latest` GitHub release; source ZIP also vendored (Maven is not installed, so source rebuild was not attempted) |
| `ssvm` / `ssvm-probe` | OK | JitPack fork `EpicPlayerA10/SSVM@ca3c3ab713` (core/invoke/io/mirrors) + jlinker; `SsvmNullCallerProbe.java` compiled against them |
| `radon` | OK | see note below |
| `debogus` | **BLOCKED** | see exact error below |

Downloader (`tools/adversary/downloads/download-tools.ps1`) result:
**`summary: 28 succeeded/skipped, 0 blocked`** — every planned artifact was obtained:
CFR, java-deobfuscator, FernFlower, Procyon (both release CLI and Windup libraries),
SSVM fork + jlinker, cafedude, log4j, slf4j, JetBrains annotations, ASM 9.8, jadx 1.5.7
ZIP, and the Radon / DeBogus / java-deobfuscator source ZIPs.

### 3.1 Radon: two failed attempts, then success

```
$ .\gradlew.bat jar --no-daemon          # on the default JDK 25
FAILURE: Build failed with an exception.
* What went wrong:
Could not open settings generic class cache for settings file '...\radon-master\settings.gradle'
> BUG! exception in phase 'semantic analysis' in source unit '_BuildScript_' Unsupported class file major version 69
BUILD FAILED in 8s
```

```
$ $env:JAVA_HOME='C:\Program Files\Eclipse Adoptium\jdk-17.0.20.101-hotspot'; .\gradlew.bat jar --no-daemon
* What went wrong:
A problem occurred evaluating project ':xyz.itzsomebody.radon'.
> Process 'command 'git'' finished with non-zero exit value 128
BUILD FAILED in 29s
```

`build.gradle` calls `git describe`; a GitHub source ZIP has no `.git`. The build script now
runs `git init; git add -A; git commit; git tag v3.0.0` in the vendored copy and pins JDK 17.
Final result:

```
> Task :xyz.itzsomebody.radon:jar
BUILD SUCCESSFUL in 37s
[adversary-build] radon OK -> jars=4
```

CLI smoke test:

```
$ java -cp jars\radon-*.jar xyz.itzsomebody.radon.RadonMain --help
INFO: Radon: A free and open-source experimental JVM bytecode obfuscator
INFO: Version: 3.0.0-SNAPSHOT (commit hash: 111dc3a24726b85835d792e95cc5cd29eda08b0f)
```

### 3.2 DeBogus — BLOCKED (exact command and error)

```
$ python tools\adversary\downloads\debogus-main\debogus.py --help
Traceback (most recent call last):
  File "...\tools\adversary\downloads\debogus-main\debogus.py", line 1, in <module>
    import angr
ModuleNotFoundError: No module named 'angr'
```

The tool is vendored, the attempt was made and the exact error is recorded in
`tools-status.tsv` and in the JSON report as `category=BLOCKED`. It is a Python/`angr`
**native-binary** deobfuscator, not a Java bytecode tool, so it is not applicable to a JAR
even if `angr` were installed; the harness keeps it in the report rather than dropping it.

## 4. Proof 2 — protected artifact and JSON report

The artifact was produced through `AegisJ.obfuscate` (HARD profile, seed 12345, 9 passes)
by `tools/adversary/harness/ProofDriver.java`:

```
$ java -cp <harness classes>;<AegisJ classes>;<deps> ProofDriver tools\adversary\proof <project root>
[aegisj] ...\tools\adversary\proof\fixture.jar -> ...\tools\adversary\proof\protected.jar in 3548 ms (9 passes)
[aegisj] report: ...\tools\adversary\proof\protected.jar.report.json
PROTECTED=...\tools\adversary\proof\protected.jar
```

Then the bundled harness (CI mode via `AdversaryCli`):

```
$ java -cp <AegisJ classes>;<deps> com.aegisj.adversary.AdversaryCli tools\adversary\proof\protected.jar
[aegisj-adversary] artifact=...\protected.jar ciMode=true protectedMethods=8 expectedConstants=2
[aegisj-adversary] JSON report: ...\tools\adversary\reports\protected-adversary.latest.json
[aegisj-adversary] summary: 16 detected, 4 aborted, 14 wrong constants, 5 readable -> verdict FAIL
[aegisj-adversary] verdict=FAIL report=...\tools\adversary\reports\protected-adversary.latest.json
exit code = 1
```

Report file: `tools/adversary/reports/protected-adversary.latest.json` (136,620 bytes),
schema `aegisj.adversary.v1`. It contains **one `ToolResult` per tool/pass** with exact
`command`, `exitCode`, `durationMs`, captured `output` and `findings`, plus aggregate counts:

```json
"summary": {
  "detected": 16, "aborted": 4, "wrongConstants": 14,
  "readable": 5, "unreadable": 13, "blocked": 1,
  "readableDecompilation": true, "verdict": "FAIL"
}
```

### Which pass detected what / aborted / produced wrong constants

Examples taken verbatim from the JSON `findings` arrays:

```json
{"tool":"zkm27","pass":"opaque-predicate","category":"DETECTED",
 "detail":"changed=1 failures=0 ok=true", ...}
{"tool":"zkm27","pass":"control-flow","category":"DETECTED",
 "detail":"changed=2 failures=0 ok=true", ...}
{"tool":"zkm27","pass":"des-pipeline","category":"ABORTED",
 "detail":"changed=2 failures=0 ok=false", ...}
{"tool":"diobf","pass":"ComposedAllatoriTransformer","category":"DETECTED",
 "detail":"changed=12", ...}
{"tool":"diobf","pass":"ComposedBranchlockTransformer","category":"DETECTED",
 "detail":"changed=391", ...}
{"tool":"cfr","pass":"decompile","target":"AEGISJ-XXXX-XXXX-XXXX-FAKE",
 "category":"WRONG_CONSTANT",
 "detail":"recovered string differs from expected constant",
 "evidence":"expected=AEGISJ-LICENSE-OK recovered=AEGISJ-XXXX-XXXX-XXXX-FAKE"}
{"tool":"ssvm","pass":"null-caller","category":"ABORTED",
 "detail":"WrappedVMException: java/lang/Class.registerNatives()V", ...}
{"tool":"debogus","pass":"build","category":"BLOCKED",
 "detail":"tool not built/downloaded", "evidence":"... ModuleNotFoundError: No module named 'angr'"}
```

`wrongConstants` are real decoy literals recovered from the decompiler output (`AEGISJ-XXXX-…`,
`AEGISJ-BYTEBUDDY-3039`, `AEGISJ-CANARY-…`) compared with the plaintext list in
`tools/adversary/expected-constants.txt`. The SSVM abort is genuine: the fork boots but the
installed JDK 25 no longer exposes `java/lang/Class.registerNatives()` inside the VM.

Tools present in the report: `cfr`, `jadx`, `procyon`, `fernflower`, `zkm27`, `diobf` (13
separate pipeline results), `java-deobfuscator`, `radon`, `ssvm`, `attach-dumper`, `debogus`.
Procyon and FernFlower abort on this artifact and record their exact error output.

## 5. Proof 3 — decompiler readability and fail-closed gate

CFR and jadx were run on the protected JAR with real commands, for example:

```
java -cp tools\adversary\jars\cfr-0.152.jar org.benf.cfr.reader.Main \
     tools\adversary\proof\protected.jar --outputdir <work>\cfr --comments false
java -cp tools\adversary\jars\jadx-1.5.7-all.jar jadx.cli.JadxCLI \
     tools\adversary\proof\protected.jar -d <work>\jadx --no-res
```

`SourceReadability` located the protected method `sample.Sample.checkLicense(String)` in both
outputs and judged it **READABLE**:

```json
{"tool":"cfr","pass":"decompile","target":"sample.Sample.checkLicense(Ljava/lang/String;)Z",
 "category":"READABLE",
 "detail":"readableMarkers=12 obfuscationMarkers=2 bodyChars=889 -> READABLE",
 "evidence":"if (\"aegisj$opaque$1cd51c58a0ff5c08\" == \"aegisj$opaque$1cd51c58a0ff5c08\") { AegisBSM.bootstrap(...); long l = AegisRuntime.jc(...); ..."}
{"tool":"jadx","pass":"decompile","target":"sample.Sample.checkLicense(Ljava/lang/String;)Z",
 "category":"READABLE",
 "detail":"readableMarkers=13 obfuscationMarkers=1 bodyChars=1043 -> READABLE", ...}
```

With `verify.failOnReadableDecompilation=true`, the harness verdict becomes **FAIL**,
`VerificationResult.passed()` becomes `false`, and `AdversaryCli` exits **1**. Control run with
`tools/adversary/harness/no-gate-config.yaml` (`verify.failOnReadableDecompilation: false`):

```
$ java ... AdversaryCli protected.jar tools/adversary/harness/no-gate-config.yaml
summary: 16 detected, 4 aborted, 14 wrong constants, 5 readable -> verdict PASS
verdict=PASS ...
exit code = 0
```

The identical tool results now yield PASS, proving the gate is driven by the READABLE finding
and the config flag, not by hard-coded text. The final on-disk report was regenerated with the
gate enabled and again shows `verdict=FAIL`, `failOnReadableDecompilation=true`.

The JVMTI/attach attempt ran a real agent (`-javaagent:aegisj-dump-agent.jar=...`) and produced
`DUMPER-RESULT|OK|dumped=1 classesLoaded=1`; its finding is recorded as `INFO`/DETECTED
depending on whether a guard fired during class load.

## 6. Proof 4 — regression of existing scripts

`scripts\build.ps1` and `scripts\verify.ps1` were not modified by this item. Observed runs:

```
$ powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
[build] compiling 88 source files with --release 21
[build] PASS -> C:\...\AegisJ\build\aegisj.jar
exit code = 0
```

```
$ powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
[build] PASS -> ...\build\aegisj.jar
[verify] compiling 8 test source files
... error: package com.aegisj.analysis does not exist / cannot find symbol AnalysisBackendTest ...
[verify] error: javac (tests) failed with exit code 1
FAIL
```

Later retries failed even earlier with staging races
(`java.io.FileNotFoundException: ...\build\classes\.\com\google\common\collect\package-info.class`),
caused by other agents running `build.ps1` at the same time and clearing `build/deps-stage`.

The `verify.ps1` failure comes from test sources added concurrently by other in-flight items
(`AnalysisBackendTest`, `AnnotationPipelineTest`, `HiddenClassTest`, `PatchEmitterTest`,
`StatefulDecoderTest`, `ZkmFixtureTest`) that reference passes/classes not yet present in
`src/main/java`; `TestMain.java` itself was not changed. The adversary harness does not affect
this: with `CI` unset and `runExternalTools=false` it writes a SKIPPED report and spawns no
tools. Re-run `verify.ps1` once those sources settle to get the PASS line.
