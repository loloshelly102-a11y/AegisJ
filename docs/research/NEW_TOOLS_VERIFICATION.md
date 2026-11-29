# New Java deobfuscators — real-run verification (AegisJ)

Deliverable of the *new-tool verification* subagent. Every result below comes from an actual
OS process launched against `tools/adversary/proof/protected.jar`; nothing is inferred from a
README. Exact commands, exit codes, durations and output snippets are in
`tools/adversary/new-tools/reports/new-tools-verification.json`.

Environment: Windows, OpenJDK 25.0.4.1 (`java`/`javac`), Python 3.12.10, PowerShell 5.1,
`git`; **no `mvn`**. Release JARs were downloaded with `Invoke-WebRequest`; JMD was built
directly with `javac` because it publishes no release JAR.

## 1. What was obtained

| Tool | Version / artifact | Source | Result |
|---|---|---|---|
| threadtear | 3.0.1, `jars/threadtear-gui-3.0.1-all.jar` | `https://github.com/loerting/threadtear/releases/download/3.0.1/threadtear-gui-3.0.1-all.jar` | downloaded, driven through its real `Execution` API |
| Recaf | 4.0.0-alpha, `jars/recaf-4x-alpha-win-86-x64.jar` | `https://github.com/Col-E/Recaf/releases/download/4.0.0-alpha/recaf-4x-alpha-win-86-x64.jar` | downloaded, headless CLI + scripts work |
| opastorello/deobfuscator | `latest`, `jars/deobfuscator.jar` | `https://github.com/opastorello/deobfuscator/releases/download/latest/deobfuscator.jar` | downloaded, detect + transform modes work |
| JMD | 1.6 source (no release), `src/JMD` + `build/jmd-classes` | `git clone --depth 1 https://github.com/yocontra/JMD.git` | built with `javac`, CLI works |
| zelixkiller | 11.0.0, `jars/zelixkiller.jar` | `https://github.com/GraxCode/zelixkiller/releases/download/11.0.0/zelixkiller.jar` | downloaded, CLI works on a Java-8 class-version copy |
| JByteMod Remastered | 2.11.0, `jars/JByteMod-Remastered-2.11.0.jar` | `https://github.com/apkreader/JByteMod-Remastered/releases/download/2.11.0/JByteMod-Remastered-2.11.0.jar` | downloaded, CLI works; GUI loader aborts |

JMD dependencies came from Maven Central (`bcel-6.0.jar`, `commons-io-2.5.jar`,
`slf4j-api-1.7.21.jar`, `logback-classic-1.1.7.jar`, `logback-core-1.1.7.jar`). The threadtear
driver is compiled against the release fat jar plus ASM 9.7.1 jars from Maven Central, because
the fat jar's bundled ASM 9.2 rejects the Java 17 class files (major 61) in `protected.jar`.

## 2. Build/provisioning command

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-new-tools.ps1
```

It provisions/downloads, compiles `src/ThreadtearDriver.java`, compiles the cloned JMD sources,
creates a class-version-downgraded copy of the protected JAR (only bytes 6–7 of each `.class`
header are changed to major 52, via `src/downgrade_class_version.py`), runs every tool, and
writes the JSON report. Verified output:

```
[new-tools] JSON report: ...\tools\adversary\new-tools\reports\new-tools-verification.json
[new-tools] attempted=13 detected=6 wrongConstants=1 aborted=1
[new-tools] PASS
```

JMD build command actually used (21 sources):

```
javac -encoding UTF-8 -nowarn -cp <jars/bcel-6.0.jar;...;logback-core-1.1.7.jar> -d build/jmd-classes <21 JMD .java files>
```

The original Gradle 3.1 wrapper in `src/JMD` was **not** used: it requires an obsolete Gradle
runtime and `mvn` is not installed; direct `javac` reproduces the same classes with the
installed JDK. No release JAR exists for JMD.

## 3. Per-tool results against `protected.jar`

### 3.1 opastorello/deobfuscator — DETECTED + WRONG_CONSTANTS

Detect mode (config `input: <protected.jar>`, `detect: true`):

```
java -jar tools\adversary\new-tools\jars\deobfuscator.jar --config <work>\opastorello-detect.yml
```

`exit=0`; log: `Loaded 17149 runtime classes from 22 module(s)`, `Detecting known obfuscators`,
`All detectors have been run...` — **no vendor obfuscator was named** (INFO).

Transform mode (`general.SandboxStringTransformer`, `general.ByteArrayStringTransformer`,
`zelix.FlowObfuscationTransformer`, `special.UselessArithmeticTransformer`):

```
java -jar tools\adversary\new-tools\jars\deobfuscator.jar --config <work>\opastorello-transform.yml
```

`exit=0`, relevant output:

```
[SandboxStringTransformer] Removed 2 unreferenced decryptor method(s)
[SandboxStringTransformer] Replaced 3 string(s), 6 call(s)/field(s) could not be resolved
[ByteArrayStringTransformer] Successfully transformed 0 byte arrays into strings; 0 errors occurred.
[Zelix] [FlowObfuscationTransformer] Removed 0 fake try-catch blocks
[Special] [UselessArithmeticTransformer] Removed 0 instruction sets
```

Classification: **DETECTED** (it found and modified decryptor/string call sites) but the
recovered value is wrong. Running the original and the deobfuscated output:

```
java -cp tools\adversary\proof\protected.jar sample.Sample
  -> AEGISJ_SECRET_LITERAL_7f3a91
java -cp <work>\opastorello-out.jar sample.Sample
  -> b'\x00aegisj\x00'   (NUL + "aegisj" + NUL)
```

Classification for that runtime check: **WRONG_CONSTANTS** — the sandbox execution path was
lured into substituting a decoy/garbage value rather than the protected literal.

### 3.2 threadtear — DETECTED

The released jar is Swing-only (`ThreadtearCore` even contains `// TODO make a CLI`). Direct
launch failed (see §4), so `src/ThreadtearDriver.java` loads all classes of the protected JAR
with ASM into real `me.nov.threadtear.execution.Clazz` objects and calls the upstream
`Execution.execute(map, verbose)` implementations:

```
java --add-opens=java.base/java.nio.charset=ALL-UNNAMED -cp <asm9.7.1 jars>;<threadtear fat jar>;build\threadtear-driver ThreadtearDriver <protected.jar> <work>\threadtear.txt generic
```

`exit=0`, output:

```
THREADTEAR-RESULT|KnownConditionalJumps|DETECTED|instructions 5904->5711|trycatch 86->86|failures 0->0|execute=true
THREADTEAR-RESULT|TryCatchObfuscationRemover|ABORTED|instructions 5904->5904|trycatch 86->86|failures 0->0|execute=false
THREADTEAR-RESULT|RemoveTCBs|DETECTED|instructions 5904->5904|trycatch 86->0|failures 0->0|execute=true
THREADTEAR-RESULT|RemoveUnnecessary|ABORTED|instructions 5904->5898|trycatch 86->86|failures 0->0|execute=false
THREADTEAR-DONE|4
```

It removed 193 instructions (opaque-predicate/constant decoding) and all 86 synthetic
try-catch blocks. Classification: **DETECTED** (two passes changed the artifact; two passes
returned `false`).

### 3.3 Recaf 4 alpha — DETECTED

Headless workspace probe (`src/recaf-probe.java`):

```
java -jar tools\adversary\new-tools\jars\recaf-4x-alpha-win-86-x64.jar -i <protected.jar> -s tools\adversary\new-tools\src\recaf-probe.java -h
```

`exit=0`, `RECAF-RESULT|OK|classes=25057|methods=207928|shortNames=10`.

Headless deobfuscation (`src/recaf-deobfuscate.java`, injects `TransformationApplierService`,
then `newApplierForCurrentWorkspace().transformJvm(...)` and `result.apply()`):

```
java -jar tools\adversary\new-tools\jars\recaf-4x-alpha-win-86-x64.jar -i <protected.jar> -s tools\adversary\new-tools\src\recaf-deobfuscate.java -h
```

`exit=0`, output:

```
WARN : ZKM cleanup transformer is running without the inliner. ... Skipping cleanup.
DEBUG: Computed transformations with 5 transformers, affecting 5 classes after 1 passes
RECAF-DEOBF|modified=5|failures=0|perTransformer={... OpaquePredicateFoldingTransformer=[sample/Sample, aegisj/gov/GeneratedWorkload], ... OpaqueConstantFoldingTransformer=[com/aegisj/rt/StatefulDecoder, com/aegisj/rt/CipherKit$InlinedChaCha, aegisj/gov/GeneratedWorkload, sample/Sample, com/aegisj/rt/AegisVM$Builder]}
RECAF-DEOBF|APPLIED
```

Classification: **DETECTED** — Recaf folded opaque constants/predicates in five protected
classes with zero transformer failures. The ZKM-specific cleanup transformer self-skipped
because its optional inliner was not in the selected pipeline.

### 3.4 zelixkiller — DETECTED (with a documented compatibility workaround)

```
java -jar tools\adversary\new-tools\jars\zelixkiller.jar --help
  -> usage: zelixkiller 11 ... (exit=0, INFO)
java -jar tools\adversary\new-tools\jars\zelixkiller.jar -i <work>\protected-java8.jar -o <work>\zelixkiller-s11.jar -t s11 -v
  -> [INFO] Starting with deobfuscation using transformer StringObfuscationT11
  -> [INFO] ZKM String decryption finished, please clean code afterwards (exit=0)
```

It produced an output JAR, so **DETECTED**. On the original Java 17 artifact the same command
aborted inside its bundled ASM 6 (exact error in §4); the run above uses a byte-for-byte copy
except for the class-file major-version header (61 → 52). The runtime output of the s11 result
was unchanged (`AEGISJ_SECRET_LITERAL_7f3a91`), so no constant recovery is claimed.

### 3.5 JMD — INFO / ABORTED

No release JAR, so upstream source was cloned and compiled. On the Java-8 class-version copy:

```
java -cp build\jmd-classes;<deps> net.contra.jmd.Deobfuscator <work>\protected-java8.jar stringfixer true
  -> [StringFixer]Deobfuscation finished! Dumping jar...
  -> [StringFixer]Operation Completed. (exit=0 in the Java driver; INFO)

java -cp build\jmd-classes;<deps> net.contra.jmd.Deobfuscator <work>\protected-java8.jar zkm true
  -> [ZKMTransformer][ERROR]Couldn't Locate Control Field!
  -> Exception in thread "main" java.lang.NullPointerException: Cannot invoke
     "org.apache.bcel.generic.ClassGen.containsField(String)" ... (exit=1, ABORTED)
```

JMD's `genericstringdeobfuscator` was also tried manually; it aborted with
`NoClassDefFoundError: com/aegisj/rt/AegisClassLoader` because its bytecode-loading parser
tries to resolve a class that only exists inside the protected JAR. Recorded as ABORTED in the
investigation notes.

### 3.6 JByteMod Remastered — INFO / DETECTED (GUI abort)

```
java -jar tools\adversary\new-tools\jars\JByteMod-Remastered-2.11.0.jar --help
  -> usage: JByteMod Remastered v2.11.0 ... (exit=0, INFO)

java -jar tools\adversary\new-tools\jars\JByteMod-Remastered-2.11.0.jar -f <protected.jar> --dir <work>
  -> [INFO] 32 files to load!
  -> [INFO] Specified file loaded
  -> Exception in thread "AWT-EventQueue-0" java.lang.NullPointerException:
     Cannot invoke "me.grax.jbytemod.ui.PageEndPanel.setValue(int)" because "this.jpb" is null
     at de.xbrowniecodez.jbytemod.utils.task.LoadTask.process(LoadTask.java:301)
  -> process killed after the 25s bound (exitCode=null, TIMEOUT)
```

Classification: **DETECTED** for file parsing (it parsed all 32 entries and reported the file
loaded) with an ABORTED GUI load task. There is no headless deobfuscation API in the release.

## 4. Exact failures encountered (also stored in the JSON `failedAttempts` array)

1. threadtear GUI direct launch:
   `java -jar ...\threadtear-gui-3.0.1-all.jar --help`
   → `java.lang.reflect.InaccessibleObjectException: Unable to make field private static
   java.nio.charset.Charset java.nio.charset.Charset.defaultCharset accessible: module java.base
   does not "opens java.nio.charset" to unnamed module ... at
   me.nov.threadtear.ThreadtearCore.configureEnvironment(ThreadtearCore.java:21)`.
   Adding `--add-opens` got past that point but the Swing UI then died with
   `IllegalAccessError: class com.github.weisj.darklaf.ui.button.DarkButtonUI cannot access
   class sun.swing.SwingUtilities2 (module java.desktop does not export sun.swing)`.
2. threadtear driver first run with the fat jar's own ASM:
   `java -cp <threadtear>;<driver> ThreadtearDriver ...`
   → `java.lang.IllegalArgumentException: Unsupported class file major version 61` at
   `org.objectweb.asm.ClassReader.<init>(ClassReader.java:189)`. Fixed by putting ASM 9.7.1
   jars first on the classpath.
3. zelixkiller on the original artifact:
   `java -jar ...\zelixkiller.jar -i ...\protected.jar -o ... -t s11 -v`
   → `java.lang.IllegalArgumentException` at
   `org.objectweb.asm.ClassReader.<init>(ClassReader.java:146)` →
   `me.lpk.util.ASMUtils.getNode(ASMUtils.java:36)` →
   `me.lpk.util.JarUtils.loadClasses(JarUtils.java:40)`. Major 55 also failed; major 52 works.
4. zelixkiller with ASM 9 forced on the classpath:
   `java -cp <asm9 jars>;zelixkiller.jar me.nov.zelixkiller.ZelixKiller ...`
   → `java.lang.NoSuchFieldError: Class org.objectweb.asm.tree.MethodNode does not have member
   field java.lang.String owner` at `me.lpk.util.JarUtils.readJar(JarUtils.java:81)`
   (upstream code needs the older ASM API), so the class-version copy was used instead.
5. JMD `zkm`: exact error in §3.5.
6. Recaf script with `@Inject TransformationApplier`:
   `WELD-001408: Unsatisfied dependencies for type TransformationApplier with qualifiers
   @Default`. Fixed by injecting `TransformationApplierService` and calling
   `newApplierForCurrentWorkspace()`.
7. JByteMod GUI load: exact error in §3.6.

## 5. Harness integration API

`src/main/java/com/aegisj/adversary/NewToolDrivers.java` (new file; no existing adversary class
was edited) exposes:

```java
// Preferred: one ToolResult per tool invocation, ready for AdversaryReport.addAll(...)
public static List<ToolResult> run(Path protectedJar, Path work);

// Alternative when ToolResult is awkward at the call site: one ToolResult.toJson() per line
public static List<String> runJsonLines(Path protectedJar, Path work);
```

The parent session can wire it into `AdversaryRunner.run(...)` with one line, e.g.
`report.addAll(NewToolDrivers.run(protectedJar, work));`. All tools are real subprocesses with
bounded timeouts; missing artifacts produce `BLOCKED` ToolResults with the exact provisioning
command (`scripts/build-new-tools.ps1`) instead of being silently skipped. The helper locates
`tools/adversary/new-tools` from the current working directory or the code-source location, so
it also works from a report subdirectory.

Live smoke check of the API (`tools/adversary/new-tools/src/DriverSmoke.java`, compiled and
executed against the current `build/classes`) produced 13 ToolResults with the same
classification distribution as the JSON report; no exceptions.

## 6. Verification commands and results

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
# [build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-<pid>)

powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
# [aegisj-test] 16 checks, 0 failures
# PASS

# Plain-Java verification of this work (built by verify.ps1 into build/test-classes)
$classes = (Get-Content build\last-build-dir.txt -Raw).Trim()
java -cp "build\test-classes;$classes" com.aegisj.NewToolsVerificationTest
# NewToolsVerificationTest: 11 checks, 0 failures
# PASS
```

`NewToolsVerificationTest` asserts: the JSON report exists and is non-empty; at least three
tool entries have a non-empty `command` and a numeric `exitCode`; a DETECTED observation and a
failed-attempt record are present; `tools/adversary/proof/protected.jar` still runs
(`java -cp <jar> sample.Sample`, exit 0, output `AEGISJ_SECRET_LITERAL_7f3a91`). It prints
PASS/FAIL per check and exits nonzero on failure.

Note: one early `verify.ps1` run failed in the pre-existing FORTRESS pass with
`NullPointerException: Cannot read field "outgoingEdges" because "handlerRangeBlock" is null`
at `org.objectweb.asm.MethodWriter.computeAllFrames`; an immediate rerun passed 16/16. This is
a flaky interaction with parallel agents rebuilding the same repository, not related to the
new files (the failing stack contains no new-tool code).

## 7. Files owned by this work

```
tools/adversary/new-tools/**          (jars, vendored JMD source, drivers, scripts, reports, logs)
scripts/build-new-tools.ps1
src/main/java/com/aegisj/adversary/NewToolDrivers.java
src/test/java/com/aegisj/NewToolsVerificationTest.java
docs/research/NEW_TOOLS_VERIFICATION.md
```
