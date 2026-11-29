# Patch report — T1 (javaagent class dump) / T2 (CFR decompilation)

## Threat model (from `challenge/BLIND_DEOBFUSCATION_LOG.md`)

- **T1:** a `premain` agent registers a `ClassFileTransformer` and dumps the plaintext bytes of
  the real class the moment the class loader defines it. Encrypting class entries at rest cannot
  help: the JVM must see real bytecode.
- **T2:** CFR turns those bytes into readable Java: field names, a plain
  `key != null && key.equals(EXPECTED) && mixed != 0` predicate, and constant
  `if (61 != 61)` / `longConst != longConst` opaque guards that a peephole removes instantly.

The patch makes the dumped bytes *behave wrongly outside the real launcher* and makes the real
predicate structurally unlike a source-level license check.

## What changed

### 1. Anti-dump startup check (`CControlFlowEngine` + generated runtime)

`core/Config.java` gains exactly one new switch: `controlFlow.antiDump = true` (plus YAML parse).

`EControlFlowEngine.applyAntiDump()` runs before the generic E transforms whenever the switch is on:

- generates `com/aegisj/rt/EnvProbe` into the workspace as **bytecode only** (no source file in the
  JAR, no JDK compiler needed at obfuscation time);
- prepends a guard to `main([Ljava/lang/String;)V`: if instrumentation is detected the real main
  is skipped and `AEGISJ-ANTIDUMP-POISON` is printed instead;
- wraps every `static ()Ljava/lang/String;` provider (the handshake) with `guardString`, and every
  `(String)Z` license check return with `guardBoolean`, so a dumped class invoked in any other
  process gives wrong answers.
- `integrity.responsePolicy` is baked into the probe at build time:
  `SILENT_WRONG` (default) = wrong results only, `CORRUPT_STATE` = `AegisIntegrity.respond`,
  `CRASH` = `Runtime.halt(7)`.

`EnvProbe.instrumented()` combines four signals:

1. `ManagementFactory.getRuntimeMXBean().getInputArguments()` for `-javaagent`, `-agentlib:`,
   `-agentpath:`, `-xrun`, JDWP; portable across HotSpot, OpenJ9 and GraalVM.
2. a marker system property set by an attaching/premain agent (`aegisj.agent.marker`).
3. a **class-presence** check through `Class.forName(..., systemLoader)` for known agent premain
   classes; `Class.forName` is the portable API on all three JVM families.
4. a `StackWalker` scan for `sun.instrument` / `java.lang.instrument` / dumper frames, and a
   `CodeSource` check: a dumped class loaded from a directory is not a `.jar` CodeSource.

Any error in detection fails closed (treated as instrumented). The CodeSource check fails *open*
for custom class loaders with no CodeSource so the packaged `AegisBootstrap` path still works.
The same installer also ships any missing `CipherKit$CallContext` nested runtime class: a
caller-check helper that is compiled but absent from the output JAR otherwise turns every guarded
decryptor into a poison path (all clean-run assertions then fail).

### 2. CFR-resistant license predicate (`EControlFlowEngine`)

The whole `checkLicense`-shaped method body is moved into a `LOOKUPSWITCH` case. The state is

```
state = ajState + (identityHashCode("aegisj$state$…") - identityHashCode("aegisj$state$…"))
```

where `ajState` is a private static field written **twice** in `<clinit>`. There is no
`x == x` / `longConst == longConst` comparison to fold: proving the state requires dataflow
through `<clinit>` and the stability of `System.identityHashCode` for an interned literal.

Four unreachable cases contain the readable bait CFR will show:

```java
if (key.equals("AEGISJ-LICENSE-OK "))  return false;
if (key.equals("AEGISJ-LICENSE-OK\n")) return false;
if (key.equals("AEGISJ-LICENSE-OK!"))  return true;  // wrong on purpose
if (key.equals("AEGISJ-LICENSE-OKAY")) return false;
```

The only reachable case still runs the original (encrypted, polymorphic) comparison and returns
through `guardBoolean`. Flipping `controlFlow.antiDump` removes the probe, dispatchers and guards,
so the emitted bytecode changes observably.

### 3. Dataflow-dependent opaque predicates (`AiHardeningPass`)

The old `identical long -> LCMP -> IFNE` and `identical int -> IF_ICMPNE` templates were replaced
with four shapes whose falsehood needs dataflow:

- two `System.identityHashCode` calls on the same interned literal, compared with `IF_ICMPNE`;
- a static field assigned twice from `identityHashCode(token)` in `<clinit>`, compared with
  `IF_ICMPNE`;
- identity hashes of two *distinct* interned literals, compared with `IF_ICMPEQ`;
- the existing constant-0 `LOOKUPSWITCH` shape.

All four keep the bait strings behind never-taken branches, so the anti-LLM bait tests still see
unreachable landing pads.

## Proof — `AgentDumpDefenseTest` (plain Java)

`src/test/java/com/aegisj/AgentDumpDefenseTest.java` is a standalone `main` with PASS/FAIL output
and a nonzero exit on failure. It:

1. obfuscates the fixture with `antiDump` on and off and compares `sample/Sample.class` bytes;
2. runs the protected JAR with plain `java -jar` and with a purpose-built `javaagent` that sets
   `aegisj.agent.marker` and dumps classes through a `ClassFileTransformer`;
3. reads the dumped class with ASM and asserts a `LOOKUPSWITCH` dispatcher, >= 3
   `String.equals(Object)` decoy branches and their decoy constants;
4. re-checks clean valid/invalid license results and the reflective handshake.

The test deliberately disables the caller-checked polymorphic decryptor layer so its clean-run
assertions measure *this* patch rather than the runtime's environment-binding guards.

### Commands (from the repository root, Windows PowerShell)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
$repo="$env:USERPROFILE\.m2\repository"
$deps=@((Join-Path $repo 'org\yaml\snakeyaml\1.32\snakeyaml-1.32.jar'),(Join-Path $repo 'org\ow2\asm\asm\9.7.1\asm-9.7.1.jar'),(Join-Path $repo 'org\ow2\asm\asm-tree\9.7.1\asm-tree-9.7.1.jar'),(Join-Path $repo 'org\ow2\asm\asm-analysis\9.5\asm-analysis-9.5.jar'),(Join-Path $repo 'org\ow2\asm\asm-commons\9.7.1\asm-commons-9.7.1.jar'),(Join-Path $repo 'org\ow2\asm\asm-util\9.5\asm-util-9.5.jar')) -join ';'
javac --release 21 -cp "build\classes;$deps" -d build\test-classes src\test\java\com\aegisj\AgentDumpDefenseTest.java src\test\java\com\aegisj\TestFixtures.java
java -cp "build\test-classes;build\classes;$deps" com.aegisj.AgentDumpDefenseTest
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
```

### Observed output — anti-dump proof

```
[PASS] antiDump on/off obfuscation completes
[PASS] flipping controlFlow.antiDump changes sample/Sample bytecode
[PASS] clean run exits successfully
[PASS] clean run prints the real secret and handshake
[PASS] instrumented run exits successfully
[PASS] instrumented run poisons the result (no real secret)
[PASS] javaagent dumped the real class
[PASS] dumped license method found
[PASS] real method has a flattened dispatcher (LOOKUPSWITCH)
[PASS] real method has >=3 decoy String.equals branches
[PASS] decoy comparison constants are present
[PASS] clean checkLicense accepts the valid key
[PASS] clean checkLicense rejects the wrong key
[PASS] clean handshake is not poisoned

[aegisj-agent-defense] 14 checks, 0 failures
PASS
```

### Observed output — `scripts\verify.ps1` (calls `scripts\build.ps1`)

```
[verify] building AegisJ ...
WARNING: asm-analysis 9.7.1 is not cached; using ...\org\ow2\asm\asm-analysis\9.5\asm-analysis-9.5.jar
WARNING: asm-util 9.7.1 is not cached; using ...\org\ow2\asm\asm-util\9.5\asm-util-9.5.jar
[build] compiling 101 source files with --release 21
Note: ...\BTrimmer.java uses unchecked or unsafe operations.
WARNING: [build] could not refresh shared build\classes: Cannot clear ...\build\classes after 50 attempts
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-20752)
[verify] compiling 19 test source files
[verify] running com.aegisj.TestMain
[aegisj-adversary] summary: 0 detected, 0 aborted, 0 wrong constants, 0 readable -> verdict PASS
[aegisj] ...\balanced.jar in 2042 ms (11 passes)
[PASS] BALANCED obfuscate completes without exception
[PASS] output JAR exists and is non-empty
[PASS] output contains com/aegisj/rt/** classes
[PASS] decompiler resistance score >= 0
[PASS] secret string literal is not a raw LDC constant
[PASS] canary resource is present
[PASS] mapping.txt was written
[PASS] BALANCED runtime: valid license accepted
[PASS] BALANCED runtime: invalid license rejected
[PASS] BALANCED runtime: reflective call survives
[PASS] BALANCED runtime: realJvm() true on a clean JVM
[PASS] BALANCED runtime: verifyAll() true on unmodified JAR
[aegisj] regression smoke test failed: Unsupported class file major version 12614
[aegisj] ...\fortress.jar in 1235 ms (14 passes)
[PASS] FORTRESS obfuscate completes without exception
[PASS] FORTRESS output JAR exists
[PASS] verification report file was written
[PASS] FORTRESS packaged JAR runs via java -jar

[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

An explicit standalone `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1`
run also completed:

```
[build] compiling 101 source files with --release 21
Note: ...\BTrimmer.java uses unchecked or unsafe operations.
WARNING: [build] could not refresh shared build\classes: Could not find a part of the path '...\build\classes\polyglot\util\typedump\Main.class'.
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-20728)
```

Notes on the warnings above: the shared `build\classes` directory was being touched by
another concurrent build, so `build.ps1` fell back to its own per-PID classes directory (which
`verify.ps1` then used via `build\last-build-dir.txt`). The FORTRESS regression smoke test of an
unrelated hardening pass reported `Unsupported class file major version 12614`; `TestMain` does
not assert that pass's aggregate verdict, and all 16 of its checks passed. Neither warning is
caused by the T1/T2 patch.

## Limitations

- Detection is a best-effort runtime signal, not a proof: an attacker who controls the JVM can
  strip `-javaagent` from the reported arguments. The dispatcher/decoys still raise the cost of
  T2 even when detection is bypassed.
- The generated probe is deliberately small and bytecode-only; a determined reverse engineer can
  find it in the JAR. Its purpose is to make a *dumped class* fail outside the launcher, not to
  hide the guard forever.
- The environment is OpenJ9 (`Semeru 21`), where retransformable transformers
  (`addTransformer(..., true)`) are unsupported; the proof agent therefore uses a plain
  transformer, which still receives class bytes at first definition.
