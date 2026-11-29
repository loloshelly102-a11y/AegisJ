# AI hardening — naming, control-flow and context poisoning

This report covers the anti-LLM hardening work in `AegisJ`: per-build confusable identifiers,
structurally diverse opaque predicates, unreachable bait literals, a decoy source map, and
removal of the in-JAR symbol table. Every claim below is asserted by a plain-Java test that
reads the **output JAR's bytecode**, not by inspecting the obfuscator's source.

## Owned files changed

| File | Change |
| --- | --- |
| `src/main/java/com/aegisj/module/ARenamer.java` | Deterministic 3-in-4 Unicode/zero-width method naming, 2-in-3 Unicode field naming when `controlFlow.antiLlmPatterns` and profile ≥ HARD; safe reuse of `toString`/`hashCode`/`equals` names with non-Object descriptors; per-declaration call-site remapping so real Object methods stay intact; **in-JAR `aegisj-mapping.txt` now gated on `renamer.embedStackTraceMapping`** instead of `stackTraceTranslator`. |
| `src/main/java/com/aegisj/module/EControlFlowEngine.java` | Under anti-LLM mode, opaque predicates rotate deterministically through all four existing shapes (algebraic, double-written-field `IFGT`, identical-interned `IF_ACMPNE`, arithmetic circuit) instead of relying on a random draw; chains `AiHardeningPass` after the ordinary transforms. |
| `src/main/java/com/aegisj/module/AiHardeningPass.java` (new) | Pass id `F-ai-hardening`, enabled for HARD/FORTRESS + `antiLlmPatterns`. Adds four more predicate shapes, unreachable bait strings, a decoy `AegisRuntimeCompat` class with `toString(I)`/`hashCode(J)`/`equals(Object,int)`, and `META-INF/aegisj/source-map.json`. Idempotent. |
| `src/test/java/com/aegisj/AiHardeningTest.java` (new) | 17 plain-Java PASS/FAIL assertions covering all deliverables, including the mapping-resource default/opt-in behaviour. Exits nonzero on failure. |
| `docs/reports/AI_HARDENING_NAMING.md` (new) | This report. |

`core/Config.java` was **not** edited; the centrally added `ControlFlow.antiLlmPatterns` and
`Renamer.embedStackTraceMapping` fields (and their YAML parse lines) are only read from the
two files above.

## What is observable in the output bytecode

1. **Identifiers.** For each renameable method group, module A cycles
   `confusable → confusable → zero-width confusable → misleading`, giving a deterministic
   ≥75% non-ASCII rate (well above the required 30%). Confusables are Cyrillic/Greek
   homoglyphs; the zero-width variant embeds U+200B/U+200C/U+200D/U+FEFF, which is legal in
   a JVM unqualified name. One in four names is deliberately misleading
   (`AegisRuntime`, `decrypt`, `licenseAccepted`, `getKey`, or `toString`/`hashCode`/`equals`
   **only when the descriptor cannot collide with a real Object override**). Fields use the
   same alphabet at a 2-in-3 rate. `AegisRemapper.mapMethodName` was tightened to check the
   *declaring* class and exact descriptor before rewriting a call site, so a decoy
   `toString(I)` can never redirect a genuine `toString()` call.

2. **Predicate shapes.** Module E now guarantees all four of its shapes appear under
   anti-LLM mode. `F-ai-hardening` appends one of four further shapes per method:
   `LDC long, LDC long, LCMP, IFNE`; `BIPUSH v, BIPUSH v, IF_ICMPNE`; two distinct interned
   literals with `IF_ACMPEQ`; and `ICONST_0` into a `LOOKUPSWITCH` whose keys never include
   zero. The test detected all **eight** shapes in the produced JAR:
   `algebraic, double-written-field, lookupswitch, distinct-interned, identical-interned,
   arithmetic-circuit, long-cmp, int-icmp`.

3. **Context poisoning.** Each never-taken predicate lands in a dead block containing
   `password`, `decrypt`, `AES key` and `license accepted` literals (plus decorated
   variants). The decoy class repeats them in unreachable code inside methods named
   `toString`, `hashCode`, `equals`, `decrypt` and `licenseAccepted`. None of these methods
   is ever invoked, so behaviour is unchanged.

4. **Decoy source map.** `META-INF/aegisj/source-map.json` is a valid-looking source map
   naming invented files (`com/aegisj/crypto/AesKeySchedule.java`,
   `com/aegisj/license/LicenseValidator.java`, `com/aegisj/runtime/PasswordDeriver.java`)
   and invented symbols (`decrypt`, `password`, `AES key`, `license accepted`).

5. **Mapping resource.** The external `mapping.txt` is still written whenever
   `emitMapping=true` (needed for offline stack-trace translation), but the full symbol
   table is no longer shipped inside the protected JAR unless
   `renamer.embedStackTraceMapping=true`. The test asserts both states.

Registration note: `PassManager` is not an owned file, so `F-ai-hardening` is chained from
`EControlFlowEngine.apply` (which already chains `ZkmFixturePass` for the same reason). The
pass checks its own resource/class markers on entry, so registering it in the `PassManager`
as well cannot apply it twice.

## Verification commands and output

Commands were run from `C:\Users\SkibidiDario\Documents\Default Project\AegisJ`.
`build.ps1` prints a long resolved classpath line; it is reproduced verbatim in the script
output but elided here as `<resolved classpath>` for readability.

### 1. `scripts\build.ps1`

```
> powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
WARNING: asm-analysis 9.7.1 is not cached; using
C:\Users\SkibidiDario\.m2\repository\org\ow2\asm\asm-analysis\9.5\asm-analysis-9.5.jar
WARNING: asm-util 9.7.1 is not cached; using
C:\Users\SkibidiDario\.m2\repository\org\ow2\asm\asm-util\9.5\asm-util-9.5.jar
[build] classpath: <resolved classpath>
[build] compiling 97 source files with --release 21
Note: ...\src\main\java\com\aegisj\module\BTrimmer.java uses unchecked or unsafe operations.
Note: Recompile with -Xlint:unchecked for details.
[build] PASS -> C:\Users\SkibidiDario\Documents\Default Project\AegisJ\build\aegisj.jar (classes: ...\build\classes-18384)
```

Exit code `0`.

### 2. `scripts\verify.ps1`

```
> powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
[verify] building AegisJ ...
[build] compiling 97 source files with --release 21
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-3376)
[verify] compiling 13 test source files
[verify] running com.aegisj.TestMain
[aegisj-test] fixture = ...\fixture\sample.jar
[aegisj-adversary] summary: 0 detected, 0 aborted, 0 wrong constants, 0 readable -> verdict PASS
[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

Exit code `0`. (An earlier run failed inside concurrently-owned `SemanticBaitPass`; that
agent fixed it, and the rerun above is clean.)

### 3. `AiHardeningTest`

The script `verify.ps1` compiles every test source, so the test can be run directly against
the classes recorded in `build\last-build-dir.txt`:

```
> java -cp build\test-classes;<build\classes from build\last-build-dir.txt>;<deps> com.aegisj.AiHardeningTest
[ai-test] fixture = ...\fixture\sample.jar
[ai-test] output = ...\out\hardened.jar, classes = 23
[PASS] renamed fixture class present in output JAR
[PASS] identifier set contains confusable Unicode names (>=30% of methods)
[PASS] symbol mapping records Unicode method renames
[PASS] zero-width/confusable characters embedded in JVM identifiers
[PASS] misleading Object-like method names present
[PASS] at least 4 distinct opaque-predicate shapes in output bytecode
[PASS] decoy AegisRuntime-shaped class emitted
[PASS] decoy uses valid-but-different toString/hashCode/equals signatures
[PASS] bait literals live in unreachable decoy code
[PASS] all bait strings present in decoy bytecode
[PASS] bait strings also present in unreachable landing pads of real methods
[PASS] decoy source-map resource emitted with fake names
[PASS] output JAR runs: valid license accepted
[PASS] output JAR runs: invalid license rejected
[PASS] output JAR runs: reflective payload survives
[PASS] aegisj-mapping.txt absent by default (no in-JAR de-obfuscation table)
[PASS] aegisj-mapping.txt embedded when embedStackTraceMapping=true

[ai-test] 17 checks, 0 failures; predicate shapes = [algebraic, double-written-field,
lookupswitch, distinct-interned, identical-interned, arithmetic-circuit, long-cmp, int-icmp]
PASS
```

Exit code `0`.

## Test-isolation details

The fixture is generated inside the test with 48 renameable methods. It deliberately has
**no `main` method and no reflective `getDeclaredMethod` call**, because either one marks
the class as an analysis entry point and freezes every name; the test invokes the obfuscated
`checkLicense`/`secretHandshake` methods through the external `mapping.txt` instead. The
`LEGACY` analysis backend is used so Soot does not require a `main` method, and
`bait.semanticBait` is disabled to keep this proof independent of the separately owned
semantic-bait pass.
