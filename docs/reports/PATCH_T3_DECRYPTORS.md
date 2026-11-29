# Patch report — T3 "ship your own decryptors" attack

**Status: FIXED.** The decisive T3 attack from `challenge/BLIND_DEOBFUSCATION_LOG.md`
(reflectively calling the protected JAR's shipped decryptors in a fresh JVM with ciphertexts
copied from CFR output) now returns POISON for the `reflective` and `sequence` shapes, while
`java -jar` on a freshly protected JAR still prints `AEGISJ_SECRET_LITERAL_7f3a91`.

## What changed

All edits are confined to the assigned file list.

| File | Change |
|---|---|
| `core/Config.java` | Added `Constants.hideBuildSeed = true` plus `constants.hideBuildSeed` YAML parsing. No other config field touched. |
| `src/main/java/com/aegisj/rt/AegisRuntime.java` | Added package-private `seed()` (single LDC site) and non-final `aegisj$strict` flag; `sc/ic/jc` now call `CipherKit.trustedCallerContext(...)` before decrypting when strict. Public `BUILD_SEED` remains **only in source** so the unedited `AegisBootstrap`/`AegisIntegrity`/`StatefulDecoder` keep compiling; it is removed from the *emitted* class below. |
| `src/main/java/com/aegisj/rt/CipherKit.java` | `polymorphicOwner(..., long seed)` now folds a per-build salt into the per-call-site key owner. Added `CallContext`, `callContext`, `trustedCallerContext`, `callerBinaryName` — a StackWalker-based binding check. |
| `src/main/java/com/aegisj/rt/PolymorphicDecoder.java` | Seed via `AegisRuntime.seed()` (no reflective `getField("BUILD_SEED")`). `dec()` rejects untrusted contexts, derives the caller name from the runtime `Class` object on the stack (cross-checked against the `MethodHandles.lookup().lookupClass()` value emitted at the call site), and uses the salted owner. |
| `src/main/java/com/aegisj/module/CConstantEncryptor.java` | Passes `hideBuildSeed` into `Injector.ensureRuntime` and seeds `polymorphicOwner` with the build seed. |
| `src/main/java/com/aegisj/util/Injector.java` | When `hideBuildSeed` is true: removes the public `BUILD_SEED` field from the emitted `AegisRuntime`, splits the seed into four private non-final `aegisj$sfN` fields initialized in `<clinit>`, adds a package-private arithmetic assembler `aegisj$seed()`, replaces every inlined seed long (and any `GETSTATIC BUILD_SEED`) in emitted runtime classes with a call to that assembler, flips `aegisj$strict` to true, and injects the new `CipherKit$CallContext` nested class. The 2-arg `ensureRuntime` preserves an already-hidden state for passes E/F/G. |
| `src/test/java/com/aegisj/OfflineDecryptDefenseTest.java` | New: rebuilds a FORTRESS protected JAR from `TestFixtures.sampleJar()`, ASM-verifies the hidden-seed shape, replays the captured ciphertexts in a **separate JVM**, and verifies the real JAR still prints the secret. |

### Why the environment check distinguishes the two processes

`CipherKit.trustedCallerContext` walks the stack with `RETAIN_CLASS_REFERENCE`:

1. Runtime frames are ignored. Both the original `com.aegisj.rt.*` prefix and (for
   structure-hiding builds) "same package and same class loader as the decryptor" are
   recognised. Internal reflection from shape D (`reflective` → `decodeR0`) is allowed because a
   reflection frame followed by a runtime frame resets the flag.
2. The first external frame is the caller. If it was reached through a
   `java.lang.reflect.Method.invoke` / `jdk.internal.reflect.*` frame, the call is treated as the
   offline harness and rejected. The legitimate call sites reach the decryptor directly; the
   outer reflective invocation used by the tests is *below* the application frame and therefore
   irrelevant.
3. Otherwise the caller's `CodeSource` location must match the decryptor's (plain and
   URLClassLoader-based obfuscated JARs), **or** the stack must contain `AegisBootstrap`
   (packaged `java -jar` path, where application classes are defined by `AegisClassLoader` and
   have no `CodeSource` of their own).

When `hideBuildSeed=false` the strict flag stays false, so `callerCheck` /
`polymorphicDecryptors` behave exactly as before.

## Commands and output

All commands were run from `C:\Users\SkibidiDario\Documents\Default Project\AegisJ`.

### 1. Build

```
> powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
...
[build] compiling 101 source files with --release 21
Note: ...BTrimmer.java uses unchecked or unsafe operations.
[build] PASS -> C:\Users\SkibidiDario\Documents\Default Project\AegisJ\build\aegisj.jar
```

### 2. Existing self-test

```
> powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
...
[verify] compiling 20 test source files
[verify] running com.aegisj.TestMain
...
[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

`PolymorphicDecoderTest` (not part of `verify.ps1`, run explicitly):

```
> java -cp build\test-classes;<classes>;<asm/lib jars> com.aegisj.PolymorphicDecoderTest
...
[poly] 11 checks, 0 failures
PASS
```

### 3. T3 replay / real-JAR proof

```
> java -cp build\test-classes;<classes>;<asm/lib jars> com.aegisj.OfflineDecryptDefenseTest
[t3] fixture  = ...\aegisj-t3-defense-1521561996909988358\sample.jar
[t3] protected = ...\aegisj-t3-defense-1521561996909988358\protected.jar
[PASS] patched obfuscator produced a protected JAR
[PASS] emitted runtime has no BUILD_SEED field
[PASS] emitted runtime splits the seed into >=4 obfuscated fields
[PASS] emitted runtime has an arithmetic seed assembler
[PASS] seed fragments are assembled in <clinit>
[PASS] no whole build-seed long constant in emitted runtime
[PASS] JDK compiler available for offline harness
[PASS] offline harness compiled
[t3] offline harness output:
     reflective=<NUL>aegisj<NUL>
     sequence=<NUL>aegisj<NUL>
     jc=841592647749320431
[PASS] offline reflective shape returns POISON (no plaintext)
[PASS] offline sequence shape returns POISON (no plaintext)
[PASS] offline jc shape returns poison long
[t3] java -jar output: hello AEGISJ_SECRET_LITERAL_7f3a91 reflective-payload
[PASS] real protected JAR still prints the secret
[PASS] real protected JAR still runs to completion

[t3] 13 checks, 0 failures
PASS
```

`<NUL>aegisj<NUL>` is `CipherKit.POISON_STRING` with NUL bytes made visible by the harness.
`841592647749320431` is `0x0BADF00DDEADBEEF`, the poison long (the original log mistook this
value for a successful `jc` decryption).

The harness is a driver generated by the test from the ciphertexts in
`BLIND_DEOBFUSCATION_LOG.md` and compiled with the system `JavaCompiler`. It is launched with
`java -cp <driver-dir> OfflineDecryptDriver <protected.jar>` as a **separate process**, with a
`URLClassLoader` whose parent is `null` and no `AegisBootstrap` frame — the exact conditions of
the original attack. The test sets `packager.hideStructure = false` so the replay targets the
same `com.aegisj.rt.*` helper names the original attack used.

## Notes / limitations

- The public `BUILD_SEED` field still exists in the **source** because four unowned source files
  (`AegisBootstrap`, `AegisIntegrity`, `StatefulDecoder`, `AiStyleAnalyzer`) reference it at
  compile time. The requirement was to remove it from the *emitted* runtime; the ASM check above
  proves `getField("BUILD_SEED")` on a patched JAR's `AegisRuntime` throws
  `NoSuchFieldException`, and no whole-seed long constant survives.
- The seed fragments are still recoverable by a determined reverse engineer who decompiles
  `<clinit>` and re-implements the arithmetic. They are not meant to be secret against a full
  static reversal; the decisive protection is the environment binding, which refuses to run the
  shipped decryptor outside the protected JAR's launch context.
- The attacker can still dump decrypted application classes with a JVM agent (T1). That is a
  separate patch round; this report only covers T3.
