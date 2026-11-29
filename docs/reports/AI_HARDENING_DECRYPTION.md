# Anti-AI Constant-Decryption Hardening

**Status: implemented and proven.** This report documents the polymorphic per-call-site string
decryptors added to AegisJ and the exact commands/output used to verify them.

## 1. Threat model

A scripted deobfuscator (or an LLM reading decompiler output) defeats a single repeated
decryptor shape by (a) recognising `AegisRuntime.s/i/j(...)` as "the decryptor", (b) listing
every `(ciphertext LDC, owner LDC)` pair next to it, and (c) reimplementing the decoder once.
The old emission had exactly that shape.

The hardening breaks all three steps:

1. **Shape polymorphism** — there is no single repeated decryptor call shape.
2. **Runtime-derived salts** — there is no flat list of `(ciphertext, owner)` constants to
   scrape; the per-call-site key owner is computed from the caller class name at runtime.
3. **Decoy plaintexts** — unreachable but verifier-visible branches show plausible wrong values
   (`license accepted`, `debug mode`, `admin`, …) next to decryptor-looking calls.

## 2. Files changed

| File | Role |
|---|---|
| `src/main/java/com/aegisj/module/CConstantEncryptor.java` | Emits the five call shapes, per-site salts and decoy branches. |
| `src/main/java/com/aegisj/rt/CipherKit.java` | Adds `polymorphicOwner(...)` and `polymorphicDummy(...)` shared key derivation. |
| `src/main/java/com/aegisj/rt/PolymorphicDecoder.java` | **New.** Runtime decoder (direct / indy / helper / reflective / sequential entry points). |
| `src/test/java/com/aegisj/PolymorphicDecoderTest.java` | **New.** Plain-Java proof harness (no JUnit), exit nonzero on failure. |
| `core/Config.java` | Adds `Constants.polymorphicDecryptors` plus its YAML parse line (default `true`). |

`PolymorphicDecoder.class` is copied into the protected JAR by `CConstantEncryptor` itself
(idempotent, reads the compiled resource), so the shared `Injector` list and `AegisRuntime` are
left untouched. The packager keeps every `com/aegisj/rt/**` class cleartext, so the decoder is
present in both ordinary and packaged (FORTRESS) JARs.

## 3. The five decryptor call shapes

Shape selection is deterministic per call site:

```
shape = floorMod(seedRotation + ownerRotation + perClassOrdinal, 5)
```

The seed-derived rotation decides *which* shape a given ordinal gets; the ordinal guarantees
that five consecutive sites in one class cover every shape. A fixture with five literals
therefore always exercises all five shapes, as the proof shows.

| # | Shape | Emitted bytecode |
|---|---|---|
| A | direct static call | `invokestatic PolymorphicDecoder.direct(String,String,int)` |
| B | two-hop indy | `invokedynamic` whose BSM is `PolymorphicDecoder.indyBootstrap`, linking to `indyTarget` |
| C | generated helper + dummy | `invokestatic <caller>.aegisj$ph$N(String,String,int,int)` → `PolymorphicDecoder.helper`, with a mutated ordinal key schedule |
| D | reflective | call site builds `"decodeR" + n` with `StringBuilder`; `PolymorphicDecoder.reflective` resolves it via `Class.getMethod` and invokes `decodeR0`/`decodeR1` |
| E | order-dependent | `PolymorphicDecoder.sequence` authenticates only rank 0,1,2… for a caller; out-of-order calls return POISON |

All five decrypt through `CipherKit.decryptString`, using the same AES-GCM/rolling primitives as
the legacy decryptors. The tier argument is advisory — `decryptString` reads the real tier from
the token header — so FAST, STRONG and MAXIMUM builds all work.

### Per-call-site salt

The key owner is **never** an LDC next to the call. Each shape computes the caller class name at
runtime via `MethodHandles.lookup().lookupClass().getName()` and passes a small ordinal (or a
sequence rank / dummy). Inside the decoder:

```
owner = polymorphicOwner(runtimeClassName.replace('.','/'), ordinalOrRank, variant)
      = "<internal-name>#poly|<variant>|<ordinal>"
```

Because the renamer runs before pass C, the runtime name equals the post-rename internal name
used by build-time encryption — decryption is exact even on renamed and packaged builds. The
runtime seed is read reflectively from `AegisRuntime.BUILD_SEED`, avoiding javac constant
inlining that would otherwise desynchronise non-default seeds.

### Decoy plaintexts

For every real literal, an opaque `ACONST_NULL / ACONST_NULL / IF_ACMPNE` branch protects a fake
decryptor call that returns a plausible-but-wrong string. The branch is never taken at runtime
(identity comparison of two nulls), yet it is a genuine jump target, so ASM's `COMPUTE_FRAMES`
keeps the LDC instead of rewriting dead code to `NOP`/`ATHROW`. Both arms leave one `String` on
the stack so the merge verifies.

### Flag behaviour

`constants.polymorphicDecryptors = true` (default) emits the shapes above; `false` restores the
legacy `AegisRuntime.s/sc` emission. The flag flip therefore changes the fixture's bytecode, not
just a guard condition. Methods containing polymorphic sites are added to
`Config.excludedMembers` at pass C time (after the renamer) so later flow/virtualizer passes
cannot corrupt the hand-built stacks, indy links and reflective name builders.

## 4. Proof commands and output

All commands run from the repository root (`.../AegisJ`) on Windows PowerShell with JDK 21.

### 4.1 Build

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

Output (tail):

```
[build] compiling 97 source files with --release 21
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-<pid>)
```

### 4.2 End-to-end self-test

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify.ps1
```

Output (tail):

```
[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

`verify.ps1` rebuilds and runs `com.aegisj.TestMain`, which obfuscates the sample fixture with
BALANCED and FORTRESS (the new flag is on by default in both), then loads/invokes the result.
All runtime checks — including the packaged `java -jar` launch — pass.

### 4.3 Dedicated polymorphism proof

Test classes are compiled by `verify.ps1`; the plain-Java harness can also be run directly:

```
javac --release 21 -cp <classes>;<asm-jars> -d build\poly-test-classes ^
      src\test\java\com\aegisj\PolymorphicDecoderTest.java
java  -cp build\poly-test-classes;<classes>;<asm-jars> com.aegisj.PolymorphicDecoderTest
```

Output:

```
[poly] fixture = ...\aegisj-poly-proof-...\fixture.jar
[PASS] both outputs contain the fixture class
[poly] shapes = [indy, helper, reflective, sequence, direct]
[PASS] at least 4 distinct decryptor call shapes (found 5)
[PASS] all five shape families are present
[PASS] no raw plaintext literal remains as an LDC
[poly] decoy strings = 5
[PASS] decoy plaintexts are present (found 5)
[PASS] flipping constants.polymorphicDecryptors changes the bytecode
[PASS] runtime decrypts a() exactly
[PASS] runtime decrypts b() exactly
[PASS] runtime decrypts c() exactly
[PASS] runtime decrypts d() exactly
[PASS] runtime decrypts e() exactly

[poly] 11 checks, 0 failures
PASS
```

The harness asserts, in order: ≥4 distinct shapes via ASM (5 found), no surviving raw literal,
decoy strings present, flag flip changes the fixture class bytes, and real-JVM decryption of all
five literals. It exits nonzero on any failure.

### 4.4 Full-pipeline sanity check (ad hoc)

A separate probe (fixture obfuscated with BALANCED — renamer, reflection, control-flow and
integrity all enabled, polymorphic decryptors on) loaded the renamed class through a
`URLClassLoader` and recovered all five plaintexts exactly:

```
RENAMED=polyfixture.I90zl8
METHOD ba  -> aegisj-poly-alpha-7f3a91   MATCH=true
METHOD R   -> aegisj-poly-bravo-2c18d4   MATCH=true
METHOD U$R -> aegisj-poly-echo-d81a66    MATCH=true
METHOD qwe -> aegisj-poly-charlie-90fe22 MATCH=true
METHOD k?  -> aegisj-poly-delta-4b7e13   MATCH=true
```

This confirms the `excludedMembers` protection keeps the emitted call shapes intact through the
downstream passes.

## 5. Limitations

* The sequence shape (E) requires its sites to be reached in bytecode order within one cycle;
  a fresh cycle may restart at rank 0. This is intentional (it is the order-dependent property)
  and holds for ordinary method execution as well as the proof harness.
* The decoy branch is a static opaque predicate. A sufficiently aggressive symbolic executor
  could prove it never taken and remove it; it is aimed at decompiler readers and shape-matching
  scripts, not at defeating a full symbolic-execution engine.
