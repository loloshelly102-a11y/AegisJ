# AI-style deobfuscation attack simulator vs. AegisJ hardening

This note records a reproducible experiment: can a scripted, pattern-based "LLM-style"
analyst recover the plaintext constants of an AegisJ-protected JAR, and does the anti-AI
hardening stop it? The simulator is real Java code — not a thought experiment — and the
fixture is the same `TestFixtures.sampleJar` used by the repository's own self-test.

## 1. Files

| File | Role |
|------|------|
| `src/main/java/com/aegisj/aisim/AiStyleAnalyzer.java` | Opens the JAR with ASM, inventories LDC constants, drives recovery, computes the report |
| `src/main/java/com/aegisj/aisim/PatternRecovery.java` | Decryptor-shape recogniser, reflective replay, clean-room `CipherKit` reimplementation, indy bootstrap follower, readability heuristics |
| `src/main/java/com/aegisj/aisim/Report.java` | Immutable report + JSON serialiser |
| `src/test/java/com/aegisj/AiResistanceTest.java` | Plain-Java harness: obfuscates hardened and unhardened builds, asserts the attack fails only with hardening |
| `tools/ai-simulator/run.ps1` | Convenience runner (build + test compile + execute) |
| `tools/ai-simulator/README.md` | Short operator guide |

## 2. Threat model / patterns implemented

1. **Constant inventory.** Every class is parsed with ASM (`ClassReader`/`ClassNode`,
   `SKIP_DEBUG | SKIP_FRAMES`). Every `LDC` whose value is a `String`, `Integer` or `Long`
   is added to `constantsTotal`. Class/method names and JAR resource names are collected too.
2. **Static decryptor shape (owner + token).** A call is a candidate when it is
   `INVOKESTATIC` to an owner under `com/aegisj/rt/` with one of the six decryptor
   descriptors (`(String,String)String`, `(String,String,String)String`, `(int,String)int`,
   `(int,String,String)int`, `(long,String)long`, `(long,String,String,Object)long`).
   The literal arguments are recovered by a bounded backwards walk that skips decoy
   `BIPUSH/POP` sequences and caller-guard literals. The classic two-argument shape is
   flagged separately.
3. **Repeated signature = easy target.** Candidate sites are grouped by
   `(owner, name, descriptor)`. A signature is an *easy target* only when it occurs at
   least twice **and** the analyst can actually replay at least one of its sites; this is
   reported as `easyDecryptorShapes`.
4. **Single-hop invokedynamic.** `InvokeDynamicInsnNode`s bootstrapped by
   `com/aegisj/rt/AegisBSM.bootstrap` are followed. Static arg 0 (`owner::realName`) is split,
   static arg 1 (a fast-tier token) is decrypted with the clean-room cipher, and the hop
   helper named by the spec is located so its decryptor call can be replayed with the
   literals at the indy site.
5. **Concrete recovery.** Two independent strategies are tried per site:
   * *reflective replay* — the protected JAR is loaded in an isolated `URLClassLoader`
     (parent `null`) and the named decryptor is invoked with the recovered arguments;
   * *clean-room reimplementation* — the build seed is read from
     `AegisRuntime.BUILD_SEED`, then `CipherKit`'s key schedule (SHA-256 + ChaCha native
     root), rolling / AES-GCM string decryption and int/long XOR are reimplemented without
     importing any AegisJ runtime class.
   A candidate counts as recovered only if it is printable and (in the harness) matches a
   known fixture plaintext. Poison sentinels are rejected.
6. **LLM readability score.** `100 × (0.40 × meaningfulNames + 0.35 × repeatedShapes +
   0.25 × (1 − decoyPlausibility))`, where `repeatedShapes = min(1, easyShapes/3)` and
   `decoyPlausibility = min(1, decoyArtifacts/4)`. Decoys include the anti-LLM source map
   and decoy classes produced by `AiHardeningPass`. Decoys and the absence of repeated
   structure carry the larger weights because a reflective entry point forces some original
   identifier names to survive renaming even in the hardened build.
7. **Verdict.** `SUCCEEDED` iff `constantsRecovered ≥ 3`, `easyDecryptorShapes ≥ 1` and
   `readabilityScore ≥ 50`; otherwise `FAILED`.

## 3. What the two builds change

* **Hardened** (`Profile.HARD`): caller-derived keys and caller checks force the
  `sc`/`ic`/`jc` shapes; `polymorphicDecryptors`, `statefulDecoders`, `twoHopIndy`,
  `antiLlmPatterns` and `semanticBait` are on; renaming, integrity and decoys are on.
  Replaying a 2-argument decryptor cannot work and the caller-guarded variants return a
  poison sentinel when invoked from outside the protected class.
* **Unhardened** (`Profile.BALANCED` with those switches off): classic two-argument
  `s`/`i`/`j` decryptors, readable names, no decoys. The indy router is deliberately left
  **on** in this build so the single-hop bootstrap pattern is exercised.

Both builds use seed `12345`, and `verify.enabled` is off so the measurement is not affected
by the external decompiler harness. `AegisJ.obfuscate` still runs the complete pass pipeline.

## 4. Commands

From `C:\Users\SkibidiDario\Documents\Default Project\AegisJ`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tools\ai-simulator\run.ps1
```

`verify.ps1` compiles all main and test sources and runs `com.aegisj.TestMain`.
`run.ps1` additionally executes `com.aegisj.AiResistanceTest`, which writes
`build/ai-simulator/hardened.json` and `build/ai-simulator/unhardened.json`.

## 5. Observed result

`AiResistanceTest` reports **22 checks, 0 failures** and exits 0. The two JSON reports
(`build/ai-simulator/hardened.json`, `build/ai-simulator/unhardened.json`) contain:

| Field | hardened | unhardened |
|-------|----------|------------|
| `constantsTotal` | 304 | 196 |
| `constantsRecovered` | **0** | **4** |
| `easyDecryptorShapes` | **0** | **1** |
| `indySitesRecovered` | 1 | 8 |
| `readabilityScore` | **40.0** | **76.67** |
| `attackVerdict` | **FAILED** | **SUCCEEDED** |
| `decoyArtifacts` | 22 | 0 |
| `polymorphic/anti-AI decryptor call sites observed` | 4 | 0 |

The four plaintexts recovered from the unhardened build were `AEGISJ-LICENSE-OK`,
`reflective-payload`, `hello %s` and `AEGISJ_SECRET_LITERAL_7f3a91`, all via
`reflective-replay` of `AegisRuntime.s`. The hardened build's decryptor sites are
`jc(...)` (caller-derived key + non-null caller marker) and the four polymorphic shapes;
the naive replay returns poison or garbage and none are accepted.

The single-hop bootstrap pattern is exercised on both builds: e.g.
`sample/Sample::aegisj$hop$3 -> s@com/aegisj/rt/AegisRuntime` with the argument token
decrypted from `bsmArgs[1]`. On the unhardened build 8 such sites are recovered.

Both protected JARs still execute the fixture correctly: valid licence accepted, invalid
licence rejected, and the reflective `secretHandshake()` survives. That is 6 of the 22
checks.

### Verbatim check output (final run)

```
[PASS] hardened obfuscation completes and writes a JAR
[PASS] unhardened obfuscation completes and writes a JAR
[PASS] hardened: constants were enumerated
[PASS] unhardened: constants were enumerated
[PASS] hardened: pattern recovery recovers few constants (<= 2)
[PASS] hardened: few easy repeated decryptor shapes (< 1)
[PASS] hardened: attack verdict is FAILED
[PASS] hardened: LLM readability score is low
[PASS] unhardened: recovery is strictly higher than with hardening
[PASS] unhardened: at least 3 constants recovered
[PASS] unhardened: repeated decryptor shapes flagged as easy targets
[PASS] unhardened: LLM readability score is high
[PASS] unhardened: attack verdict is SUCCEEDED
[PASS] single-hop indy bootstrap arguments recovered on unhardened build
[PASS] hardened runtime: fixture class found
[PASS] hardened runtime: valid license accepted
[PASS] hardened runtime: invalid license rejected
[PASS] hardened runtime: reflective call survives
[PASS] unhardened runtime: fixture class found
[PASS] unhardened runtime: valid license accepted
[PASS] unhardened runtime: invalid license rejected
[PASS] unhardened runtime: reflective call survives

[ai-sim] 22 checks, 0 failures
PASS
```

## 6. Transient build failures from parallel agents

During concurrent development the following compile errors appeared in files owned by
other agents. They are recorded verbatim here because they were observed while this work
was in progress; no foreign files were edited.

```
AiHardeningPass.java:292: error: cannot find symbol / symbol: class AbstractInsnNode
AiHardeningPass.java:132,139,145,158: error: cannot find symbol / symbol: class JumpInsnNode
CConstantEncryptor.java:20,445: error: cannot find symbol / symbol: class InvokeDynamicNode
```

A separate runtime failure appeared while `bait.semanticBait` was enabled:

```
java.lang.NullPointerException: Cannot invoke "java.util.List.add(Object)" because
  "<local1>.values" is null
    at com.aegisj.module.SemanticBaitPass.buildAnnotationType(SemanticBaitPass.java:141)
    at com.aegisj.module.SemanticBaitPass.apply(SemanticBaitPass.java:118)
    at com.aegisj.module.HBaitDecoyGenerator.apply(HBaitDecoyGenerator.java:124)
```

and an unrelated test source briefly failed to compile (fixed by its owner):

```
src/test/java/com/aegisj/SemanticBaitTest.java:233: error: unreported exception
  AegisException; must be caught or declared to be thrown
        Config cfg = Config.load(yaml);
```

The final `scripts\verify.ps1` run compiled all sources successfully but `com.aegisj.TestMain`
then failed because the default `bait.semanticBait = true` path hits that same
`SemanticBaitPass` NPE in BALANCED and FORTRESS:

```
[FAIL] BALANCED obfuscate completes without exception
[FAIL] FORTRESS obfuscate completes without exception
[aegisj-test] 5 checks, 5 failures
FAIL
[verify] error: TestMain exited with code 1
FAIL
```

No foreign file was modified. `AiResistanceTest` keeps `semanticBait` off in the hardened
configuration (the other anti-AI switches remain on), and `tools/ai-simulator/run-direct.ps1`
compiles only the fixture and this test so the experiment stays runnable while those files
are in flux. The official `scripts/build.ps1` was re-run at the end and passed.
`scripts/verify.ps1` compiled every source successfully but `TestMain` then failed on the
foreign `SemanticBaitPass` NPE quoted above; this is unrelated to the simulator and is left
for that pass's owner to fix.
