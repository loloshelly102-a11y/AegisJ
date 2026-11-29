# ITEM I — Offline-guard mitigation: stateful decoders, cross-class chains, whole-JAR digest

Status: **implemented**. All 37 checks in `StatefulDecoderTest` pass; the strongest achievable
version is built and proven. This report does **not** claim that offline patching is impossible —
§6 gives a precise residual analysis of what an analyst can still do.

Scope: plan.md §3.4 gap #1/#2 and remaining-gap #5; `docs/LIMITATIONS.md` §2; and the
`ANTI_BYPASS.md` research notes ("cross-class integrity chains and whole-jar digests (future
work)", "stateful/order-dependent decoders … still not implemented").

---

## 1. Files changed

| File | Change |
|---|---|
| `src/main/java/com/aegisj/rt/CipherKit.java` | Added the shared stateful cipher primitives: `mix32`, `statefulNonce`, `statefulStride`, `statefulKeystream`, `statefulTag`, `encodeStateful`, `sha256Bytes`, `constantTimeEquals`. These are used by both the build-time pass and the injected runtime, so emitter and decoder cannot drift. |
| `src/main/java/com/aegisj/rt/StatefulDecoder.java` | **New.** Runtime object holding the per-owner rotating-nonce map (`decode`, `armSequence`, `activate`), the cross-class checksum registry (`chain`, `verifyChain`), and the whole-JAR digest verifier (`computeJarDigest`, `setExpectedJarDigest`, `verifyJarDigest`). |
| `src/main/java/com/aegisj/module/StatefulDecoderPass.java` | **New.** Build-time pass. Injects `configure/armSequence/activate/chain` calls and an `aegisjDecodeSeq(int)` call site into three application classes; `seal(Workspace)` fixes the cyclic chain digests; `sealJar(Path)` embeds the whole-JAR digest as a resource plus a generated installer class. Gated by `constants.statefulDecoders`. |
| `src/test/java/com/aegisj/StatefulDecoderTest.java` | **New.** Plain-Java proof harness, 37 explicit `[PASS]`/`[FAIL]` checks, exits 1 on any failure. |
| `docs/reports/ITEM-I.md` | **New.** This report. |

No other source file was edited. In particular `Config`, `AegisIntegrity`, `AegisRuntime`,
`CConstantEncryptor`, `Injector`, `PassManager`, `AegisJ`, `JarWriter`, `TestMain`, `build.ps1`
and `verify.ps1` are untouched.

---

## 2. What was built

### 2.1 Stateful / order-dependent decoder (gap #2)

The decoder is **not** a closed-form function of its ciphertext. Each owner has a nonce held
only in `StatefulDecoder.NONCE`:

* `armSequence(seed, owner)` — the single startup-only initializer. It is the first call of
  the sequence; repeated calls are ignored, so the sequence cannot be silently re-armed.
  `activate(owner)` seeds additional owners after arming.
* `statefulNonce(seed, owner)` gives the initial nonce; `statefulStride(seed, owner)` is an odd
  per-owner stride. Token *k* for an owner is encrypted under nonce
  `nonce₀ + k·stride (mod 2³¹)`.
* `decode(token, owner)` returns plaintext only if the token's mode matches the configured
  flag, the sequence is armed, this owner is sequenced, and a 32-bit tag computed over
  *(plaintext, current nonce, owner, seed, mode)* authenticates. On success it advances the
  nonce by the stride. Out-of-order, replayed, or substituted tokens fail the tag and return
  `POISON` (`\0aegisj-state-poison\0`).

**Why an offline transformer gets wrong values.** A transformer that reads the bytecode and
reimplements the rolling cipher sees the ciphertext and the tag, but the nonce is *not*
in the token — it exists only in JVM static state that the transformer never executes. Its
closed-form decoder therefore decrypts with the wrong key stream and, critically, cannot
produce authenticating plaintext for ordinals > 0. The real JVM path (which ran
`<clinit>` → `armSequence` and decoded 0,1,2 in order) authenticates correctly. This is proven
both through the public API and through the **injected** `aegisjDecodeSeq(int)` bytecode loaded
by a custom classloader.

### 2.2 Cross-class checksum chain (gap #1)

Three application classes form the cycle: **A holds the digest of B, B of C, C of A**. Each
class's `<clinit>` contains a real injected call
`StatefulDecoder.chain("<nextOwner>", "<digestOfNextOwner>")`. `verifyChain()` requires all
three links and re-reads each named class's bytes, normalizes embedded digests to a canonical
64-zero fill (breaking the circular dependency exactly as module G does), and checks SHA-256.

The build-time circularity is resolved by a two-phase seal: `apply()` writes a
`@@AEGISJ_CHAIN@@<owner>` placeholder, `seal()` temporarily sets every slot to the zero fill,
hashes all three normalized class byte streams, then writes the real digests into the slots.
The runtime verifier performs the inverse normalization. Stripping one class's `<clinit>`
guard removes a required key, so the two remaining classes cannot rebuild the registry.

### 2.3 Whole-JAR digest (remaining gap #5)

`computeJarDigest(Path)` walks the ZIP entries, sorts them by name, and folds `name + 0x00 +
content + 0x00` into SHA-256. The digest resource and its generated installer class are
excluded from the input so re-sealing is stable. `sealJar(Path)` (called after the final JAR
is written) computes the digest and embeds it twice: as `META-INF/aegisj-jar.sha256` and as
an `LDC` in the generated `com/aegisj/rt/AegisJarDigest` class whose `<clinit>` calls
`setExpectedJarDigest(...)`. Adding a single extra resource changes the digest, and
`verifyJarDigest(Path)` detects it (proved below).

### 2.4 Flag wiring (`constants.statefulDecoders`)

`StatefulDecoderPass.enabled(config)` returns `config.constants.statefulDecoders`, so the pass
is a no-op when the flag is off. The pass also injects `configure(seed, flag)` into every
target `<clinit>`. The flag is not a cosmetic guard:

* token mode byte is `1` (stateful) vs `0` (stateless);
* the keystream domain string differs (`|S|` vs `|N|`) and the tag constant differs;
* emitted class bytes differ between a flag-on and a flag-off build;
* at runtime a stateful token with the flag off (or vice versa) returns `POISON`.

`Config` and its YAML loader already contain `constants.statefulDecoders` (default `true`), so
`constants: { statefulDecoders: false }` in a config file flips every one of those behaviours.

---

## 3. Proof harness — exact commands and output

Canonical commands (run from `C:\Users\SkibidiDario\Documents\Default Project\AegisJ` after the
other agents' edits settled):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
java -cp "build\test-classes;build\aegisj.jar" com.aegisj.StatefulDecoderTest
```

`verify.ps1` builds AegisJ, compiles every test source (including `StatefulDecoderTest`) and
runs the end-to-end `TestMain`; it printed `[aegisj-test] 16 checks, 0 failures` followed by
`PASS` (exit 0). The ITEM I test then ran with the freshly built shaded `build/aegisj.jar` on
the classpath (so it is independent of the per-process classes directory introduced by the
build agent). (During the concurrent-agent editing window the same 37 checks were also validated
against an isolated compile of the ITEM I source subgraph, with a one-line `AegisRuntime`
stub supplying only `BUILD_SEED`; result was identical: 37/0.)

Output of the canonical ITEM I command (exit code **0**):

```
[item-i] work = C:\Users\SKIBID~1\AppData\Local\Temp\aegisj-item-i-6212512300015101952

--- (a) stateful / order-dependent decoder ---
[PASS] decoder returns POISON before the startup arm
[PASS] armSequence marks the sequence armed
[PASS] non-sequenced owner returns POISON
[item-i]   detail: nonce after rejected call=1009479943
[PASS] out-of-order call (token 1 first) yields POISON
[PASS] rejected call does not advance the nonce
[PASS] in-order token 0 decrypts
[PASS] in-order token 1 decrypts
[PASS] in-order token 2 decrypts
[PASS] replaying token 2 yields POISON
[PASS] pass enabled() mirrors constants.statefulDecoders
[PASS] injected <clinit> calls armSequence/activate, configure and chain
[PASS] injected aegisjDecodeSeq(int) call site present
[PASS] injected bytecode: ordinal 0 decrypts via JVM execution
[PASS] injected bytecode: ordinal 1 decrypts via JVM execution
[PASS] injected bytecode: ordinal 2 decrypts via JVM execution
[PASS] injected bytecode: out-of-order call yields POISON

--- (b) cross-class checksum chain ---
[item-i]   detail: links=2
[PASS] stripped scenario registers only 2 of 3 chain links
[PASS] removing one <clinit> guard leaves chain verification FAILING
[item-i]   detail: links=3
[PASS] all three guards present register a complete chain
[PASS] complete chain verifies against the real class bytes
[PASS] changing one class byte breaks chain verification

--- (c) whole-JAR digest ---
[PASS] digest resource embedded in the JAR
[PASS] digest installer class embedded in the JAR
[PASS] embedded digest is installed at runtime
[PASS] unmodified JAR verifies
[item-i]   embedded digest = 5fcb3fd55a6a34950202e62f994a6d0f8cb60b157f82d7c64bab3f02337bef18
[item-i]   repacked digest = a31c357d2a5234aff89c8fffe59337dd5991543c16547769a112d2417a41a082
[PASS] repackaging with an extra resource changes the digest
[PASS] repackaged JAR digest mismatch is detected
[PASS] flipping the expected digest also flags the original JAR

--- (d) constants.statefulDecoders output flip ---
[PASS] encodeStateful output bytes differ when the flag flips
[item-i]   detail: on=1 off=0
[PASS] token mode byte records the flag (1 vs 0)
[PASS] flag ON: stateful token decrypts
[PASS] flag ON: stateless token is POISON
[PASS] flag OFF: stateless token decrypts
[PASS] flag OFF: stateful token is POISON
[PASS] pass enabled() mirrors constants.statefulDecoders
[PASS] pass enabled() mirrors constants.statefulDecoders
[PASS] StatefulDecoderPass output class bytes differ with the flag

[item-i] 37 checks, 0 failures
PASS
```

### 3.1 Repository build/verify

```
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
```

```
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
```

Last lines of the passing run:

```
[aegisj-adversary] summary: 0 detected, 0 aborted, 0 wrong constants, 0 readable -> verdict PASS
[PASS] FORTRESS obfuscate completes without exception
[PASS] FORTRESS output JAR exists
[PASS] verification report file was written
[PASS] FORTRESS packaged JAR runs via java -jar

[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

`build.ps1` also passes standalone (`[build] PASS -> build\aegisj.jar`). Neither script was
modified by this item.

---

## 4. Integration notes (intentionally not done here)

`StatefulDecoderPass` is a complete, callable `Pass`, but **it is not wired into
`PassManager`'s hard-coded pipeline** because `PassManager` is outside this item's file
ownership. An integrator needs two one-line changes:

1. Add `new StatefulDecoderPass()` to `PassManager`'s `List.of(...)` (after module G, before
   module H, so later passes do not disturb the injected call sites). The pass is gated by
   `constants.statefulDecoders`, so it is a no-op when the flag is off.
2. Add `"StatefulDecoder"` to `Injector.RUNTIME_CLASSES` (the pass already embeds the class
   itself via `ensureRuntime`, so the protected JAR is self-contained even without this).

`StatefulDecoderPass.seal(workspace)` must be called after all class-rewriting passes, and
`StatefulDecoderPass.sealJar(outputJar)` after `JarWriter.write` — exactly the two-phase
pattern module G uses. The proof harness calls them explicitly and demonstrates the full
lifecycle.

---

## 5. Why this is stronger than stripping `<clinit>` guards alone

Before ITEM I, an analyst could strip every `AegisIntegrity.register(...)` call from
`<clinit>`, rebuild the hash registry, repackage, and deobfuscate at leisure (LIMITATIONS §2).
Now:

* Stripping a chain `<clinit>` call does **not** silently disable the check — it removes a
  required key, so `verifyChain()` fails closed (§3b).
* Patching the decoder call site out and substituting a reimplemented closed-form decoder
  produces **wrong plaintext**, not correct plaintext (§3a). The tag binds plaintext to the
  runtime nonce, which the offline implementation cannot know.
* Repackaging — even adding one innocent resource — changes the whole-JAR digest, which is
  embedded in a generated class/resource and detected at runtime (§3c).
* The native/agent/startup guards that *can* still be stripped are no longer the sole root
  of trust; correctness of decoding itself depends on the sequenced state.

---

## 6. Residual analysis — what an analyst can still do (precise)

This is the honest boundary. None of these are prevented; the claim is only that they raise
cost and require a *full* compromise, not a one-shot guard strip.

1. **Patch every guard and every call site.** An analyst with a bytecode editor can delete
   all `chain`, `verifyChain`, `configure` and `verifyJarDigest` calls, and re-sign the JAR.
   The jar then runs with all ITEM I checks disabled. This remains the fundamental offline
   limit (LIMITATIONS §2, plan §3.4 remaining-gap #1): a self-contained JAR cannot be made
   tamper-proof against an analyst who never runs it. What changed is that a *partial* strip
   (the previously sufficient attack) is now detected and produces wrong output.

2. **Reimplement the decoder from a full dynamic trace.** The nonce schedule is deterministic
   from `(seed, owner, ordinal)`, and `seed` is an `LDC` in every target `<clinit>`. An
   analyst who runs the jar under an instrumented JVM, records the nonces for each decode,
   and reproduces the 32-bit tag/keystream in Python can build a correct offline decoder.
   ITEM I defeats a *closed-form* reimplementation from static ciphertext; it does not
   defeat one that captures the runtime state. Defeating that requires a native root of
   trust or encrypted-at-rest classes with a runtime classloader (LIMITATIONS §4) — neither
   is in this item's scope.

3. **Recompute and re-embed all digests.** The chain digests and the whole-JAR digest are
   ordinary values in bytecode/resources. After patching classes, an analyst can re-run
   `seal()`/`sealJar()` logic (or just patch the expected constants) so the checks pass
   again. The whole-JAR digest detects *unintentional* repackaging; it is not a cryptographic
   signature with a secret key. A signed JAR with a private key outside the artifact would
   be needed for authenticity.

4. **Replay the registry.** `chain("owner", digest)` is a public static method. An analyst
   can call it directly for every owner — including a stripped one — to satisfy
   `verifyChain()`. This is equivalent to patching all guards (item 1); the defense is
   against *omitting* a guard, not against an analyst who deliberately reconstructs the
   whole chain.

5. **Ignore poison and invert heuristically.** Because POISON is a fixed string, an analyst
   can detect it and try ordinals/nonces by brute force (the nonce space is 31 bits, but the
   schedule is only 3–4 calls, so the search is trivial once the algorithm is known). The
   tag is a 32-bit integrity check, not a MAC with a secret key.

6. **Offline emulator / SSVM.** A pure-Java emulator that models static fields can execute
   `armSequence` and the three decodes and recover the plaintexts — exactly the class of
   attack that plan §3.4 C18 counters with null-caller/StackWalker/CodeSource guards. ITEM I
   does not add those guards; it is complementary to them. Combining ITEM I's state with
   module G's caller checks and the native root raises this cost further.

7. **False positives.** In a packaged JAR whose classes are encrypted at rest, the
   no-argument `verifyChain()` resource read may see ciphertext or `null` and report
   tampering on an unmodified artifact. Deployments using `packager.archiveEncryption` must
   load the bytes through the protected classloader, or use the `verifyChain(ClassByteSource)`
   overload with that loader's bytes. This is a correctness caveat, not a protection gap.

**Bottom line:** ITEM I removes the *cheap* offline bypass — stripping one set of `<clinit>`
guards and treating decoders as pure functions. It does not and cannot make a self-contained
JAR mathematically unpatchable; the durable answers remain the runtime
classloader/hidden-class redesign and a native root of trust, both outside this item.
