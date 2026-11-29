# Adversarial Patches

This document summarizes the adversary model in Part 3 of [`plan.md`](../plan.md), the
families of mitigations derived from it, and the concrete AegisJ code that implements
them. The authoritative catalogue is `com.aegisj.patches.PatchCatalog` (build-time),
backed at runtime by `com.aegisj.rt.*`. A file-to-section trace is in
[`IMPLEMENTATION.md`](IMPLEMENTATION.md).

---

## 1. The adversary (plan.md §3.0)

The research in Part 3 is grounded in real deobfuscator source (Diobf/Deobfuscator,
ZKM-27 Full Deobfuscator, the existing `ANTI_BYPASS.md` project). Its important properties:

| Adversary property | Consequence for a protector |
|---|---|
| **No global master pipeline.** `Deobfuscator.transform(...)` runs only the `Supplier<Transformer>` list the caller supplies; each `Composed*Transformer` is a per-vendor bundle. | A patch that defeats one vendor family does not defeat the others — coverage must be per-family. `PatchCatalog` is therefore organized by vendor/pass, not by a single "anti-deobfuscator" switch. |
| **Verification off, errors fatal.** `verifyBytecode()==false` and `continueOnError==false`. | A poisoned decrypter either aborts the whole run (uncaught exception) or silently emits wrong constants — both are wins for the defender. AegisJ's `CipherKit.POISON_STRING` and `AegisRuntime.jc` poison long exploit exactly this. |
| **`SequenceMatch` only skips frames, labels and line numbers.** Contiguity of *real* instructions matters; `NOP` alone is removed by `NopClean`. | Padding must be a real opcode (decoy `IntInsnNode`, `DUP;POP`, extra method call), not `NOP`. |
| **Real symbolic execution exists.** `FrameMatch` + `JumpPredictingAnalyzer` + `OriginalSourceValue` back several string/number passes. | Shape padding is insufficient; change **descriptors and dataflow** — caller-derived keys, custom BSM arity, `IF_ACMPEQ` selectors. |
| **SSVM sandbox is Java-8-only and hardcodes `getJvmVersion()==8`; singleton `Context.getSandBox()`.** Only `ZelixLongEncryptionMPCTransformer` actually executes protected methods, and it always supplies `null` for the third factory argument that real bytecode gets from `MethodHandles.lookup().lookupClass()`. | A null-caller guard in the decryptor factory is decisive inside the sandbox while remaining correct on the real JVM. |
| **Most decryptors are closed-form Java reimplementations**, not executed bytecode. | Any input derived from runtime state (caller class hash, stack frame, resource checksum, startup flag) makes every offline-reimplemented constant wrong. |
| **Unconditional cleanup passes (#4, #6, #7, #9–#12, #15, #33) cannot be evaded.** | They can only be made *observable* (checksums, guards) or *expensive* (floods). AegisJ does not pretend otherwise. |

Two exploitation outcomes are distinguished throughout Part 3:

- **Hard abort** — the deobfuscator throws (e.g. `IllegalStateException`, NPE from a
  `findFirst().get()`, `IndexOutOfBoundsException` from sparse indices).
- **Silent wrong output** — the deobfuscator completes but writes poisoned constants or
  removes a real guard, so the rebuilt JAR misbehaves at runtime. This is the more
  valuable outcome because analysts trust a "successful" run.

---

## 2. Mitigation families

`PatchCatalog` encodes these families; the table maps them to plan sections and the
switches/classes that realize them.

| Family | Plan coverage | AegisJ mechanism | Config keys |
|---|---|---|---|
| **Signature churn** — one extra/different parameter or a different descriptor kills exact `(String)String`, `(J)J`, `(JJLjava/lang/Object;)` matches | §3.1 C4/C9/C14, §3.2 A1/Z6/Q6/Q7/Q9/Q10, §3.3 #33, §3.4 Z6 | `reflection.bsmArity=5`, custom BSM descriptors; `AegisRuntime.sc/ic/jc` extra owner/caller/lookup args; renamed decryptors | `reflection.customBsmDescriptor`, `.bsmArity`, `constants.decryptorNames` |
| **Decoy constants** — extra `IntInsnNode`/String LDC shifts extracted key indices | §3.1 C1/C3/C5, §3.2 A1/ZS, §3.4 XOR strings | Plant non-functional constants adjacent to real ones; runtime ignores them | `constants.decoyConstants` |
| **Break contiguity with real opcodes** — labels/frames/line nodes are skipped, NOP is cleaned | §3.0, §3.2 A1, §3.4 residual islands | Decoy arithmetic, `DUP;POP` before returns, extra call frames in injected helpers | `constants.decoyConstants`, `Patches` |
| **Runtime-derived values** — defeat closed-form reimplementations and constant pooling | §3.1 C4/C14, §3.2 Q9, §3.3 #25/#39–#41, §3.4 gaps | `CipherKit.key/iv` mix build seed + owner + payload; `AegisRuntime.callerIs` uses `StackWalker`; `callerDerivedKey` | `constants.callerDerivedKey`, `.keyFromEnvironment`, `.nonzeroDerivedIv` |
| **Write fields twice** — disqualifies `InlineStaticFieldTransformer` (requires exactly one `PUTSTATIC` in `<clinit>`) | §3.1 C10, §3.2 universal passes, §3.3 #25, §3.4 opaque predicates | Emit a second real write from a rarely-taken startup path; field becomes "live" so removal passes skip the branch | `constants.writeFieldsTwice` |
| **Trap rather than hide** — feed unconditional `removeAll()` passes a real guard so the output verifies but behaves wrongly | §3.2 Z9, §3.3 #5/CGF, ranked strategy #5 | Poison classes / silent-wrong response policy | `bait.poisonedFallback`, `integrity.responsePolicy=SILENT_WRONG`, `trimmer.poisonUnusedDeletion` |
| **Exploit quirks and hardcoded assumptions** — `new byte[16]`, `TABLESWITCH`, regex separators, `0xFF` masks, `cipher1` length bug | §3.2 Q7/QS14, §3.3 #36–#41, §3.4 #1/#2/#3 | `LOOKUPSWITCH` instead of `TABLESWITCH` where applicable; wider masks; `IF_ACMPEQ` selectors; biased switch bounds | `controlFlow.ifAcmpeqPredicates`, `Patches` |
| **Environment/sandbox divergence** — make the protected code behave differently under SSVM/JVMTI/JDWP | §3.1 C18, §4 anti-agent | `AegisRuntime.realJvm()` checks `-javaagent`, `-agentlib:jdwp`, `-xdebug`, `sun.instrument.InstrumentationImpl`, `CodeSource`; `jc` null-caller guard | `integrity.agentDebugDetection`, `.nullCallerGuard` |
| **Watermark / canary / traceability** | §1 §5, §2.8, §4 | `RandomSource.buildTag()`, `AegisIntegrity.canary()`, `bait.canary`, canary resource | `bait.canary`, `canaryFile` |

`PatchCatalog` is the single lookup point used by module passes when they need a
vendor-specific mitigation: each entry records the vendor/pass id, the exact detection
signature from plan.md, the patch to apply, and the config keys that gate it. This keeps
the "why" of an otherwise odd-looking bytecode shape next to the "what".

---

## 3. How the runtime implements the key patches

### 3.1 Nonzero, key-derived IV (`rt/CipherKit.iv`)

The highest-value ZKM patch (plan §3.4 #1) observes that offline DES-family detectors
hardcode a **zero IV** (`new IvParameterSpec(new byte[8])`) and enumerate only
`DES/CBC/PKCS5Padding` and `DES/CBC/NoPadding`. A nonzero IV makes every one of those
reimplementations fail padding.

AegisJ does not emit DES at all — it emits AES-GCM — but the same principle is applied
and is strictly stronger. In `CipherKit.iv(byte[] key, byte[] payload)`:

1. start from the first 12 bytes of the derived AES key;
2. XOR-fold the payload bytes into that buffer (so the IV depends on each literal);
3. hash with SHA-256 and take 12 bytes;
4. replace any zero byte with `0x5A` — **guaranteeing a nonzero IV**.

`CipherKit.aesGcm` passes this IV in a `GCMParameterSpec(128, iv)`. Any offline detector
that assumes a zero IV, a fixed 8-byte DES IV, or ECB/default-padding semantics decrypts
the token into garbage or throws. Config: `constants.nonzeroDerivedIv`.

### 3.2 Unpadded URL-safe tokens (`CipherKit`, `AegisClassLoader`)

HP888's packer pass (plan §3.1 C15) takes the **last** `LDC String` ending in `"=="` as
the AES key. AegisJ encodes every ciphertext with
`Base64.getUrlEncoder().withoutPadding()` in both `CipherKit.encryptString` and
`AegisClassLoader.encryptClassBytes`. No token ever ends in `"=="`, so `key.get()`
resolves to null and the deobfuscator's key search aborts instead of recovering the key.
`CipherKit.decryptString` returns `POISON_STRING` (`\0aegisj\0`) on any malformed token
rather than throwing a data-dependent exception, and the padding-free URL-safe alphabet
also removes the `+`/`/` characters that several regex-based token matchers expect.

### 3.3 Runtime-assembled algorithm strings (`CipherKit.aesGcm`)

Plan §3.4 #3 notes that every JCE detector keys on
`previous instanceof LdcInsnNode && algorithm.equals("DES/CBC/PKCS5Padding")`, and
usually on the exact `(Ljava/lang/String;)Ljavax/crypto/Cipher;` descriptor.

`CipherKit.aesGcm` builds the transformation at runtime:

```java
String algo = new StringBuilder().append("AE").append('S').append('/')
        .append("GC").append('M').append('/').append("No").append("Padding").toString();
Provider p = Security.getProvider("SunJCE");
Cipher c = p == null ? Cipher.getInstance(algo) : Cipher.getInstance(algo, p);
```

A `+` of string literals would be folded by `javac` into a single `LDC`, so the algorithm
name is genuinely assembled with `StringBuilder` at runtime; the two-argument
`Cipher.getInstance(String, Provider)` overload also breaks the exact one-argument
descriptor detectors key on. This is always active in the shipped runtime; the
`constants.runtimeAlgorithmStrings` config key is retained as a compatibility no-op.

### 3.4 `IF_ACMPEQ` opaque predicates (module E)

Plan §3.3 #36/#14 and §3.4 #29 observe that ASM-based analyzers fold conditions only for
Integer/null constants and never fold `IF_ACMPEQ`/`IF_ACMPNE`. An `IF_ACMPEQ` between
interned string literals is therefore a predicate whose truth the obfuscator knows but
the analyzer cannot prove. Module E's `controlFlow.ifAcmpeqPredicates` flag adds an interned-literal branch variant to
the predicate library; `branchFlattening` is an independent transform and frames are
recomputed by the writer so the branch verifies. `controlFlow.maxSpeedOverheadPercent` is
currently parsed but not enforced — there is no runtime budget governor.

### 3.5 Double `PUTSTATIC` (`constants.writeFieldsTwice`)

`InlineStaticFieldTransformer` (plan §3.2 universal passes, §3.3 #25) only inlines a
field when `PUTSTATIC` appears **exactly once**, inside `<clinit>`, with a one-way
constant producer and nowhere else. The same rule guards qProtect IVs/salts, Allatori
keys and ZKM long-key statics.

AegisJ emits a second real `PUTSTATIC` inside `<clinit>` for sensitive statics (module C),
and the opaque-predicate field written twice by module E. The field therefore no longer
matches the "exactly one `PUTSTATIC` in `<clinit>`" inlining rule and survives those passes.
Note this is a build-time shape change, not a runtime-guarded startup path. Config:
`constants.writeFieldsTwice`.

### 3.6 Null-caller guard (`AegisRuntime.jc`, §3.1 C18 / §3.4 Z6)

The decisive SSVM observation is that `InvocationUtil.invokeReference(factory, k1, k2,
reference(memoryManager.nullValue()))` always passes `null` as the third argument, even
though real bytecode supplies `MethodHandles.lookup().lookupClass()`. AegisJ's long
decrypter factory signature keeps that `Object lookupClass` parameter and checks it:

```java
public static long jc(long ct, long seed, String owner, Object lookupClass) {
    if (lookupClass == null) return 0x0BADF00DDEADBEEFL;
    if (!realJvm()) return 0x0BADF00DDEADBEEFL;
    return CipherKit.decryptLong(ct, seed, owner + "#long");
}
```

`realJvm()` additionally rejects agent/JDWP/debug arguments, the presence of
`sun.instrument.InstrumentationImpl`, and a missing `CodeSource` (SSVM-installed classes
have none). Under SSVM the guard returns a wrong-but-valid long; with
`verifyBytecode()==false` the deobfuscator reports success while the rebuilt artifact is
silently broken. Config: `integrity.nullCallerGuard`, `integrity.agentDebugDetection`.

### 3.7 Poison values (`CipherKit.POISON_STRING`, `AegisRuntime`, `AegisVM`)

Poison values are the response layer that makes the guards above *silent* rather than
loud:

| Poison | Where | Effect |
|---|---|---|
| `CipherKit.POISON_STRING = "\u0000aegisj\u0000"` | `decryptString` on bad magic/short blob/decrypt exception | Callers see an impossible string; no exception for the deobfuscator to catch and report. |
| `0x5DEECE66` / `0x0BADF00DDEADBEEFL` | `AegisRuntime.ic` / `.jc` on caller or environment failure | Wrong-but-valid integers/longs, matching plan §3.1 C18's `POISON.decrypt(J)`. |
| `AegisVM.poisonFor(program, key)` | Unknown opcode, guard exhausted, `!realJvm()` | Returns `Integer.valueOf(0xAE615 ^ key)` instead of throwing. |
| `AegisIntegrity.respond` default `SILENT_WRONG` | watchdog / tamper detection | Marks `tampered` and lets callers consult poisoned values; other policies throw/halt/delay. |

---

## 4. Highest-value patches

These are the patches with the widest cross-vendor payoff (plan §3.2 ranked strategy and
§3.4 "three highest-value novel patches").

| Patch | Plan reference | Implementation | Config / code |
|---|---|---|---|
| **Nonzero (key-derived) DES IV** | §3.4 #1 — breaks the entire offline DES/PKCS5/NoPadding family built on a zero IV | AegisJ emits AES-GCM with a 12-byte, key- and payload-derived IV with every zero byte replaced by `0x5A`. DES is not emitted, so every DES-shaped detector is inapplicable. | `constants.nonzeroDerivedIv`; `CipherKit.iv` |
| **Member-indy 63-case switch bias** | §3.4 #2 — `ResolverModel.build()` requires `min==0 && max==62 && labels.size()==63` | **Catalogued research note, not emitted.** AegisJ does not emit a member-indy 63-case table switch; it uses non-standard BSM arity and dummy `bsmArgs` so its own sites are outside that detector's shape. See `docs/LIMITATIONS.md`. | `reflection.dummyBsmArgs`, `reflection.bsmArity`; `PatchCatalog` entry ZKM27-02 |
| **Runtime cipher string** | §3.4 #3 — disables all detectors keyed on a literal algorithm string / exact `Cipher.getInstance(String)` descriptor | Assembled with `StringBuilder` and the `(String, Provider)` overload (see §3.3). Always on. | `CipherKit.aesGcm` |
| **SSVM null-caller poison** | §3.1 C18, §3.4 Z6 — sandbox always supplies `null` for `lookupClass()` | Null check + `realJvm()` guards → `0x0BADF00DDEADBEEFL`; silent wrong constants, hard abort via unsupported features where needed. | `integrity.nullCallerGuard`, `integrity.agentDebugDetection`; `AegisRuntime.jc` |
| **Signature churn** | §3.2 ranked #1, A1/Z6/Q6/Q7/Q9/Q10 — exact descriptors are the deobfuscators' primary signature | Extra parameters (`sc`, `ic`, `jc`), 5+ argument BSM descriptors, non-numeric indy names, renamed user methods. The injected decryptor API names are fixed. | `reflection.bsmArity`, `reflection.dummyBsmArgs`, renamer; `AegisRuntime` |
| **Decoy constants** | §3.2 ranked #2, A1/ZS/C1 — extra `IntInsnNode` shifts key indices | Non-functional constants adjacent to real keys; one computed slot invalidates pool recovery; decoy fields/strings in bait classes. | `constants.decoyConstants`, `bait.honeypots`, `bait.lureCount` |
| **Write fields twice** | §3.2 universal passes, §3.3 #25, §3.4 #29 — disqualifies static inlining and makes fields non-foldable | Second real `PUTSTATIC` inside `<clinit>` for sensitive statics and the opaque-predicate field. | `constants.writeFieldsTwice`; modules C/E |
| **Trap, don't hide** | §3.2 ranked #5, CGF, Z9 — unconditional `removeAll()` passes can be fed real guards | Poison/restore fallback classes, `SILENT_WRONG` policy, silently wrong poison values, reflective invalid method for unused-method deletion. | `bait.poisonedFallback`, `integrity.responsePolicy`, `trimmer.poisonUnusedDeletion`; `Patches` |

---

## 5. Relationship to PatchCatalog and verification

`com.aegisj.patches.PatchCatalog` is a build-time **reference catalogue** of the entries
above: it ties each plan.md patch id (C1–C18, A1, Z4/Z5/Z6/Z9/ZS, Q6/Q7/Q9/Q10/QS14,
universal passes, general/peephole passes, ZKM-27 families) to its detection signature and
mitigation text. It is inspectable with `aegisj --patches`. It is **not** a pass driver:
entries whose mitigation is not realized in code are research notes. The injected runtime
and modules C/D/E/G/H/I supply the mechanisms that are actually emitted.

Verification of these patches is inherently two-sided:

- The bundled self-test (`scripts/verify.ps1` → `TestMain`) confirms that the *stated*
  mitigations are present in the output (encrypted literals, injected runtime classes,
  canary, mapping, report) and that the artifact still runs correctly.
- Confirming that a named deobfuscator actually fails requires running that tool
  externally; AegisJ exposes `verify.runExternalTools`, `verify.regressionCommands` and
  `verify.decompilerResistanceThreshold`, but does not bundle Diobf, ZKM-27,
  java-deobfuscator, jadx, CFR or SSVM. See [`LIMITATIONS.md`](LIMITATIONS.md).
