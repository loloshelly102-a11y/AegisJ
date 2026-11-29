# AegisJ — Deep Research & Implementation Plan for the "Perfect" JAR Obfuscator

> Scope: latest encryption, anti-tamper, bait/decoy and obfuscation methods used by Allatori,
> Zelix KlassMaster (ZKM), Stringer, Protector4J, Wibu AxProtector, JShield/Virbox — and a
> concrete engineering plan to implement all of them. Later sections add adversarial
> hardening patches derived from real deobfuscator source code.

---

## PART 1 — DEEP RESEARCH: The State of the Art in JAR Protection

### 0. The fundamental constraint (why "perfect" is impossible, but "practically unbreakable" is approachable)

A `.jar` is just a ZIP of `.class` files. Whatever you do, the JVM must eventually receive
**valid, verifiable bytecode** (or you replace the JVM itself). This creates four attack
surfaces a protector must defend:

| Surface | Attacker tools | What leaks |
|---|---|---|
| **Static decompilation** | jadx, CFR, FernFlower/Quiltflower, Procyon, Krakatau, Recaf, Bytecode Viewer | Source-level logic, strings, constants, algorithms |
| **Static deobfuscation** | java-deobfuscator, Radon, DeBogus, custom ASM scripts | Renaming reversal (limited), string decryption, CFO cleanup |
| **Dynamic instrumentation** | JVMTI agents, `-javaagent`, JDI/JDWP, Frida, Attach API, memory dumpers | Decrypted strings/classes in memory, runtime secrets, hooks |
| **Tampering** | byte patching, re-signing, repackaging, bytecode rewriting | License bypass, logic modification, feature unlock |

**Key insight:** no obfuscation is theoretically unbreakable (indistinguishability obfuscation
is not practical here). The goal is to **maximize attacker cost** across all four surfaces via
*layered* defenses, so breaking one layer doesn't yield the secret.

---

### 1. Generation 1 — Name & layout obfuscation (the baseline)

- **Identifier renaming**: classes, fields, methods, params, locals to short/meaningless names
  (`a`, `b`), Unicode homoglyphs (О vs O), overloaded names (many methods with same name,
  different signatures).
- **Method parameter changes** (ZKM "unique"): add/remove/reorder parameters, pass dummy args.
  This hardens string/integer decryption because the decryptor signature becomes unpredictable.
- **Debug-info stripping / scrambling**: remove `SourceFile`, `LineNumberTable`,
  `LocalVariableTable`, `LocalVariableTypeTable`, `InnerClasses`, `Signature`, annotations; or
  *scramble* line numbers while keeping a mapping for stack-trace translation (ZKM Line Number
  Scrambling, Allatori's stack-trace utility).
- **Trimming**: remove unused classes/methods/fields (ZKM "Trim", ProGuard/R8).
- **Package flattening / repackaging**.

Limitation: renaming is lossy but doesn't hide *logic*.

---

### 2. Generation 2/3 — Control-flow obfuscation (CFO)

This is where Allatori and ZKM differentiate themselves. Real CFO makes decompilers emit
`goto`, labels, `MISSING_BLOCK_LABEL`, or fail outright.

#### 2.1 Opaque predicates
Conditions whose truth is known to the obfuscator but hard for an analyzer to deduce:
- **Static**: algebraic identities (`(x*x - x) % 2 == 0`), hash-based, modular arithmetic,
  Collatz-conjecture-style, recursive Fibonacci predicates (CMC 2025 paper).
- **Dynamic**: predicate depends on runtime state (environment, input) but constrained so the
  "real" path always executes.
- **Anti-DSE (2025 frontier)**: Cao et al. (CMC 2025, DOI 10.32604/cmc.2025.062743) build opaque
  predicates specifically resistant to **dynamic symbolic execution** — hash-based predicates
  with branch functions that explode solver time.

#### 2.2 Bogus control flow / dead code insertion
Insert unreachable blocks with plausible instructions. Decompilers must render them, inflating
and confusing output.

#### 2.3 Control-flow flattening
Replace structured if/for/while with a dispatcher loop + state variable:

```java
int state = 0;
while (true) {
  switch (state) {
    case 0: /* block A */ state = computeNext(); break;
    case 1: /* block B */ state = 2; break;
    ...
  }
}
```

#### 2.4 Mixed Boolean-Arithmetic (MBA) & instruction substitution
Replace `a + b` with `(a ^ b) + 2*(a & b)`, or layer nested bit-mask expressions. Such
expressions defeat pattern matching and decompiler simplification.

#### 2.5 Exception obfuscation (ZKM specialty)
Use `try/catch/finally/throw` as control-flow primitives; populate fake stack-trace frames;
corrupt exception tables so decompilers produce invalid Java.

#### 2.6 Third-generation / interprocedural CFO (ZKM)
Flow obfuscation built on **method parameter changing** — control flow depends on generated
method signatures, making automated normalization very hard.

#### 2.7 Verifier-hostile tricks
Crafted StackMapTable frames, `goto` into exception ranges, unreachable code after `return`,
`tableswitch` jumps — forcing decompilers to fall back to raw bytecode or crash.

**Cost data (ZKM):** flow "light" ≈ +2% size / −5% speed; "normal" ≈ +3% / −7%;
"aggressive" ≈ −10% speed and can expose JIT bugs.

---

### 3. Data & string encryption

#### 3.1 Evolution
1. **XOR with a constant byte** — trivially defeated.
2. **RC4 / AES / custom stream ciphers** with per-string or per-class keys.
3. **Caller-checked decryption** (Stringer `checkCaller`, `hideAccess`): the decryptor verifies
   its caller via `StackWalker`/reflection — if called from a deobfuscator harness, returns
   garbage or crashes. Direct references replaced with reflective calls.
4. **Key derivation from environment/license/hardware** — key isn't embedded, derived at runtime.
5. **Integer/Long constant encryption** (ZKM) — encrypt numeric literals too.

#### 3.2 Class/archive encryption (packers)
- **Custom ClassLoader** decrypts class bytes at load (Wibu AxProtector: AES-256, per-class,
  native JNI decryption, CodeMeter dongle). Weakness: loader is a single interception point.
- **Native/VM-integrated** (Protector4J P4JX): AES-256-GCM archive, per-app derived keys,
  encrypted Metaspace, guarded JIT, integrity inside a customized HotSpot.
- **Resource encryption** (Stringer) for config files, images, etc.

#### 3.3 White-box considerations
Keys must be hidden via **white-box cryptography**, splitting/secret sharing, and constant
blending — any Java-only key is recoverable with a debugger.

---

### 4. Anti-tamper & integrity

- **Bytecode checksums**: hash each class/method at build time; at runtime load own bytes via
  `getResourceAsStream` and compare SHA-256/CRC.
- **JAR-level**: verify manifest entries, `CodeSource`/`ProtectionDomain` signers, JAR sealing.
- **Self-modification detection**: re-read own class bytes and compare to expected hash.
- **Anti-debug / anti-agent (ACM 2024 self-protection)**: detect `-javaagent`,
  `-agentlib:jdwp`, `-Xdebug` via `RuntimeMXBean.getInputArguments()`; scan loaded classes for
  `sun.instrument`, `java.lang.instrument`; verify stack frames via StackWalker; native
  `fork()+ptrace` self-attach, `mprotect`, timing checks.
- **Response policy**: silent wrong results, corrupted state, honey-token behavior, delayed
  activation, license revocation / phone-home — don't always crash immediately.

---

### 5. Bait, decoy & deception (the "bait" layer)

- **Decoy classes/methods**: plausible names (`LicenseValidator`, `SecretKey`, `Decryptor`,
  `NativeBridge`) containing fake logic and fake keys.
- **Honeypot fields/strings**: `PASSWORD = "hunter2"`, `API_KEY = "..."` with fake values.
- **Fake decryption routines**: produce plausible-looking but wrong plaintext.
- **Beaconing decoys**: a decoy resource/class that, when accessed by an unpacker, triggers a
  network callback identifying the leak.
- **Canaries / software watermarking** (Palsberg et al.): unique per-licensee marker via opaque
  predicates or graph signatures to trace leaked builds. ZKM incremental obfuscation ensures
  consistent marking.
- **Fake stack traces / debug info** to mislead dynamic analysis.
- **Poison classes**: behave incorrectly if instrumented or decompiled under specific conditions.

---

### 6. Virtualization (VM-based obfuscation) — the strongest layer

Translate selected Java methods into a **custom instruction set** interpreted by an embedded VM:

```
private static final byte[] ops = { (byte)0xCA, 0x12, 0x4F, ... };
public boolean checkLicense(String k) {
    return VM.exec(ops, 129, new Object[]{k});
}
// VM interpreter: flattened switch, randomized opcodes per build,
// encrypted operands, nested interpreters ("Abyss"), native core.
```

Features: per-build randomized opcode map; operand encryption, virtualized instruction addresses;
superinstructions; nested interpreters; native interpreter core; watermarks that break
virtualization if the carrier is removed.

Weaknesses: huge slowdown (10x–1000x), size blowup, and academic deobfuscation (Coogan 2011,
Salwan 2018, VMSpec 2026). Still the highest-cost layer.

---

### 7. Vendor / tool landscape

| Tool | Renaming | CFO | String/const enc | Anti-tamper | Bait/decoy | VM/Native |
|---|---|---|---|---|---|---|
| **Allatori** | Yes | flow + extensive | Yes (FAST/STRONG) | debug obf, watermark | limited | No |
| **Zelix KlassMaster** | Yes + param changes | light/normal/aggressive + exception + 3rd-gen | Yes (invented it) + int/long | stack trace translate | incremental canaries | No |
| **Stringer (Licel)** | Yes | hideAccess | Yes caller-checked | cert/JAR/bytecode checks, sealing | some | No |
| **DashO (PreEmptive)** | Yes | Yes | Yes | Yes | Yes | No |
| **Skidfuscator** | Yes | Yes | Yes | Yes | Yes | partial |
| **Protector4J** | Yes | Yes | Yes | Yes (integrity in custom JVM) | Yes | Yes (P4JX, AES-GCM, custom HotSpot) |
| **Wibu AxProtector** | Yes | Yes | Yes (AES-256 native) | Yes (CodeMeter) | Yes | Yes (native JNI) |
| **JShield / Virbox** | Yes | Yes | Yes | Yes | Yes | Yes (custom VM, native) |

> Note: searches found no product/paper named "JCin". The closest functional equivalents are
> JShield, Virbox, Protector4J and Wibu AxProtector (VM/native packers).

---

### 8. Adversary model — what the "perfect" obfuscator must survive

1. **Decompiler battery**: jadx, CFR, FernFlower, Procyon — success = readable output = failure.
2. **Deobfuscators**: java-deobfuscator (string/CFO transformers), Radon, DeBogus, and the
   Diobf/Deobfuscator project analyzed in Part 3.
3. **Dynamic**: attach JVMTI agent, dump all loaded class bytes, hook decryptors, Frida.
4. **Symbolic execution & LLM deobfuscation**: ChatDEOB (2025), ALMOND (2025). Anti-DSE opaque
   predicates and VM randomization are the current counters.

---

## PART 2 — IMPLEMENTATION PLAN: "The Perfect JAR Obfuscator" (AegisJ)

Guiding principles: **defense in depth**, **correctness first**, **configurable profiles**
(speed <-> protection), **per-method granularity**, **deterministic/incremental builds**.

### 2.1 Tech stack
- **Java 21+**, **ASM 9.x Tree API** (all bytecode transforms), **Soot/whole-program analysis**
  (call graph, reachability, reflection resolution via TamiFlex-style configs), **Byte Buddy**
  for runtime-generated helpers.
- **picocli** CLI, Maven/Gradle plugins, **JUnit 5** verification harness.
- Optional **native stub** (JNI/C) for the packer tier.

### 2.2 Pipeline architecture

```
JAR/WAR input
   |
[Ingest] -> parse classes, resources, manifest
   |
[Analysis] -> call graph, reachability, reflection/serialization entrypoints, annotations
   |
[Pass Manager] - ordered, dependency-aware, frame-recomputing:
   1. Trimmer (remove truly unused code - BUT keep decoys)
   2. Renamer (overloads, homoglyphs, mapping file)
   3. Constant Encryptor (strings, ints, longs + caller-check)
   4. Reflection/Hide-Access Rewriter (invoke dynamic, MethodHandles)
   5. Control-Flow Engine (opaque predicates, flattening, MBA, exception obf)
   6. Virtualizer (selected methods -> custom ISA)
   7. Integrity/Anti-Tamper Injector (hashes, cert checks, agent/debug detection)
   8. Bait/Decoy Generator (decoys, honeypots, canary watermark)
   |
[Packager] -> optional AES-GCM archive + custom ClassLoader/native stub -> sign
   |
[Verify] -> JVM -verify, regression tests, decompiler-resistance score, perf budget
```

### 2.3 Module specs

**A — Renamer.** Overload-heavy naming, Unicode confusables, dictionary mode. Exclusion rules
for reflection/serialization/RMI/Beans/OSGi/Spring. Emit `mapping.txt` + stack-trace translator.

**B — Trimmer.** Reachability from entrypoints; remove dead methods. Keep or *add* decoys.

**C — Constant Encryptor.** Three tiers: `FAST` (per-class XOR+roller), `STRONG` (AES-CTR with
per-literal keys derived by HKDF from build seed + class name), `MAXIMUM` (key derived from
environment/license, caller-checked reflective decryptor). Integer/long encryption using MBA
blending. Decryptor injected as static methods with randomized names.

**D — Reflection/Hide-Access Rewriter.** Replace selected calls with `MethodHandle`/`invokedynamic`
bootstrap or reflective calls. Decryptor caller-check via `StackWalker`.

**E — Control-Flow Engine.** Predicate library (algebraic, hash, Collatz, recurrence, anti-DSE),
flattener with dispatcher switch, bogus CFG, MBA superoptimizer, exception-table obfuscation.
Recompute frames with `ClassWriter.COMPUTE_FRAMES`.

**F — Virtualizer (opt-in per method).** Lift bytecode to IR -> per-build random opcode map ->
encrypted operand stream + flattened dispatcher -> superinstructions -> optional native interpreter.

**G — Integrity/Anti-Tamper Injector.** Per-class SHA-256 checksums, JAR signature/`CodeSource`
verification, JAR sealing. Agent/debugger detection. Stack-frame verification. Configurable
response policy.

**H — Bait/Decoy Generator.** Decoy classes with plausible names, honeypot strings/fields, fake
decryption routines, unique canary watermark, beacon hook (opt-in).

**I — Packager.** Optional custom AES-256-GCM archive with per-app key derivation; custom
ClassLoader or native JNI bootstrap; sign final JAR.

### 2.4 Configuration model
YAML/XML config + annotations: `@Obfuscate(profile=MAXIMUM)`, `@NoObfuscate`, `@Virtualize`,
`@EncryptString`, `@Decoy`. Profiles: `BALANCED`, `HARD`, `FORTRESS`.

### 2.5 Pass-ordering rationale
Renaming before encryption; encryption before CFO (decryptor logic itself flow-obfuscated);
integrity injected late; decoys before packaging; verification last.

### 2.6 Correctness & pitfalls checklist
Recompute stack map frames; test on HotSpot, OpenJ9, GraalVM. Respect `invokedynamic`, lambdas,
Kotlin, Scala, records, modules. Avoid breaking reflection, serialization, RMI, annotations,
dynamic proxies, native methods. Budget overhead (default CFO <= ~7-10% speed). Avoid anti-tamper
false positives; provide opt-outs.

### 2.7 Roadmap

| Phase | Deliverable |
|---|---|
| **MVP (8-10 wks)** | Ingest, ASM pipeline, renamer, string/int encryption, basic CFO, verifier harness |
| **Phase 2 (6-8 wks)** | Caller-check + reflection rewrite, integrity/anti-tamper, decoy generator, stack-trace translator, build plugins |
| **Phase 3 (8-12 wks)** | VM virtualizer (superinstructions, randomized ISA), native JNI bootstrap, archive encryption, canary watermarking |
| **Phase 4 (ongoing)** | Adversarial evaluation against jadx/CFR/java-deobfuscator/agent dumpers; anti-DSE research; LLM-deobfuscation resistance tests |

### 2.8 Success metrics
- **Correctness**: 100% of regression tests pass post-obfuscation.
- **Size/speed**: within configured budgets.
- **Decompiler resistance**: jadx/CFR output unreadable or failing on >=90% of protected methods.
- **Deobfuscator survival**: Diobf/java-deobfuscator/Radon cannot recover strings or flatten CFG.
- **Tamper detection**: 100% detection of patched bytes, repackaging, and agent attachment.
- **Traceability**: every build carries a unique, verifiable canary.

---

## Bottom line

The "perfect" obfuscator is not one trick but a **correctness-first pipeline combining all
layers**: (1) renaming/trimming, (2) multi-tier string/constant encryption with caller checks,
(3) aggressive CFO including anti-DSE opaque predicates and exception obfuscation, (4) VM
virtualization of critical methods, (5) integrity + anti-debug/anti-agent checks, (6)
bait/decoy/canary deception, and (7) optional native/archive encryption that moves the trust
boundary off plain bytecode. Build it as **ordered, configurable passes with a verification
harness**, and continuously test against the real adversary toolchain — because it is an
endless cat-and-mouse game.

---

## PART 3 — ADVERSARIAL HARDENING PATCHES (derived from real deobfuscator source)

Source: `https://github.com/Diobf/Deobfuscator` (master, downloaded to
`downloads/Diobf-Deobfuscator-master`). Local references:
`C:\Users\SkibidiDario\Documents\ZKM-27-Full-Deobfuscator-main` and
`C:\Users\SkibidiDario\Documents\ZelixKlassMaster-27-mainobfuscator\ANTI_BYPASS.md`.

### 3.0 How the adversary actually works (critical context for every patch below)

- There is **no global master pipeline**. `Deobfuscator.transform(...)` runs whatever
  `Supplier<Transformer>` list the caller passes. Each `Composed*Transformer` is a per-vendor
  bundle, expanded in the order of its `super(...)` varargs.
- `Transformer.transform()` counts `markChange()` calls and optionally reruns a pass when
  `rerunOnChange=true`. **Bytecode verification is OFF by default** (`verifyBytecode()==false`)
  and `continueOnError==false`, so any uncaught exception aborts the entire run. These two
  defaults are exploitable: a poisoned decrypter can either abort everything or silently emit
  wrong constants.
- `SequenceMatch` matches **contiguous** instructions; it skips only `FrameNode`, `LabelNode`
  and `LineNumberNode`. A single *real* instruction inserted between expected nodes breaks the
  match. `NOP` alone is unsafe as padding because `NopCleanTransformer` runs in most pipelines.
- `FrameMatch` + `JumpPredictingAnalyzer` + `OriginalSourceValue` give real symbolic-execution
  capability to several passes (Branchlock compatibility string, SB27 string, UnknownObf1, ZKM).
  Against those, shape padding is insufficient — change **descriptors and dataflow**.
- The sandbox is **SSVM** (`dev.xdark.ssvm`) booted from a Java-8 `rt.jar`
  (`JarBootClassFinder`), hardcoded `getJvmVersion()==8`, singleton via `Context.getSandBox()`,
  with only SSVM's default syscall restrictions (no custom policy). **Only one pass actually
  executes protected methods inside it:** `ZelixLongEncryptionMPCTransformer`. Every other
  string/number decryptor is a closed-form Java reimplementation.

---

### 3.1 Patches for Skidfuscator / Branchlock / GuardProtector / SB27 / HP888 / UnknownObf1 / sandbox ZKM

#### Pass inventory and one-line patch

| # | Pass (exact class) | Detection signature | Patch (one line) |
|---|---|---|---|
| C1 | `skidfuscator.SkidNumberTransformer` | `NEW,DUP,LDC long,INVOKESPECIAL Random.<init>(J)V,INVOKEVIRTUAL Random.*` | Call `random.nextGaussian()`/`nextInt(bound)` — unknown name throws `IllegalStateException` |
| C2 | `skidfuscator.SkidTryCatchRemoveTransformer` | fake-throw shape in TCB: `(ILOAD\|LDC),INVOKESTATIC,LDC,JUMP,ACONST_NULL,ATHROW` or `NEW,DUP,INVOKESPECIAL,ATHROW` | `NEW,DUP,INVOKESPECIAL,ASTORE,ALOAD,ATHROW`; or genuinely reachable handler |
| C3 | `skidfuscator.SkidFlowTransformer` | class name length 33, 2-3 methods all `(I)I`, 16-char names, literal `31`, self-xor `(II)I` | Change name lengths/counts/descs; compute 31 as `BIPUSH 32; ICONST_1; ISUB`; table-driven predicate |
| C4 | `skidfuscator.SkidStringTransformer` | 10-char method name, desc ends `I)Ljava/lang/String;`, math-op count 24/23 or 5/4, `ByteBuffer.wrap` chain | Change desc/name/count; `new String(bytes,UTF_16)`; runtime-derived key |
| C5 | `skidfuscator.SkidCleanTransformer` | 33-len class; `nothing_to_see_here` array; `ACC_PRIVATE\|ACC_TRANSIENT int` fields; 4-insn `(II)I` helpers; single-use locals | Rename decoy field; non-transient/non-int fields; helpers >4 insns; give locals a second `ALOAD` |
| C6 | `branchlock.BranchlockSaltingTransformer` | `ILOAD,ICONST_1,IAND,IFEQ/IFNE,(GOTO)`; `LDC int, invoke` salt; last-param XOR | Append dummy param (salt no longer last); non-constant salt; indy/reflection call |
| C7 | `branchlock.BranchlockCompabilityStringTransformer` | clinit `toCharArray`, `DUP,LDC,SWAP,LDC,CALOAD,CASTORE`, two switches, `className[i%len]^salt` key | Move decryption out of `<clinit>`; no `toCharArray`; if-cascade; runtime-dependent key; computed use-site index |
| C8 | `branchlock.BranchlockFlowTransformer` | **gated on `!tryCatchBlocks.isEmpty()`**; `DUP,JUMP,JUMP,number`, `DUP,SWAP,...`, `ASTORE,ALOAD,JUMP` | Emit **no try/catch** for flow obfuscation — pass becomes a no-op |
| C9 | `guardprotector.GuardProtectorStringTransformer` | `LDC String,INVOKESTATIC (String)String`; decryptor has `IXOR,LDC int,IXOR` | Add second parameter to desc; runtime hash; ARX cipher; indy call |
| C10 | `guardprotector.GuardProtectorFlowTransformer` | `ICONST_0,LOOKUPSWITCH`; `GETSTATIC I/Z,ISTORE` with **no PUTSTATIC anywhere**; `ILOAD,IFEQ/IFNE`; `ILOAD,TABLESWITCH` | Add one real `PUTSTATIC` (field becomes live → whole branch skipped); use `J`/`[I` desc |
| C11 | `guardprotector.GuardProtectorNumberTransformer` | clinit `LDC int size,LDC T_LONG,PUTSTATIC`; `GETSTATIC,LDC idx,LDC long,LASTORE/LALOAD` | `int[]` pairs / `Arrays.setAll`; computed indices; non-constant mask |
| C12 | `sb27.SuperblaubeereStringTransformer` | desc exactly `(String,String)String`; `getBytes,digest,LDC "Blowfish"/"DES"/"AES",SecretKeySpec`; or Base64 XOR | Runtime-built key/ct; `Cipher.getInstance("Blow"+"fish")`; AES-GCM/CBC with IV; change desc |
| C13 | `sb27.SuperblaubeereInvokeDynamicTransformer` | private static `()V` builder `GETSTATIC,LDC int,(LDC Type\|LDC String),AASTORE`; indy name `^-?\d+$` | Non-numeric indy name; build call-info via methods; custom BSM desc; `CONSTANT_Dynamic` |
| C14 | `hp888.HP888StringTransformer` | `LDC String,INVOKESTATIC (String)String`; decryptor `INVOKESTATIC,LDC Type,INVOKEINTERFACE`; key = cp-size ^ name-hash | Avoid `LDC Type`; runtime key component; change desc; put legit methods in decryptor class (removal trap) |
| C15 | `hp888.HP888PackerTransformer` | any `LDC String` ending `"=="`; AES-decrypt resources ending suffix | Unpadded/URL-safe base64 → `key.get().isEmpty()` NPE abort; decoy `"=="` string after real key → wrong-key exception |
| C16 | `unknown.obf1.UnknownObf1_StringByteArrayTransformer` | `INVOKESPECIAL String.<init>([B)V` with frame-matched `ASTORE`←`NEWARRAY`←`LDC int`; `BASTORE` triples | Use `new String(bytes,UTF_8)`; `Base64.getDecoder()/Arrays.copyOf`; computed indices |
| C17 | `exploit.WebExploitRemoveTransformer` (**standalone**) | literal `"<html>"` in class/file/method/field name or descriptor | Encode/split marker; runtime `defineClass`; harmless decoys |
| C18 | `zkm.ZelixLongEncryptionMPCTransformer` (SSVM) | `PUTSTATIC J` ← `INVOKEINTERFACE (J)J` ← `LDC long`; factory desc `(JJLjava/lang/Object;)*`, MethodHandles chain, two `LDC long` keys | **Null-caller guard** + stack/loader/env guards + native calls + shape perturbation + stateful/decoy decrypters |

#### C1 — SkidNumber: turn the RNG into a trap

The handler switches only on `nextInt`, `nextLong`, `nextBoolean`, `nextFloat`, `nextDouble`
and throws `IllegalStateException` for anything else. So:

```java
long seed = 0x5DEECE66DL;                 // still an LDC long
Random r = new Random(seed);
int n = r.nextGaussian() > 0 ? 1 : 0;    // unknown name -> IllegalStateException -> whole run aborts
```

Even simpler: insert `ICONST_0; POP` between `DUP` and `LDC` — `SequenceMatch` does not skip
arbitrary instructions and `NopClean` will not remove a real instruction pair. Use a custom LCG
if the constant must remain deterministic; `SecureRandom`/`ThreadLocalRandom` break the
`owner == java/util/Random` matcher entirely.

#### C2 — SkidTryCatchRemove: deny the fake-throw shape

```java
// BEFORE (matched): NEW,DUP,INVOKESPECIAL,ATHROW
// AFTER (not matched): keep the exception object live
throw withMessage(new Boom(), "x");   // helper call before ATHROW, or NEW,DUP,INVOKESPECIAL,ASTORE,ALOAD,ATHROW
```

Keep the stored exception alive (call `getMessage()` in the catch path) so
`PopUnUsedLocalVariables` cannot remove the `ASTORE/ALOAD`. Better: share start/handler labels
across multiple TCBs so the tool's `GOTO` rewrite corrupts the others.

#### C3/C5 — SkidFlow + SkidClean: break the shared structural heuristic

Both passes key on the *same* fingerprint: class name **length 33**, 2-3 methods, all
`(I)I`, 16-char method names, literal `31`, private transient int fields, method
`nothing_to_see_here`. Change all of them per build. Note `findFirst().get()` is unchecked:
if no class matches, the run throws `NoSuchElementException`. Leave **one decoy class** that
matches the name-shape but has **no method containing `31`** — converts detection into a
controlled abort, and can poison the static `decryptStaticClass` cache shared across passes.

#### C4 — SkidString: kill the closed-form reimplementation

The pass re-implements `method5` (XOR with digits of salt, then `decryptBytes`, UTF_16) and
`method25` (two ints from bytes 0..7, substring of `decryptHash`, XOR salt digits, UTF_16BE).
All inputs are static. Add one runtime-only input (a static init counter, a resource checksum,
a jar-entry name hash) and every inserted `LDC` is wrong. Also change the 10-char name,
the `I)Ljava/lang/String;` descriptor suffix, the 24/23/5/4 math-op count, and replace
`ByteBuffer.wrap(...).asCharBuffer().toString()` with `new String(bytes, UTF_16)`.

#### C6/C7/C8 — Branchlock: no-op the flow pass, starve the simulator

- `BranchlockFlowTransformer` is entirely gated on `tryCatchBlocks` — emit flow obfuscation
  with `if`/`switch` only and the pass does nothing. If TCBs are needed, use `DUP_X1`/`DUP2`
  instead of the matched `DUP,JUMP,JUMP,number` shapes.
- `BranchlockCompabilityStringTransformer` literally implements the char swapping, two-stage
  switch dispatch and `className[i % len] ^ switchSalt` key. Move decryption out of `<clinit>`
  into a called static method; replace `toCharArray()` with `codePoints()`; replace switches
  with an if-cascade; make the dispatch key partly runtime-derived; compute the use-site index
  instead of `LDC int` so `NumberMatch.capture("array-index")` fails.
- Salting: append a dummy parameter so the salted parameter is no longer the last one
  (`getLastParameterSlot` is wrong), and pass the salt by method call/indy, not `LDC int`.

#### C9/C10/C11 — GuardProtector: make the "dead" fields live

- The flow pass only removes `GETSTATIC I/Z` fields **with no `PUTSTATIC` anywhere in the class**.
  One real `PUTSTATIC` in a rarely-taken startup path disables the entire removal. Use `J`,
  `[I` or `Boolean` descriptors and `IF_ICMPNE` as backups.
- String: add a second parameter to the decryptor descriptor and use an ARX round instead of
  plain `XOR, LDC int, XOR`. Number: store longs in `int[]` pairs or via `Arrays.setAll`,
  compute the indices, and XOR with a non-constant mask so `UniversalNumberTransformer` cannot
  fold it.

#### C12/C13 — Superblaubeere 27: wrong-crypto and non-numeric indy

- The string pass reimplements MD5/SHA-256 key derivation, DES truncated to 8 bytes, Blowfish/
  AES ECB with default padding, and repeating-key XOR over Base64. Use **AES/GCM/NoPadding with
  IV+AAD**, `Cipher.getInstance("AES" + "/GCM/NoPadding")` built at runtime, and build key and
  ciphertext via method calls so the frame match on `LDC String` at stack 0/1 fails.
- The indy pass requires the indy `name` to be `^-?\d+$` and decodes `owner:name:desc:TYPE` by
  `parts[3].length()`. Use a hash-like name, build call-info through method calls, and use a
  **custom bootstrap descriptor** — note the cleanup deletes *every* method with descriptor
  `(Lookup,String,MethodType)CallSite`, so a custom descriptor also protects your real BSM.

#### C14/C15 — HP888: cheat the constant-pool-size key and the base64 key search

- `HP888StringTransformer` computes `char ^ cpSize ^ owner.hashCode() ^ owner.hashCode()`.
  Since cp-size and name are static, add a third runtime component; avoid `LDC Type` preceding
  `INVOKEINTERFACE` (use `Class.forName`), and change the decryptor descriptor.
- `HP888PackerTransformer` takes the **last** `LDC String` ending `"=="` as the AES key and
  throws `RuntimeException("Failed to decrypt class: ...")` on wrong key. Two cheap traps:
  emit an unpadded/URL-safe key so `key.get()` is null → NPE abort; or plant a decoy `"=="`
  string *after* the real key so the wrong key is selected and decryption throws. Prefer
  AES-GCM with per-file nonces so batch substitution is detected.

#### C16/C17 — UnknownObf1 and WebExploit

- Use `new String(bytes, StandardCharsets.UTF_8)` (the pass requires descriptor `([B)V`),
  build arrays with `Base64.getDecoder()`/`Arrays.copyOf`, and compute the `BASTORE` indices.
- The web-exploit pass is a plain `String.contains("<html>")` over names. URL-encode or split
  the marker, or define the marker-bearing class at runtime from an encrypted resource.

#### C18 — Defeating the SSVM sandbox (the decisive layer)

`ZelixLongEncryptionMPCTransformer` calls the decrypter factory through
`InvocationUtil.invokeReference(factory, int64(k1), int64(k2), reference(memoryManager.nullValue()))`
— i.e. the third argument, which the real bytecode supplies as
`MethodHandles.lookup().lookupClass()`, is **always null** in the sandbox. Exploit that:

```java
public static Decrypter create(long k1, long k2, Object lookupClass) {
    if (lookupClass == null || lookupClass != ExpectedOwner.class)
        return POISON;                       // decisive: sandbox always supplies null
    StackTraceElement[] st = new Throwable().getStackTrace();
    if (st.length < 2 || !st[1].getClassName().equals("com.acme.RealOwner"))
        return POISON;                       // SSVM caller frames are InvocationUtil
    if (getClass().getProtectionDomain().getCodeSource() == null)
        return POISON;                       // SSVM-installed classes have no CodeSource
    // optional: native key mixing -> VMException -> full abort
    return new RealDecrypter(k1, k2);
}
// POISON.decrypt(J) returns a wrong-but-valid long or throws.
```

Additional layers:
- **Hard abort via unsupported features:** `System.loadLibrary` + a `native` method,
  `Lookup.defineHiddenClass`, `VarHandle`, or `StackWalker` (the VM claims Java 8) all make
  SSVM throw; with `continueOnError=false` the whole run dies.
- **Defeat `isFallbackDecrypter`:** it requires exactly 2 statics (`Z` + self-ref) and 4
  virtuals (`ConcurrentHashMap`, anything, `[I`, `J`). Differing shapes skip its error path;
  combined with the null-caller poison this yields **silent wrong constants**, the most
  dangerous outcome for an analyst (and `verifyBytecode=false` won't catch it).
- **Stateful decrypter:** memoize in `ConcurrentHashMap` and require a startup-only flag;
  the tool invokes sites superclass-first with no real class-init semantics, so values are wrong.
- **Shape changes:** `INVOKEVIRTUAL` instead of `INVOKEINTERFACE (J)J`; factory descriptor not
  starting with `(JJLjava/lang/Object;)`; store via `PUTFIELD`/array instead of `PUTSTATIC J`.
- Never bind the *real* key to volatile environment values — use stable install-time material
  for correctness and runtime checks only as guards.

---

### 3.2 Patches for Allatori / Zelix KlassMaster / qProtect

#### Pipeline orders (exact)

- **ComposedAllatori**: `UniversalNumberTransformer` → `AllatoriStringTransformer(strongString)`.
- **ComposedZelix**: `JsrInliner` → `RecoverSynthetics` → `TryCatchRepair` →
  `ZelixUselessTryCatchRemover` → (experimental only) `ZelixParameters` →
  `ZelixLongEncryptionMPCTransformer` → `InlineStaticField` → `UniversalNumber` →
  `ZelixFieldFlow` → `InlineStaticField` → `UniversalFlow` → `ComposedPeepholeClean`.
  **`ZelixStringTransformer` is NOT wired in** (marked `// TODO: Work in progress`) — it only
  runs if invoked explicitly.
- **Composed_qProtect (default)** 17 passes: LocalVarNamesClean → UniversalNumber →
  InlineStaticField → InlineLocalVariables → UniversalNumberPool → InvokeDynamic →
  InvokeDynamicStrong → UniversalFlow → **qProtectString** → **qProtectAES** →
  UniversalStringPool → InlineStaticField → InlineLocalVariables → PeepholeClean →
  qProtectTryCatch → TryCatchRepair → qProtectFieldFlow.
- **Composed_qProtect (strongStrings)** 19 passes: same but **qProtectStrongString** replaces
  qProtectString, and `StringBuilderTransformer` runs twice (before and after string-pool
  inlining).

#### Pass inventory and patch summary

| ID | Pass | Detection (short) | Patch |
|---|---|---|---|
| A1 | `AllatoriStringTransformer` | decryptor desc `(String)String` containing `String.length()`; keys from `IntInsnNode` operands; `POP/POP2; ISTORE` selects key pair; `context = callerMethodName + callerClass with dots` | Decoy `IntInsnNode`s; remove `.length()` marker via `toCharArray().length`; `POP;POP2` shape; change context with per-class salt; third indy layer; new cipher |
| Z4 | `ZelixUselessTryCatchRemover` | identity method exactly 2 insns `ALOAD;ARETURN`; handler `INVOKESTATIC(identity); ATHROW` | Make helper >2 insns; `INVOKEVIRTUAL`/other owner; handler `CHECKCAST;ATHROW` |
| Z5 | `ZelixParameters` (experimental) | desc starts `([Ljava/lang/Object;)`; `aload p0; dup; <int const>; aaload; checkcast` | Sparse indices 5/9 → `ArrayList.add` `IndexOutOfBoundsException`; runtime index; **extra trailing param silently dropped** → invalid calls; unsupported unboxing |
| Z6 | `ZelixLongEncryptionMPCTransformer` | `PUTSTATIC J` ← `INVOKEINTERFACE (J)J` ← factory desc prefix `(JJLjava/lang/Object;)` ← `lookup().lookupClass()`; two `LDC long` keys + decrypt key | Change both descriptors; non-literal keys; no lookup chain; **fallback-shape mutation for silent wrong longs**; sandbox guards (see C18) |
| Z9 | `ZelixFieldFlowTransformer` | variant1 8-insn contiguous `ILOAD;IFEQ;GETSTATIC;ISTORE;IINC;ILOAD;PUTSTATIC` with same field2; variant2 5-insn `GETSTATIC;IFEQ;IINC;ILOAD;PUTSTATIC`, unconditional `removeAll()` | Insert real opcode; use `IF_ICMPNE`; semantic trap with genuinely different fields so removal changes behavior |
| ZS | `ZelixStringTransformer` (standalone) | `(String)[C` method with `IntInsnNode` immediately before `IXOR`; `([C)String` method: **every** `IntInsnNode` is a key byte, first is modulus; `<clinit>` first insn `IntInsnNode` then `ANEWARRAY`; 2 ciphertext blobs + 2 offsets | Decoy ints; `LDC` instead of `IntInsnNode`; exploit `cipher1` `length<2` bug; poison `<clinit>` extraction; decoy strings |
| Q6 | `qProtectInvokeDynamicTransformer` | BSM desc exactly `(Object,Object,Object,Object)Object`; first String LDC in BSM = separator; first `LOOKUPSWITCH` = type map; `indy.name` = XOR key; `bsmArgs[0]` = ciphertext; `String.split(**regex**)` | 5-param BSM desc; move ciphertext to `bsmArgs[1]`; regex-metachar separator; default-charset mismatch; <3 switch keys |
| Q7 | `qProtectInvokeDynamicStrongTransformer` | BSM desc `(Object,Object,Object)Object`; **`new byte[16]` XOR key** via `ASTORE` ← `NEWARRAY T_BYTE` size 16; `ConstantCallSite.<init>(MethodHandle)`; 6-Object `findMethodHandle`; hex→Base64→XNOR parse; `split(sep,4)` | **`new byte[24]`** (single change kills pass); 4/5-param BSM desc; computed key pool; XNOR+index; regex separator trap |
| Q9 | `qProtectStringTransformer` | `INVOKESTATIC (String,String,String,IIII)String` with 7 literal stack producers; salts from `i%3` mixing; source has **commented-out stack-trace caller hash** | Make caller hash a REAL key input; change desc; non-literal salts; `i%5` + rotate |
| Q10 | `qProtectAESStringEncryptionTransformer` | `(String,String,byte[])String` with stack0 = `GETSTATIC iv`, stack1/2 = LDC Strings; `PBEKeySpec.<init>([C[BII)V`; IV via `NEWARRAY T_BYTE` + indexed `BASTORE`; PBKDF2WithHmacSHA1, AES/CBC/PKCS5, skip 32 bytes | Change desc; **IV not a static field** → NPE abort; one IV byte from method call; 3-arg PBEKeySpec/HMAC-SHA256; AES-GCM; password not LDC |
| QS14 | `qProtectStrongStringTransformer` | `(II)String`; `<clinit>` first insn number + `DUP,num,String,AASTORE`; four hardcoded bit-mix formulas; **first `TableSwitchInsnNode`**; hardcoded `0xFF`/`0xFFFF` masks | **`LOOKUPSWITCH` → NPE**; decoy numbers; fifth mix formula; wider masks; `<clinit>` shape change |

#### A1 — Allatori string: corrupt the key extraction

The pass decides a method is a decryptor if its desc is `(Ljava/lang/String;)Ljava/lang/String;`
**and** it calls `String.length()`. It collects **all `IntInsnNode` operands** (`BIPUSH`/`SIPUSH`)
and picks keys by index: `POP;ISTORE` → `{possibleKeys[1], possibleKeys[2]}`,
`POP2;ISTORE` → `{possibleKeys[0], possibleKeys[2]}`. Strong context is
`callerMethodName + callerClassName.replace("/",".")`.

```java
// one extra BIPUSH shifts every index -> every recovered string is garbage
int dummy = 8;                 // BIPUSH 8 becomes possibleKeys[0]
int k0 = 0x2A, k1 = 0x7F;      // real keys, now at [1]/[2]
```

Also: compute length as `s.toCharArray().length` (kills the decryptor marker), store only one
decryptor per class (the `HashMap` keyed by class name keeps the **last** one), XOR in a
per-class salt against the assumed context, or add a third `INVOKESTATIC` layer (strong mode
only follows two calls; a third class that isn't a registered decryptor causes NPE → full abort).

#### Z4/Z5/Z9 — Zelix structural passes

- **Z4:** identity helpers must be **exactly 2 instructions** (`ALOAD;ARETURN`). Add
  `CHECKCAST java/lang/Exception; ARETURN` and both the handler and helper survive.
- **Z5 (`ZelixParameters`):** `newArgumentTypes.add(index, type)` with a literal index — use
  sparse indices 5/9 on an empty list → uncaught `IndexOutOfBoundsException` → pipeline abort.
  Even better, add a trailing dummy parameter: the filter still matches `startsWith`, but the
  rebuilt descriptor drops it → every call site becomes invalid. Runtime index (`iload k`) also
  kills `NumberMatch.numInteger("index")`.
- **Z9 (`ZelixFieldFlow`):** variant 2 deletes 5 instructions unconditionally; put a **real**
  guard in that exact shape so the deobfuscated jar skips it (semantic corruption that still
  verifies). Variant 1 has a `field2Get.equals(field2Put)` guard — spoof it with different
  fields to skip the real site.

#### Z6 & ZS — Zelix encryption

- **Z6:** `desc.startsWith("(JJLjava/lang/Object;)")` and `(J)J` / `PUTSTATIC J` are exact.
  Change them, route keys through locals (so `NumberMatch.numLong()` sees `LLOAD` producers),
  and apply the SSVM guards from C18. Silent-wrong trap: add a third static field to
  `FallbackLongDecrypter` so `isFallbackDecrypter`'s `staticFieldArea().list().size()==2` fails;
  the sandbox then executes the poisoning fallback and writes wrong longs with no warning.
- **ZS (enhanced strings):** key1 = `IntInsnNode` immediately followed by `IXOR`; key2 =
  *every* `IntInsnNode` in the `([C)String` method with element 0 as modulus. One decoy
  `BIPUSH` breaks both. `cipher1` has a transcription bug: it XORs only when `length < 2`;
  XOR unconditionally in your runtime so every ≥2-char chunk decrypts wrong offline. Exceptions
  here are caught, so failures are silent — ideal.

#### Q6/Q7 — qProtect invokedynamic

Both passes are tuned to fixed BSM descriptors: 4-Object for Q6, 3-Object for Q7. Use a
**5-Object descriptor** to miss both. Q7 dies completely by changing `new byte[16]` to
`new byte[24]` — `NumberMatch.of(16)` fails, `findFirstMatch` returns null, uncaught NPE.
Both use `String.split(separator)` where the separator is used as a **regex** — choose a
separator with metacharacters (`a.b`, `x|y`, `[SEP]`) so parts shift. Q6 converts decrypted
chars with the platform default charset — include lone surrogates to force replacement.
Q7 hardcodes `specialClass = callerClass.name()` — use a nested helper class for `INVOKESPECIAL`.

#### Q9/Q10/QS14 — qProtect strings

- **Q9** literally contains commented-out caller-stack hashing. Turn it on and feed
  `callerClassHash ^ callerMethodHash` into the `i%3` mixing — the offline transformer replaces
  the call rather than executing it, so all strings decrypt wrong. Add a dummy parameter to the
  7-operand descriptor as a backup.
- **Q10** requires the IV to be a `GETSTATIC` field and the password an `LDC String`. Passing an
  inline `byte[]` IV makes `ivArray == null` → `new IvParameterSpec(null)` → uncaught
  `RuntimeException`. Init one IV byte via a method call to defeat `getFieldNumberPool`. Switch
  to AES-GCM/HMAC-SHA256 so the hardcoded PBKDF2/CBC parameters produce garbage.
- **QS14** uses `findFirstMatch(insn instanceof TableSwitchInsnNode).insn()` with no null check:
  **`LOOKUPSWITCH` → NPE, pass dead.** It also tries only four bit-mix formulas and catches
  nothing if none matches (prints to stdout and returns), so a fifth formula is a silent win.

#### Universal supporting passes — the "master keys" of the whole tool

| Pass | Constant rule | Universal patch |
|---|---|---|
| `InlineStaticFieldTransformer` | A field is inlinable only if `PUTSTATIC` appears exactly once in `<clinit>` with a one-way constant producer and nowhere else | **Write every target field twice** — disqualifies ZKM keys, qProtect IVs/salts, Allatori keys, everything |
| `UniversalNumberPoolTransformer` | Requires **every** indexed slot from `NEWARRAY` to be a constant `Number` | One runtime-computed slot → whole pool rejected |
| `UniversalStringPoolTransformer` | Same for Strings | One runtime-built String → pool rejected |
| `InlineLocalVariablesTransformer` | Inlines single-use constant locals | Reuse a local ≥2 times |
| `StringBuilderTransformer` | `new StringBuilder; append(LDC)*; toString` | Append ≥1 non-LDC value |
| `CleanRedundantJumps/Switches` | Frame-predicted constant conditions | Conditions from mutable state |
| `EmptyArrayLengthTransformer` | `ARRAYLENGTH` on `NEWARRAY` | Allocate via a method call |

#### Ranked cross-cutting strategy

1. **Signature churn** — one extra/different parameter in each exact descriptor kills a pass.
2. **Decoy constants** — extra `IntInsnNode`/String LDC/number constants shift the extracted keys.
3. **Break contiguity** with a real opcode (labels/frames/line numbers are skipped by `SequenceMatch`; `NOP` alone is removed by peephole cleanup).
4. **Write fields twice / make values runtime-derived** — defeats constant extraction and SSVM at once.
5. **Trap rather than hide** — unconditional `removeAll()` passes (qProtect field flow, Zelix field flow variant 2) can be fed real guards so the output verifies but behaves wrongly.
6. **Exploit quirks** — regex separators, platform-default charset, `cipher1` length bug, hardcoded `0xFF`/`0xFFFF`, size-16 key, `TABLESWITCH`, sparse-index `ArrayList.add`.

---

### 3.3 Patches for the 41 general / peephole / universal passes

These are the "infrastructure" passes embedded in nearly every vendor pipeline. One patch here
often disables several vendor passes at once.

#### Pipeline containers (order is load-bearing)

| Container | Exact order | Patch |
|---|---|---|
| **CGF** `ComposedGeneralFlow` | `InvalidMethodClean → InlineStaticField → InlineLocalVariables → UniversalFlow → PeepholeClean` | **Poison the first pass:** one ASM-invalid-but-JVM-legal method called only via `getDeclaredMethod(...)` is deleted → reflection throws → jar dead while the deobfuscator reports success. Or "late bloom": garbage whose recognizer only becomes true after `InlineStaticField` folds another field into a switch selector — switch folding already ran, so the decoy survives. |
| **CGR** `ComposedGeneralRepair` | `AccessRepair → AnnotationFilter → TryCatchRepair → UnknownAttributeClean → SignatureClean → MethodDebugInfoClean → ClassDebugInfoClean` | Hide branch keys in **class-level visible annotations** (`AnnotationClean` is not here; `AnnotationFilter` keeps well-formed `L...;` descriptors). Use `handler-before-end` try-catch layouts so `TryCatchRepair` deletes legal handlers. |
| **CPP** `ComposedPeepholeClean` | `DeadCodeClean → NopClean → UnUsedLabelClean → UselessGotosClean → UselessTryCatchClean → [rerun-on-change: PopUnUsedLocals → UselessPopClean]` | **StackOverflowError trap:** craft A/B garbage where cleaning A exposes B and cleaning B re-exposes A — `Transformer.transform` **recurses** on change, so this is unbounded recursion, not a hang. `DeadCodeClean` runs first, so decoys in unreachable code are erased before goto counting. |
| **UF** `UniversalFlow` | `CleanRedundantJumps → CleanRedundantSwitches → UniversalNumber → DeadCodeClean` | **Ordering exploit:** switch folding runs **before** constant folding. Make selectors from expressions the frame interpreter can't fold (`IF_ACMPEQ` on interned literals, `IDIV` by zero, custom hash) — the switch is never revisited. |
| **UN** `UniversalNumber` | `InlineConstantValues → EmptyArrayLength → UselessPopClean` | Use `ANEWARRAY`/`MULTIANEWARRAY` instead of `NEWARRAY` for length-obfuscation — whole sub-pass dies. |

#### Full pass inventory + one-line patch

| # | Pass | Detection | Patch |
|---|---|---|---|
| 4 | `LineNumberClean` | any `LineNumberNode` (unconditional) | Flood with thousands of line nodes (DoS); runtime guard `getStackTrace()[0].getLineNumber() != MAGIC` → exit (after strip it is `-1`) |
| 5 | `InvalidMethodClean` | ASM `Analyzer<BasicInterpreter>` throws | JVM-legal but ASM-illegal method (unreachable `POP` behind `GOTO`, ambiguous `RET`); make it the reflective decryptor |
| 6 | `ClassDebugInfoClean` | unconditional | Coordinate with `SourceFileNameRecover`: hostile `sourceFile` (`"A/B.java"`) → corrupt rename before nulling |
| 7 | `AnnotationClean` | unconditional (bug: class `visibleAnnotations` never nulled) | Put config/keys in **class-level visible annotations** — survives even the most aggressive cleaner here |
| 8 | `MethodDebugInfoClean` | composed of #9 + #10 | Attack children separately |
| 9 | `LocalVariableNamesClean` | unconditional (`localVariables = null`) | Use LVT entries as the only "use" keeping labels alive for #16/#17 |
| 10 | `ParametersInfoClean` | unconditional | Compile `-parameters`; runtime `getParameters()[0].getName().equals("magic")` → fires after strip (`arg0`) |
| 11 | `TryCatchRemover` | unconditional (standalone) | Derive a key inside `catch`; `finally` cleanup stops running → subtle failure |
| 12 | `SignatureClean` | unconditional | Harmless (generics are compile-time); use as cover; framework-based generic self-check can break |
| 13 | `UnknownAttributeClean` | `Attribute.isUnknown()` | Smuggle blob as a **known** attribute type (`Deprecated`, `RuntimeInvisibleAnnotations`) with valid structure |
| 14 | `DeadCodeClean` | ASM frame `== null` | Put real logic in code ASM treats as unreachable but JVM reaches (JSR aliasing, exception edge); opaque predicates ASM can't fold (`IF_ACMPEQ`, div-by-zero) |
| 15 | `NopClean` | opcode `NOP` | Make NOPs load-bearing alignment markers for your own runtime parser; raw-byte checksum |
| 16 | `UnUsedLabelClean` | label not in jump/switch/trycatch/LVT/line refs | Keep junk labels via dummy LineNumberNode/LVT; `FrameNode`/attribute refs are **not** in keep-set |
| 17 | `UselessGotosClean` | `GOTO` → immediately-following label, used once | Add second reachable reference to the label (or make it an LVT boundary) → skipped; **O(n²) DoS** with ~10⁴ gotos |
| 18 | `UselessPopClean` | POP over constant/var-load producer, no other consumer | Producer = `INVOKESTATIC foo()`, `GETFIELD`, `LCMP`, div-by-zero → `canPop` false |
| 19 | `UselessTryCatchClean` | `handler.next().opcode == ATHROW` | Insert `ASTORE k; ALOAD k` or `CHECKCAST` between label and `ATHROW` (NOP is removed earlier) |
| 20 | `PopUnUsedLocalVariables` | store not in `getVarUsages().keySet()` | **`RET` hole:** `getVarUsages` ignores `RetInsnNode`, so a JSR return-address `ASTORE` looks unused → replaced with POP → `RET` reads garbage |
| 21 | `JsrInliner` | any `JSR` (Zelix only) | Multiple `RET`s / shared entry / JSR target also a switch target → adapter throws or miscompiles; code explosion past 64 KB |
| 22 | `ExpandDups` | DUP-family over one-way **constant** producer | Make duplicated value non-constant (`INVOKESTATIC`, `GETFIELD`) → disables both #22 and #18; nested DUP_X2 blowup |
| 23 | `InlineStaticArrayField` | **stub — throws `UnsupportedOperationException`** | Already immune; if enabled, non-constant index / unusual array type / reflective element overwrite |
| 24 | `InlineLocalVariables` | constant single-use local / adjacent store-load pairs | Non-monotonic local indices; second load (count >1); extra non-store instruction between; load in null-frame code |
| 25 | `InlineStaticField` | one constant `PUTSTATIC` in `<clinit>`, never elsewhere | **Write twice** → disqualified; or initialize `key=5` then mutate reflectively → hardcoded 5, silent wrong behavior |
| 26 | `AccessRepair` | fixed bad-flag list | Encode marker in surviving flags (`ACC_FINAL` etc.); name real method `lambda$secret$0` so `RecoverSynthetics` re-adds `ACC_SYNTHETIC` → decompilers hide it |
| 27 | `AnnotationFilter` | malformed annotation `desc` | Only well-formed descriptors survive — ideal place for runtime-readable config |
| 28 | `TryCatchRepair` | `start>=handler`, `start>=end`, `handler<=end`, missing labels | JVM-legal handler **before** end label → legal handler deleted; strip `throws` declarations → reflection/proxy mismatch |
| 31 | `StringBuilder` | `NEW StringBuilder; DUP; append(LDC String)*; toString` | Use any other `append` overload; make one append non-LDC; **`new StringBuilder(capacity)` leaves the capacity value on the stack → invalid bytecode** |
| 32 | `SourceFileNameRecover` | `sourceFile != null` | Hostile `sourceFile` (`"../Escape.java"`, NUL) → malformed internal name/path |
| 33 | `Remapper` | unconditional renaming | **Reflection string literals** (`getDeclaredMethod("decrypt",...)`) — members renamed, strings not → `NoSuchMethodException`; library override not supplied → `AbstractMethodError` |
| 34 | `RecoverSynthetics` | name starts `lambda$` → set synthetic | Name important real method `lambda$foo$0` and decompilers hide it |
| 35 | `InlinePureFunctions` | no IMPURE_OPCODES (GETFIELD/GETSTATIC/ANY INVOKE/NEW/PUT*) | Add one `GETSTATIC`; **`ATHROW` is not impure** → inlining converts `throw e` into `GOTO end` → exception silently swallowed; var-index collisions at overlapping call sites |
| 36 | `CleanRedundantJumps` | `predictIf` only Integer/null constants | `LDC "abc"; IFNULL`, `LDC 5L; IFEQ`, **`IF_ACMPEQ`/`IF_ACMPNE` never folded** (interned literals = perfect opaque predicate), div-by-zero caught by interpreter |
| 37 | `CleanRedundantSwitches` | selector constant must be `Integer` | Custom hash helper (note `String.hashCode()` **is** folded); merge two constants from branches; out-of-range constant → `ArrayIndexOutOfBoundsException` abort |
| 38 | `EmptyArrayLength` | `ARRAYLENGTH` ← `NEWARRAY` ← number | `ANEWARRAY`/`MULTIANEWARRAY`; negative size → removes `NegativeArraySizeException` → semantic trap |
| 39 | `InlineConstantValues` | `getConstantValue() != null` | Multiple producers with different constants; `Handle`/`ConstantDynamic`; unregistered method; div-by-zero; temp-label leak → corrupted method on exception |
| 40 | `UniversalStringPool` | `PUTSTATIC String[]` + all `AASTORE` slots non-null | **One null slot kills the whole pool**; `new String(...)`/StringBuilder values; computed indices; **inline pool in `<clinit>` → pass deletes `<clinit>` itself**; out-of-range index → abort |
| 41 | `UniversalNumberPool` | `PUTSTATIC` of boxed/primitive array + full pool | **`Double[]`/`doubleValue()` and `char[]`/`CALOAD` are not covered**; one computed slot → pool skipped; inline in `<clinit>` → deleted; reflective mutation → silent wrong constants |

#### The five weakest assumptions (prioritize these)

1. **ASM analysis == JVM verifier** — JSR/RET aliasing, `IF_ACMPEQ`, div-by-zero, handler-before-end.
2. **Pool indices are in range and all slots initialized** — one null slot / one out-of-range constant disables or aborts.
3. **Constant inference is complete** — custom helpers, `ConstantDynamic`, `Handle`, merged values.
4. **Fixed pass order is correct** — switch folding before constant folding; annotation/LVT removal before label counting; rerun-on-change recursion.
5. **Renaming/deleting members doesn't affect string/reflection behavior** — reflection literals, annotations, `getParameters()`, `getExceptionTypes()`, `isAnnotationPresent`.

Unconditional passes (#4, #6, #7, #9-#12, #15, #33) cannot be evaded — only made **semantically
observable** (runtime guards/checksums/finally behavior) or **expensive** (floods).

---

### 3.4 Patches for the ZKM-27 full deobfuscator (52 passes) + review of existing anti-bypass work

Sources:
- `C:\Users\SkibidiDario\Documents\ZKM-27-Full-Deobfuscator-main\src\main\java\unlegit\zkm` (52 files)
- `C:\Users\SkibidiDario\Documents\ZelixKlassMaster-27-mainobfuscator\ANTI_BYPASS.md`
- `C:\Users\SkibidiDario\Documents\Default Project\zkm-antibypass-test\antibypass.patch`

The main pipeline `ZkmFullDeobfuscator.run()` is 12 stages + scanners/gate, entirely offline
(ASM-only; every report ends with `input_classes_loaded=false, input_classes_initialized=false`):

```
01 xor-string -> 02 xor-int-long -> 03 string-indy -> 04 integer-indy -> 04b augustus
-> 05 member-indy -> 06 long-key -> 07 des-pipeline (15 sub-stages, iterative)
-> 08 opaque-predicate -> 09 exception-identity -> 10 parameter-unpack
-> 11 control-flow (7 flags) -> 12 changelog-rename (optional)
-> final residue scan -> ZkmAtomicPublicationGate (fail-closed)
```

#### Inventory + patch summary

| # | Pass | Detection | Existing hardening | Additional patch |
|---|---|---|---|---|
| 1 | `ZkmXorStringDeobfuscator` | zero-based 6-case TABLESWITCH (7 XOR keys) + ≥254-case shuffle switch; rolling `>>>3 \| <<5` | **broken** by switch bias `+1`, `0x3FFF` mask, explicit `lowValue` ctor | Move 7 keys into `[I` static; change rotate to `>>>5 \| <<3`; bias slot `(…+bias)&0xFFFF` |
| 2 | `ZkmXorIntLongDeobfuscator` | `(IJ)I/J` with `LAND 32767`, `IXOR`, `GETSTATIC [J` | partially broken (mask → 0x3FFF; detector doesn't require `and32767`) | Two-stage masking after `L2I`; re-type table `[J` → `[Long]`/`[[J`; per-site salt |
| 3 | `ZkmStringDecryptor` | `(IJ)String` indy, standard 3-arg BSM same owner, `LAND`+`IXOR`+`Cipher.doFinal`, `String[]` table, zero IV | strong (baits, two-hop indy, guarded baits, encrypted statics, Condy, custom loader, native ChaCha key, watchdogs) | **Nonzero key-derived IV**; runtime-assembled `"DES/CBC/"+mode`; non-XOR outer mask |
| 4 | `ZkmIntegerDecryptor` | Yuri `(IJ)I` indy; Augustus strict 12-insn prologue + `LDC "DES/"` + TABLESWITCH | partially broken (mask/switch bias) | `LOOKUPSWITCH` for `(JJ)I`; replace `LSHL 48` with `Long.rotateLeft`; nonzero IV |
| 5 | `ZkmLongKeyEvaluator` | exact method names `a0,a1,b0,c0,d0,d1,d2,b`, 64-entry `int[]` permutation, `STATE.a(JJObject)` | fake state classes `x/y/c`,`x/y/d` mimic vocabulary | **Rename real state methods**; permutation size 32/128; change owner seed expression |
| 6 | `ZkmLongKeyDeobfuscator` | field/direct/stack key bootstraps chosen by member/string evidence | indirect | feed misleading evidence via decoys |
| 8/9 | `ZkmMemberIndyDeobfuscator` / `ZkmMemberIndyDirectizer` | trailing `J,J`, standard BSM same owner, **no bsmArgs**, `(JJ)I` index with 0..62 63-case TABLESWITCH, `[Object;`+`[String;` tables | **gap — no fixture, no patch** | **Bias 63-case switch lowValue=1**; dummy `bsmArgs`; 4-arg BSM; change 6×7-bit decode |
| 12 | `ZkmDesHelperDeobfuscator` | strict `intArg^(longArg&0x7fff)^mask` prelude, unique `[J` table | **broken** by 0x3FFF mask | nonzero IV; runtime algorithm string; second benign Cipher factory |
| 15-22 | direct-string / PKCS5 / state-array / state-switch passes | `Cipher.getInstance("DES/CBC/PKCS5Padding")` with `previous instanceof LdcInsnNode`; unique `String.intern()` sink; zero IV; `new String(bytes,"ISO-8859-1")` | strong (CFG proof, guards) | nonzero IV; `getInstance(String,Provider)`; hand-written byte→char loop; ciphertext in `[B` not LDC long |
| 24-28 | NoPadding passes | one DES call, two literal longs, one static-final long write; `GETSTATIC,LDC mask,LXOR,LSTORE` | broken by nonzero IV idea | same as above |
| 29 | `ZkmOpaquePredicateDeobfuscator` | static `I`/`Z`/String/array field, ≤1 PUTSTATIC, unary `IFEQ/IFNE/IFNULL/IFNONNULL` | **broken** by `IFGT/IFLE` + double writes | instance field / array element; binary `IF_ICMPEQ` guard |
| 30 | `ZkmExceptionIdentityDeobfuscator` | `static (LType;)LType;` body exactly `ALOAD_0; ARETURN`; dummy first-insn `ATHROW` | **broken** by `DUP;POP` insertion | non-static helper / supertype return + `CHECKCAST` |
| 31 | `ZkmParameterUnpackDeobfuscator` | `([Ljava/lang/Object;)R` with `ALOAD_0;DUP;ICONST;AALOAD;CHECKCAST;valueOf` | **no patch — gap** | leading dummy array element; box via helper not `java/lang/…valueOf`; extra `DUP_X2` |
| 32 | `ControlFlowDeobfuscator` | 7 reductions, 12-round fixed point | partially (NOP junk) | branch-based flattening with full frames; `MutableCallSite`/`SwitchPoint` morphing (E4) |
| 35 | `ConstantResidualIslandCleaner` | exact 6-insn sequence `int-const, long, long, LXOR, POP2, POP` | generic NOP junk (not targeted) | insert NOP between the two long operands — `nextCode()` doesn't skip |
| 41 | `ZkmBootstrapSupportCleaner` | BSM link/resolve descriptors + `MutableCallSite` | E4 not implemented | custom CallSite types |
| 42 | `ZkmRuntimeClosureDeobfuscator` | whole 4-class long-key runtime closure, all-or-nothing delete | partly closed by native/loader redesign | hidden-class/loader redesign |
| 47 | `ZkmChangeLogRenamer` | parses `ChangeLog.txt` arrows | fake/random changelog | random noise changelog |

#### The three highest-value novel patches (beyond ANTI_BYPASS.md)

**1. Nonzero, key-derived DES IV — breaks the whole offline DES family.**
`ZkmStringDecryptor.decrypt()` hardcodes:

```java
Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
cipher.init(Cipher.DECRYPT_MODE, (Key) key, new IvParameterSpec(new byte[8]));
```

`ZkmDesConstantEvaluator` enumerates only `CBC_PKCS5` and `CBC_NO_PADDING` with a **zero IV**.
Emit `IV = first 8 bytes of SHA-256(long key)` in emitter and runtime decoder. Every PKCS5,
NoPadding, state-fragment and Augustus offline DES attempt then fails PKCS padding. Cost: a tiny
emitter + runtime change; no native dependency. **No current defense covers this.**

**2. Bias the member-indy 63-case TABLESWITCH.**
`ResolverModel.build()` requires `candidate.min == 0 && candidate.max == 62 &&
candidate.labels.size() == 63`. Emit `lowValue = 1` (63 labels) via the explicit `lowValue`
constructor already added for the string switch, and adjust case arithmetic. The entire
member-indy recovery family — currently the **largest unaddressed gap** — stops matching.
Also add a dummy `bsmArgs` entry (`bsmArgs.length != 0` → site ignored) and/or a 4-arg BSM
descriptor.

**3. Runtime-assembled cipher transformation string.**
Every JCE detector keys on `previous instanceof LdcInsnNode && algorithm.equals("DES/CBC/PKCS5Padding")`.
Build `"DES/CBC/" + mode` with `StringBuilder`, and use
`Cipher.getInstance(String, Provider)` to break the exact `(Ljava/lang/String;)Ljavax/crypto/Cipher;`
descriptor. One change disables all string/direct/PKCS5/NoPadding cipher factories at once.

#### Other family-level patches

- **Long-key state graph:** `requireMethod(stateClass,"a0"/"a1"/"b0"/"c0"/"d0"/"d1"/"d2"/"b")`
  and `int[64]` permutation are hardcoded. Rename real state methods to neutral glyphs and use
  a 32- or 128-entry permutation → `ZkmLongKeyEvaluator` throws. Change the bootstrap owner
  seed from `ACONST_NULL`/`Lookup.lookupClass()` to a static null field → `seedPair()` throws.
- **XOR strings:** move the 7 keys out of the TABLESWITCH into a `[I` static array (detector has
  no array-key path), change the `>>>3 | <<5` rolling mix, bias the slot formula.
- **Opaque predicates:** use an instance field or array element (`collectPredicates` only accepts
  static fields), or a binary `IF_ICMPEQ` guard (`isUnaryConsumer` only handles four unary opcodes).
- **Exception identity:** make the helper non-static or change its return type to a supertype so
  the `(LType;)LType;` + `ACC_STATIC` check fails.
- **Parameter unpack:** insert a leading dummy array element so `expectedIndex == 0` fails, box
  via a helper instead of `java/lang/…valueOf`, or add `DUP_X2` outside `isPackOnly`'s allowed list.
- **Residual islands:** a single NOP between the two long operands breaks the exact 6-insn shape.
- **CFG:** implement E4 (`MutableCallSite`/`SwitchPoint` morphing) and branch-based flattening
  with full frame recomputation; branch-based flattening survives the 12-round fixed point.

#### Existing anti-bypass state — what is already done

- **Emitter (Layer 1):** `INDEX_MASK=0x3FFF`, `TABLE_CAPACITY=0x4000`, switch bias `+1` with
  explicit `lowValue`; `IFGT/IFLE` opaque guards with doubled `DUP;PUTSTATIC;PUTSTATIC` writes;
  `DUP;POP` before `ARETURN`/`ATHROW` in identity helpers and dummy handlers; object-typed
  sentinels. A/B results: XOR strings 930→0, XOR int/long 5969→~3000, exception identity
  23507→0, opaque predicates ~91–108 (no longer foldable).
- **Post-processor (Layer 2):** classic-shape baits; two-hop per-class XOR-encoded indy
  indirection; caller guards incl. guarded baits; neutral/confusable naming; encrypted statics;
  Condy strings; custom loader with encrypted-at-rest class bytes; `defineHiddenClass` payload;
  JNI-root-mixed ChaCha key; multi-hash integrity registry + watchdogs + 100% sampling;
  anti-debug env/classpath/thread/stack checks; 3000 bogus lures; fake changelog/resources;
  adversarial readability gate in CI.

#### Remaining gaps (ranked)

1. **Static removal of `<clinit>` integrity calls is inherently unsolvable offline** — an analyst
   can strip guards and rebuild the registry. Runtime checks only raise cost.
2. **Pure decoder formulas are always readable bytecode** — anything ending as a static field or
   compile-time constant is locally reversible. Stateful/order-dependent decoders are not built.
3. **DES / long-key / member-indy template surgery not done** — no fixture exercises those paths;
   only decoys were added. The three novel patches above close this gap.
4. **E3 (all calls via indy), E4 (MutableCallSite morphing), E5 (arithmetic-circuit state)** not
   implemented.
5. **Offline patching + Python reimplementation of decoders** remains an open full bypass.
6. **Multi-release `META-INF/versions/` classes copied verbatim** — unprotected.
7. **Parameter-unpack hardening absent**; no DES IV change; no member-indy switch bias.

> **Tradeoff caveat:** because the analyst never has to execute the jar, every patch here raises
> automated-analysis cost but none makes a self-contained jar mathematically unpatchable. The
> only durable structural answers are the runtime classloader / hidden-class redesign and a
> native root of trust — both partially built in the existing hardening project.

---

## PART 4 — Consolidated implementation checklist (all patches mapped to AegisJ modules)

| AegisJ module | Adopt from Part 3 |
|---|---|
| **A Renamer** | Reflection-string guards (3.3 #33); fake/misleading changelog (3.4); neutral naming + homoglyphs; `lambda$` synthetic-hiding trick |
| **B Trimmer** | Keep decoys; poison unused-method deletion with reflectively-called invalid method (CGF) |
| **C Constant Encryptor** | Nonzero key-derived DES IV (3.4 #1); runtime-built algorithm strings; decoy `IntInsnNode`/constants; write fields twice; caller-derived key inputs (qProtect Q9); per-class keys; `ConstantDynamic`; encrypted statics |
| **D Reflection/Hide-Access** | Two-hop indy with per-class XOR name (3.1/3.2); dummy `bsmArgs` + 4-arg BSM; custom BSM descriptor; special-caller mismatch; **avoid emulatable shapes** |
| **E Control-Flow Engine** | `IF_ACMPEQ`/String/long opaque predicates; switch-before-constant ordering exploit; `IFGT/IFLE` guards; branch flattening with full frames; `MutableCallSite` morphing; JSR/RET verifier divergence |
| **F Virtualizer** | VM bytecode as data; randomized ISA per build; native interpreter; hidden-class payload; stateful/order-dependent decode |
| **G Integrity/Anti-Tamper** | Raw-byte checksums; multi-hash registry; watchdog sampling; stack/loader/env guards; null-caller guard for SSVM; **accept that static guard removal cannot be prevented offline** |
| **H Bait/Decoy** | Classic-shape unreachable helpers; honeypot constants; fake changelog; fake state classes; 3000 lures; service-listed decoys; poisoned fallback shapes (silent-wrong output) |
| **I Packager** | Encrypted-at-rest classes via custom loader; `defineHiddenClass`; AES-GCM/ChaCha with native root; multi-release classes must be hardened too |

**Verification harness must run, each release:** Diobf deobfuscator (all `Composed*` pipelines),
ZKM-27 Full Deobfuscator, java-deobfuscator, jadx/CFR/FernFlower, a JVMTI/attach dumper, and an
SSVM-based sandbox execution attempt — confirming either detection failure, hard abort, or
**silent wrong output** with a functional-check failure at runtime.


