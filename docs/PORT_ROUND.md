# Port round — techniques taken from OpenMyJ2C and neko-obfuscator

Status: **Phases A–C implemented and proved (P49–P60); Phases D–E blocked, see the
status table at the end. Round 5 adds three further sources (P70–P72, below).**
Sources analysed 2026-11-27 from a shallow clone of:

- `https://github.com/YumeGod/OpenMyJ2C` — package `rip.jnic`. This is **JNIC**
  (the class files carry `// Decompiled with: CFR 0.152`, and the README states it is a
  re-upload of MyJ2C, which itself was built from `radioegor146/native-obfuscator`).
- `https://github.com/Fadouse/neko-obfuscator` — GPL-3.0, Java 17, Gradle multi-module.

## Licence position (read this first)

| Source | Licence | What we may do |
|---|---|---|
| neko-obfuscator | **GPL-3.0** | Re-implement the *algorithms and formulas* described in its whitepaper. Do **not** copy source into a non-GPL project. |
| OpenMyJ2C / JNIC | decompiled from a closed-source product; upstream `native-obfuscator` is GPL-3.0 | Same rule: re-implement behaviour, do not transliterate the decompiled files. |
| `superblaubeere27/obfuscator` | **MIT** (LICENSE read 2026-11-28) | Permissive; ideas re-implemented anyway, no code copied. |
| `skidfuscator` | **MIT** (LICENSE read 2026-11-28) | Permissive; ideas re-implemented, no code copied. |
| `radioegor146/native-obfuscator` | **GPL-3.0** plus a runtime-code exception (LICENSE read 2026-11-28) | Ideas only. The exception covers the *emitted runtime*, not the tool, so nothing is copied. |

Every item below is therefore implemented **clean-room from the documented behaviour**
(neko ships a `docs/WHITEPAPER.md` with the actual formulas) and written in AegisJ's own
style, with AegisJ's own tests. No file from either repository is copied.

---

## 0. What AegisJ already has (do not re-port)

Checked against the current tree before writing this plan:

| Capability | Where it lives today |
|---|---|
| Metadata-based common-supertype computation | `JarWriter.WorkspaceClassWriter.getCommonSuperClass` (already avoids `Class.forName`, already handles array covariance) |
| Reflection *scanning* | `analysis/ReflectionScanner`, `analysis/ReflectiveDispatchResolver` |
| External supertype contracts | `analysis/ExternalContracts` (P38) |
| Override-group rename union | `ARenamer.overrideGroups` (P39) |
| Lambda SAM name freezing | `ARenamer.functionalInterfaceSams` (P41) |
| Enum `values`/`valueOf` + constant pinning | `ARenamer` lines 896–1020 |
| `serialVersionUID` reservation | `ARenamer` line 940 |
| `META-INF/services` remapping | `StructureLayoutPass` / `JarWriter.StructurePlan` |
| Record component handling | `StructureLayoutPass.stripInnerNames` + record decisions |
| Interface member access legality | `Injector.methodAccess` / `staticFieldAccess` (P30/P43) |
| Bytecode verification + signature sanitising | `BytecodeVerifier`, `JarWriter` structure `Remapper` |

The gaps below are real; each was confirmed by grepping AegisJ for the equivalent guard.

---

## Phase A — ABI correctness

These are the cheapest items and they block the later phases: every transform in
Phases C–E changes descriptors, member order or member names, and each of those changes
breaks one of these contracts if it is not pinned first.

| id | item | source technique | AegisJ gap today | acceptance |
|---|---|---|---|---|
| **P49** | Reflection method-name pins | `TransformGuards.computeReflectionMethodNamePins` | `ReflectionScanner` records `Class#getDeclaredMethod` as a marker but the *method name literal* is never used to veto a rename. A method looked up by string is renamed → `NoSuchMethodException`. | A fixture calls `getDeclaredMethod("target")`; the protected build still resolves it. Test asserts the name is unchanged and the call succeeds. |
| **P50** | Reflection shape-sensitive classes | `TransformGuards.computeReflectionShapeSensitiveClasses` | Classes whose members are enumerated (`getDeclaredFields/ Methods/Constructors`, `getFields`, `getClasses`) are not detected. FORTRESS sets `renamer.reorderMembers = true`, so `getDeclaredFields()[i]` ordering assumptions break **today**. | Fixture indexes `getDeclaredFields()[1]`; protected build returns the same field. Test fails if `reorderMembers` touches the class. |
| **P51** | Serialization ABI | `JvmSerializationAbi` | Only `serialVersionUID` is reserved. The default serialised form uses **field names**, so renamed fields make old streams unreadable, and the magic methods (`writeObject`, `readObject`, `readObjectNoData`, `writeReplace`, `readResolve`) are renamed like ordinary methods. | Fixture round-trips an object with `ObjectOutputStream` across the protected build and a plaintext build; fields and magic methods keep their names. |
| **P52** | Service-provider ABI | `JvmServiceAbi` | `META-INF/services` *file names* are remapped, but nothing pins the provider's public no-arg constructor against `MethodExtractionPass` / `FVirtualizer` / `BTrimmer`. | Fixture registers a provider in `META-INF/services`; `ServiceLoader.load` finds it in the protected build. |
| **P53** | Bridge-family rename union | `JvmBridgeAbi.isBridgeFamilyMethod` | A synthetic `ACC_BRIDGE` method can be filtered out by the private/static rules and drift from its target (the same class of bug as the P39 gap). | Fixture with a covariant override generates a bridge; the bridge and its target share one name in the protected build. |
| **P54** | Varargs metadata normalisation | `JvmVarargsMetadata.normalizeAfterDescriptorRewrite` | A pass that rewrites a descriptor can leave `ACC_VARARGS` set while the last parameter is no longer an array → `ClassFormatError` / wrong reflection. | Fixture varargs method goes through descriptor rewriting; the protected class loads and `Method.isVarArgs()` is consistent. |
| **P55** | Byte-exact code-size estimator | `JvmCodeSizeEstimator` | Method growth is capped by *instruction count* (`MAX_INSTRUCTIONS`, `MAX_EXPANSION_GROWTH = 18`), never by **bytes**. The 64 KB `Code` limit is a byte limit; wide branches and switches blow it while staying under the instruction cap. | Estimator unit test over every instruction form (incl. wide vars, `tableswitch` padding, `lookupswitch`); a pass refuses to grow a method past 64 000 estimated bytes. |

## Phase B — remove AegisJ's own fingerprints

| id | item | source technique | AegisJ gap today | acceptance |
|---|---|---|---|---|
| **P56** | Generated-helper renaming | neko's post-pass "generated-helper API renaming" | AegisJ injects `aj$e$opq$…`, `aj$e$state$…`, `aj$cf$…`, `aj$id$…`, `aegisj$…`. That is a grep-able fingerprint: the round-2 attacker can enumerate every protection field by prefix. `StructureLayoutPass` renames *classes and resources*, not injected **members**. | After the build, no field/method name in the artifact starts with `aj$` or `aegisj$`; every injected member carries a name from the same distribution as the renamed application members. |
| **P57** | Reflection member filters | `CffReflectionMemberFilters` | Injected synthetic members are visible to `getDeclaredFields()` / `getDeclaredMethods()`, which is how a deobfuscator finds the protector's state. | Fixture calls `getDeclaredFields()` on its own class; the protected build returns the same set as the plaintext build (synthetic static protector fields filtered). |
| **P58** | Stack-introspection shape guard | `TransformGuards.hasStackIntrospection` | A method that reads its own frames (`StackWalker`, `Throwable.getStackTrace`) is shape-sensitive; AegisJ injects frames/guards into every method without checking. | Fixture prints its caller class from inside a transformed method; the protected build reports the same caller as the plaintext build. |

## Phase C — key dispatch and keyed CFF

This is the phase that answers the round-2 result: the attacker broke the artifact
**statically**. Key dispatch and keyed CFF make every decryptor key depend on a value that
only exists while the method executes.

| id | item | source technique | AegisJ gap today | acceptance |
|---|---|---|---|---|
| **P59** | Key dispatch | `JvmKeyDispatchPass` + whitepaper §Key Dispatch | Nothing equivalent. A hidden `long` is inserted into eligible application descriptors and every call site carries the caller's live key. Effect: every decompiled call has an unexplained 64-bit argument. | Fixture with an ordinary call chain runs unchanged; the protected descriptors carry the hidden `long`; excluded shapes (`<init>`, `<clinit>`, `main`, external overrides, lambda SAM targets, native, annotations) keep their descriptors. |
| **P60** | Keyed CFF | `ControlFlowFlatteningPass` + whitepaper §Control-Flow Flattening | `EControlFlowEngine` emits opaque predicates, MBA, bogus flow and exception regions — **no** dispatcher. | Blocks grouped by verifier frame signature; unique encrypted `pcToken` per block; island + alias hubs; poison path for an unmatched token; Callee/`CheckClassAdapter` clean; fixture output identical. |
| **P61** | CFF-bound numeric constants | `JvmConstantObfuscationPass` | Constants key off `(seed, owner, caller)`, all statically present. | Every rewritten constant site reads a live CFF local; removing the CFF metadata disables the rewrite (the pass must refuse rather than fall back to a weaker key). |
| **P62** | CFF-bound string literals | `JvmStringObfuscationPass` | String tokens are `(seed, owner, caller)`-bound; the round-2 attacker decrypted 36/36 offline **with** the secret. | Runtime key derived from live CFF locals; XOR stream + block cipher; per-class cipher cache; decode never materialises the key as an LDC. |

## Phase D — signature-level obfuscation

| id | item | source technique | risk | acceptance |
|---|---|---|---|---|
| **P63** | Method parameter packing | `JvmMethodParameterObfuscationPass` | **high** — destroys stack traces and any external ABI | eligible application methods become `(Object[])`; call sites box/unbox; exclusions from P49–P54 and P59 all honoured; fixture output identical; overload collisions get a deterministic suffix. |
| **P64** | Runtime variable obfuscation | `JvmRuntimeVariableObfuscationPass` | **high** — verifier-sensitive | primitive locals moved into encrypted shadows keyed by live CFF state; original slots poisoned; reference locals stay on the JVM local path; `CheckClassAdapter` clean; fixture output identical. |
| **P65** | Invokedynamic indirection | `JvmInvokeDynamicObfuscationPass` | medium | method/field references become indy sites whose selector is keyed by live CFF state; no cleartext owner/name in the constant pool. |

## Phase E — native translation (J2C)

The only way to close `docs/LIMITATIONS.md` §"no native stub". Two designs were studied:

| design | how it works | verdict |
|---|---|---|
| **JNIC / OpenMyJ2C** | Convert selected methods to `native`, emit one C function per method over `jvalue` stack slots, and register them from a generated loader `<clinit>` via `RegisterNatives`. | **Implement this.** Standard JNI, works on every JVM, no VM internals. Cost: a JNI boundary per translated call and one native build per platform. |
| **neko-native** | Leave the Java body as a `LinkageError` stub and patch the HotSpot `Method` entry point from `JNI_OnLoad` using VMStruct metadata and hand-written x86_64/AArch64 trampolines. | **Do not implement.** The project itself documents it as HotSpot-build-specific and requires fresh validation per JDK, platform and GC mode; ZGC/Shenandoah need barrier metadata. AegisJ would inherit a build that silently breaks on the next JDK update. |

| id | item | acceptance |
|---|---|---|
| **P66** | J2C selection + `native` conversion | Chosen methods become `native`; the original body is removed; a generated loader `<clinit>` calls `registerNatives` with the exact JNI signature table; the JAR still loads when the native library is absent (fail-closed with a clear error). |
| **P67** | J2C C emitter (core opcode set) | Emits one C function per method with `jvalue` operand slots; covers constants, locals, arithmetic, branches, field access, virtual/static/interface calls, arrays, `checkcast`/`instanceof`, `monitorenter`/`exit`, and exceptions. Unsupported opcodes are **rejected at selection time**, never silently mistranslated. |
| **P68** | J2C build integration | Toolchain detection (MSVC / gcc / clang); per-platform library naming; the library is embedded in the JAR under a neutral, seed-derived resource name; build fails closed when no toolchain is present *and* native mode is on. |
| **P69** | J2C parity proof | For every translated method, a differential test runs the interpreted and the translated build over the same inputs and asserts byte-identical output. A translated build that cannot load its library must abort, not fall back. |

## Dependency order

```
P49 P50 P51 P52 P53 P54 P55        (Phase A, independent, do first)
        │
        ├── P56 P57 P58             (Phase B, needs P50/P57 targets)
        │
        └── P59 ── P60 ── P61
                     └── P62
                     └── P64
        P63 (needs P59)
        P65 (needs P60)
        P66 ── P67 ── P68 ── P69    (Phase E, independent of B–D)
```

## Registry changes

`scripts/verify.ps1` and `scripts/verify-all-jvms.ps1` gain one suite per item, plus:

- `AbiContractTest` — the shared fixture harness for P49–P54.
- `CodeSizeBudgetTest` — P55.
- `ArtifactFingerprintTest` — P56/P57 (scans the produced JAR for protector-shaped names).
- `KeyDispatchTest`, `KeyedCffTest`, `ConstantStateBindingTest`, `StringStateBindingTest`.
- `ParameterPackingTest`, `RuntimeVariableTest`, `IndyIndirectionTest`.
- `NativeTranslationTest`, `NativeParityTest`.

## Status

| phase | id | item | status | proof |
|---|---|---|---|---|
| A | P49 | Reflection method-name pins | **DONE** | `AbiContractTest` |
| A | P50 | Reflection shape-sensitive classes | **DONE** | `AbiContractTest` (two-seed control) |
| A | P51 | Serialization ABI | **DONE** | `AbiContractTest` (plaintext stream read by the protected build) |
| A | P52 | Service-provider ABI | **DONE** | `AbiContractTest` (`ServiceLoader`) |
| A | P53 | Bridge-family rename union | **DONE** | `AbiContractTest` (erased dispatch) |
| A | P54 | Varargs metadata normalisation | **DONE** | `AbiContractTest` (`isVarArgs`) |
| A | P55 | Byte-exact code-size estimator | **DONE** | `CodeSizeBudgetTest` (20 checks) |
| B | P56 | Generated-helper renaming | **DONE** | `ArtifactFingerprintTest` (0 planted names) |
| B | P57 | Reflection member filters | **DONE** | `ArtifactFingerprintTest` (same declared shape, no runtime annotation) |
| B | P58 | Stack-introspection shape guard | **DONE** | `ArtifactFingerprintTest` (same caller) |
| C | P59 | Key dispatch | **DONE** | `KeyDispatchTest` (14 checks) |
| C | P60 | Keyed CFF | **DONE** (guarded applicability, handlers supported) | `KeyedCffTest` (14 checks) |
| C | P61 | CFF-bound numeric constants | **BLOCKED** | Needs a live CFF state exposed to the constant codec; `KeyedCffPass` currently keeps its state local to one method. Design in this document. |
| C | P62 | CFF-bound string literals | **BLOCKED** | Same dependency as P61. |
| D | P63 | Method parameter packing | **BLOCKED** | Destroys stack traces, reflection and any external ABI; the exclusion surface is the whole of Phase A plus P59, and it has not been proved against a real application. |
| D | P64 | Runtime variable obfuscation | **BLOCKED** | Verifier-sensitive local-slot rewriting; needs the same frame-spilling machinery that P60's guard deliberately avoids. |
| D | P65 | Invokedynamic indirection | **BLOCKED** | Requires a per-build bootstrap registry that survives structure hiding; not implemented. |
| E | P66-P69 | Native translation (J2C) | **BLOCKED** | Needs a C toolchain per platform and a full bytecode-to-C emitter with a parity harness. The licence position forbids copying `OpenMyJ2C`; a clean-room emitter is a project of its own. `docs/LIMITATIONS.md` records the decision. |

## Round 5 ports (P70–P72)

Three further public protectors were studied for `docs/HARDENING_ROUND_5.md`. Licences were
verified from each repository's `LICENSE` file on 2026-11-28 (see the licence position
above). Only documented *ideas* were ported; every line here is AegisJ's own.

| id | item | source technique | implementation | proof |
|---|---|---|---|---|
| **P70** | Trash-class graph and split constants | `superblaubeere27/obfuscator` (MIT): `TrashClasses` classes that reference each other; `NumberObfuscationTransformer` constants materialised as several values | The decoy ring in `DecoyCallGraphPass.addRingEdge` (every decoy calls the next) and the split-constant construct in `TimeWasterPass` (`a ^ b` into a dead local) | `DecoyCallGraphTest`, `TimeWasterTest` |
| **P71** | Duplicate member surface | `skidfuscator` (MIT): its fake/duplicate member family (overloads that forward to the real member) | `DecoyCallGraphPass.addForwardingOverloads` adds a one-argument static overload per selected method; `buildMirror` adds whole same-shape classes | `DecoyCallGraphTest` |
| **P72** | Method-id table and native registration indirection | `radioegor146/native-obfuscator` (GPL-3.0, ideas only): a table of method ids consumed by `RegisterNatives` | A neutral `META-INF/<hex>.mid` table of decoy member ids plus a decoy bridge class with `native` declarations and a `System.loadLibrary` guarded by a system property that never exists | `DecoyCallGraphTest` |

None of the three changes what the protected program computes: P70/P71 add referenced bait,
P72 adds a resource and a class nothing calls. That is deliberate - a port that changed
semantics would need a parity harness on the scale of P69, which is still blocked.

## Out of scope
- neko's HotSpot method-entry patching (see Phase E).
- neko's L2/L3 IR and its Zig build; AegisJ stays on ASM tree + the existing pass model.
- Any code copied from either repository (see licence position).
