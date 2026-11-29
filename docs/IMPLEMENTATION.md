# AegisJ — Implementation Map

This document maps **every section of `plan.md`** to the concrete files, classes and
configuration keys that realize it. `plan.md` is the authoritative design; this file is
the as-built traceability matrix. Where the plan names a library that AegisJ deliberately
does not ship, the substitution is called out explicitly (see §2.1 below).

> Scope note: this revision documents the code present in `src/main/java/com/aegisj/core`,
> `.../ingest`, `.../rt` and the module/analysis/verify/patch contracts wired by
> `PassManager` and `Config`. Module classes are authored in parallel with this document;
> their identifiers and pass order are fixed by `PassManager` and are reproduced verbatim
> below.

---

## 1. Coverage matrix — modules A–I

| Module | Plan § | Implementation class (pass id) | Config section / keys | Runtime support |
|---|---|---|---|---|
| **A — Renamer** | 2.3 A | `com.aegisj.module.ARenamer` (`A-renamer`) | `renamer.enabled`, `.overloads`, `.homoglyphs`, `.dictionary`, `.flattenPackages`, `.stripDebug`, `.scrambleLineNumbers`, `.stackTraceTranslator`; `excludedClasses`, `excludedMembers`, `mappingFile`, `emitMapping` | `com.aegisj.core.Names` (short/homoglyph/dictionary/`lambda$` names); `PassContext.nameMapping`, `.methodMapping`, `.fieldMapping` |
| **B — Trimmer** | 2.3 B | `com.aegisj.module.BTrimmer` (`B-trimmer`) | `trimmer.enabled`, `.keepDecoys`, `.poisonUnusedDeletion`; `entryPoints` | `com.aegisj.analysis.AnalysisResult` (reachability), `PassContext.generatedClasses` |
| **C — Constant Encryptor** | 2.3 C | `com.aegisj.module.CConstantEncryptor` (`C-constants`) | `constants.*` (17 keys, table §2.4) | `com.aegisj.rt.CipherKit`, `AegisRuntime.s/i/j/sc/ic/jc` |
| **D — Reflection / Hide-Access** | 2.3 D | `com.aegisj.module.DReflectionRewriter` (`D-reflection`) | `reflection.enabled`, `.hideAccess`, `.methodHandles`, `.invokedynamic`, `.callerCheckStackWalker`, `.twoHopIndy`, `.dummyBsmArgs`, `.bsmArity`, `.customBsmDescriptor`, `.specialCallerMismatch` | `AegisRuntime.reflect`, `callerIs`, `emptySet` |
| **E — Control-Flow Engine** | 2.3 E | `com.aegisj.module.EControlFlowEngine` (`E-controlflow`) | `controlFlow.*` (13 keys, table §2.6) | `CipherKit.mbaAdd`, `AegisRuntime.realJvm` |
| **F — Virtualizer** | 2.3 F | `com.aegisj.module.FVirtualizer` (`F-virtualizer`) | `virtualizer.enabled`, `.methods`, `.randomizedIsaPerBuild`, `.encryptedOperands`, `.superinstructions`, `.nativeInterpreter`, `.hiddenClassPayload`, `.statefulDecode` | `com.aegisj.rt.AegisVM` + `AegisVM.Builder` |
| **G — Integrity / Anti-Tamper** | 2.3 G | `com.aegisj.module.GIntegrityInjector` (`G-integrity`) | `integrity.*` (10 keys, table §2.7) | `com.aegisj.rt.AegisIntegrity`, `AegisRuntime.markStarted/respond/realJvm` |
| **H — Bait / Decoy** | 2.3 H | `com.aegisj.module.HBaitDecoyGenerator` (`H-bait`) | `bait.*` (11 keys, table §2.8); `canaryFile` | `AegisIntegrity.canary()`, `PassContext.generatedClasses` |
| **I — Packager** | 2.3 I | `com.aegisj.module.IPackager` (`I-packager`) | `packager.enabled`, `.archiveEncryption`, `.cipher`, `.customClassLoader`, `.hiddenClass`, `.nativeBootstrap`, `.multiReleaseHardening` | `AegisClassLoader`, `AegisBootstrap` |

Cross-cutting infrastructure:

| Concern | Files |
|---|---|
| Pipeline / ordering | `core/Pass.java`, `core/PassManager.java`, `core/PassContext.java`, `core/PassManager` run loop (`metrics.increment("pass.<id>.ms")`, `"passes.executed"`) |
| Configuration | `core/Config.java` (`load`, `applyProfile`, `apply`, typed map helpers), `core/Profile.java` |
| Determinism | `core/RandomSource.java` (`forPass`, `forPass(pass, owner)`, `forMember`, `mix`, `buildTag`) |
| Naming | `core/Names.java` |
| Errors / reporting | `core/AegisException.java`, `core/Metrics.java` |
| Ingest / workspace | `ingest/Workspace.java` (`classes`, `resources`, `manifestAttributes`, `sourceJarName`, `inputHash`) |
| Analysis | `analysis/AnalysisPass.java`, `analysis/AnalysisResult.java` |
| Adversarial catalogue | `patches/PatchCatalog.java` |
| Verification | `verify/DecompilerResistanceScorer.java`, `verify` harness classes |
| Entry point | `com.aegisj.AegisJ` → `AegisJ.obfuscate(Path, Path, Config)` returning `AegisJ.Report`; `com.aegisj.Cli` for `--input/--output/--config/...` |
| Run report | `<output>.report.json` written by `AegisJ.obfuscate` from `Report.toJson()` (metrics + `VerificationResult`) |
| Self-test | `src/test/java/com/aegisj/TestFixtures.java`, `src/test/java/com/aegisj/TestMain.java` |
| Offline build | `scripts/build.ps1`, `scripts/verify.ps1` |

---

## 2. Part 1 — Deep research → implementation

Each research category in plan.md Part 1 becomes one or more concrete layers in AegisJ.
The research itself is not code; the table names the code that operationalizes it.

| Plan section | Research topic | Implementation / config |
|---|---|---|
| §0 | Four attack surfaces (static decompilation, static deobfuscation, dynamic instrumentation, tampering) | Layers C/D/E (static), Patches catalogue (deobfuscation), `rt.AegisRuntime.realJvm`/`Integrity.watchdog` (dynamic), module G (tamper). `docs/LIMITATIONS.md` records why none is absolute. |
| §0 | Layered defense, maximize attacker cost | `core/PassManager` fixed 9-pass order; `Config.profile` scales cost. |
| §1 | Identifier renaming, overloads, homoglyphs, debug stripping, line scramble, trimming, repackaging | Module A + `Names.shortName/homoglyph/dictionaryName/syntheticLambdaName`; `renamer.*`; module B + `trimmer.*`; `renamer.flattenPackages`. Stack-trace translation via `renamer.stackTraceTranslator`. |
| §1 | Parameter changes (ZKM "unique") | `reflection.*` signature churn and `patches/PatchCatalog` "signature churn"; `virtualizer.methods` stubs out signatures. |
| §2.1 | Opaque predicates (algebraic, hash, dynamic, anti-DSE) | Module E `controlFlow.opaquePredicates`, `.ifAcmpeqPredicates`; interned-literal `IF_ACMPEQ` predicates are deliberately un-foldable by ASM-based analyzers (plan 3.3 #36). |
| §2.2–2.4 | Bogus CFG, flattening, MBA, exception obfuscation, interprocedural CFO, verifier-hostile tricks | Module E: `bogusFlow`, `flattening`, `branchFlattening`, `mba`, `exceptionObfuscation`, `verifierHostile`, `jsrRetDivergence`; `CipherKit.mbaAdd` for the `(a^b)+2*(a&b)` identity. |
| §3.1 | String encryption evolution (XOR → RC4/AES → caller-checked → environment-derived key; int/long encryption) | `CipherKit.TIER_FAST` rolling cipher, `TIER_STRONG`/`MAXIMUM` AES-GCM, `AegisRuntime.sc/ic/jc` caller checks, `constants.keyFromEnvironment`, `CipherKit.encryptInt/Long` + `mbaAdd`. |
| §3.2 | Class/archive encryption, custom ClassLoader, resource encryption | Module I + `AegisClassLoader.encryptClassBytes/findClass`; `packager.archiveEncryption`, `.cipher`; `AegisBootstrap` as entry point. |
| §3.3 | White-box considerations | Acknowledged as unmet in pure Java; `docs/LIMITATIONS.md`. `constants.keyFromEnvironment` and `callerDerivedKey` raise cost only. |
| §4 | Bytecode/JAR checksums, CodeSource, self-modification, anti-agent/debug, response policy | `AegisIntegrity.register/verifyAll/watchdog/setPolicy`; `AegisRuntime.realJvm`; `integrity.perClassChecksums`, `.jarSignatureChecks`, `.jarSealing`, `.agentDebugDetection`, `.rawByteChecksums`, `.multiHashRegistry`, `.watchdogSampling`, `.responsePolicy`. |
| §5 | Decoys, honeypots, fake decryptors, beacons, canaries, fake stack traces, poison classes | Module H + `bait.*`; `AegisIntegrity.canary()`; `Patches` poisoned fallback classes; `renamer.stackTraceTranslator`. |
| §6 | VM-based obfuscation: randomized ISA, encrypted operands, superinstructions, nested/native interpreters | `AegisVM` (opcodes 0x01–0x25, XOR-randomized with per-build `key`), `AegisVM.Builder` (encrypted operands), `virtualizer.randomizedIsaPerBuild/.encryptedOperands/.superinstructions/.statefulDecode`. Nested and native interpreters are not shipped. |
| §7 | Vendor landscape | Cross-referenced by `patches/PatchCatalog` (vendor families) and `docs/ADVERSARIAL_PATCHES.md`. |
| §8 | Adversary model: decompiler battery, deobfuscators, dynamic, symbolic/LLM | `verify/DecompilerResistanceScorer`, `verify.simulateTamper`, `verify.runExternalTools`, `verify.regressionCommands`, `verify.decompilerResistanceThreshold`; external tools listed in §8 of this document. |

---

## 3. Part 2 — Implementation plan → implementation

### 3.1 Tech stack choices and substitutions

| Plan §2.1 choice | AegisJ as built | Reason / effect |
|---|---|---|
| Java 21+ | `pom.xml` `<maven.compiler.release>21</maven.compiler.release>`; `scripts/build.ps1` uses `javac --release 21` | Java 21 baseline. |
| ASM 9.x Tree API | ASM 9.7.1 `asm`, `asm-tree`, `asm-analysis`, `asm-commons`; `asm-util` 9.5 (cached) | `org.objectweb.asm.tree.ClassNode` is the currency of `Workspace` and every pass; `ClassReader`/`ClassNode` scanning is used by the self-test. |
| Soot / whole-program analysis | **Replaced** by `analysis/AnalysisPass` + `AnalysisResult` (hand-written call graph/reachability with reflection/serialization entrypoints); `Config.entryPoints`, `excludedClasses` | No external whole-program framework; conservative entrypoint list. |
| Byte Buddy (runtime helpers) | **Replaced** by hand-injected bytecode from `com.aegisj.rt` class bytes embedded through `PassContext.generatedClasses` | Keeps protected JAR self-contained; no generation library at runtime. |
| picocli CLI | Declared optional in `pom.xml`; pure-Java argument parsing in `AegisJ` so `build.ps1` works without it | Offline build works with only cached jars. |
| JUnit 5 harness | Declared in `pom.xml` for Maven; **plain-Java** `TestMain`/`TestFixtures` used by `scripts/verify.ps1` | No test-framework download required. |
| Optional native stub (JNI/C) | **Not shipped.** `virtualizer.nativeInterpreter`, `packager.nativeBootstrap`, `packager.hiddenClass`, `virtualizer.hiddenClassPayload` are config switches only | Honest limitation; see `docs/LIMITATIONS.md`. |
| Maven/Gradle plugins, shade | Maven shade plugin configured (`Main-Class com.aegisj.AegisJ`); offline `jar --create` alternative in `scripts/build.ps1` | Both build paths produce a runnable JAR. |

### 3.2 Pipeline order

`core/PassManager` constructs this exact list; `run(ctx)` skips passes whose `enabled(cfg)`
returns false, logs `run`/`skip`, and records per-pass timing in `Metrics`:

| # | Pass id | Class | Default enablement |
|---|---|---|---|
| 0 — analysis | `analysis` | `com.aegisj.analysis.AnalysisPass` | always |
| 1 | `B-trimmer` | `BTrimmer` | `trimmer.enabled` |
| 2 | `A-renamer` | `ARenamer` | `renamer.enabled` |
| 3 | `C-constants` | `CConstantEncryptor` | `constants.enabled` |
| 4 | `D-reflection` | `DReflectionRewriter` | `reflection.enabled` |
| 5 | `E-controlflow` | `EControlFlowEngine` | `controlFlow.enabled` |
| 6 | `F-virtualizer` | `FVirtualizer` | `virtualizer.enabled` (FORTRESS / explicit `methods`) |
| 7 | `G-integrity` | `GIntegrityInjector` | `integrity.enabled` |
| 8 | `H-bait` | `HBaitDecoyGenerator` | `bait.enabled` |
| 9 | `I-packager` | `IPackager` | `packager.enabled` (FORTRESS / opt-in) |
| 10 — verify | `verify` | verification harness | `verify.enabled` |

The full pipeline also contains the port-round passes, in this order:

| Position | Pass id | Class | Enablement |
|---|---|---|---|
| after `A-renamer` | `O-keyed-cff` | `KeyedCffPass` | `keyedCff.enabled` (FORTRESS) |
| after `C-constants` | `R-constant-fields` | `ConstantFieldStripper` | `constants.stripFieldValues` (HARD/FORTRESS) |
| after `M-method-extraction` | `Q-access-indirection` | `AccessIndirectionPass` | `indirection.enabled` (FORTRESS) |
| after `Q-access-indirection` | `N-key-dispatch` | `KeyDispatchPass` | `keyDispatch.enabled` (FORTRESS) |
| after `N-key-dispatch` | `P-member-filter` | `ReflectionMemberFilter` | always |
| before `G-integrity` | - | - | the filter and the field stripper must run before the seal |

`O-keyed-cff` runs immediately after the renamer because the exception-region emitters add a
handler to every method, and the flattener declines a method with a handler.
`R-constant-fields` runs immediately behind `C-constants` so it sees the encrypted form of
annotated field constants and can re-encrypt them with the standard owner key; it precedes
`G-integrity` because the seal covers the emitted initialisers.
`Q-access-indirection` runs behind `M-method-extraction` (so it spends its site budget on code
that survives) and in front of `N-key-dispatch` (so the generated wrappers are ordinary
package-private static methods that key dispatch can treat like any other member).
`P-member-filter` runs before `G-integrity` because it mutates application classes, and the
integrity seal is computed over their final bytes.

`core/ProtectionPolicy` is not a pass: it resolves `protection.profiles` once and is consulted
by `A-renamer`, `C-constants`, `R-constant-fields`, `E-controlflow`, `F-virtualizer`,
`DecompilerTrapPass`, `M-method-extraction`, `Q-access-indirection` and `G-integrity` per
class, so a package can opt out of one protection without changing the others.

Ingest (`ingest/Workspace`) happens before the manager; packaging and verification happen
after it. This matches plan.md §2.2 exactly: Trimmer → Renamer → Constant Encryptor →
Reflection/Hide-Access → Control-Flow → Virtualizer → Integrity → Bait/Decoy → Packager → Verify.

### 3.3 Pass-ordering rationale (plan §2.5)

| Rule in plan | Where enforced |
|---|---|
| Rename before encryption | `PassManager` list index 2 before 3; decryptor names can come from `constants.decryptorNames` and are themselves renamed by module A. |
| Encryption before CFO | `CConstantEncryptor` (3) before `EControlFlowEngine` (5), so injected decryptor bodies are flow-obfuscated. |
| Integrity injected late | `GIntegrityInjector` (7) after all transforms so registered SHA-256 values cover final class bytes. |
| Decoys before packaging | `HBaitDecoyGenerator` (8) before `IPackager` (9), so decoys are encrypted/hardened with the rest. |
| Verification last | `verify` stage after `PassManager.run`. |

### 3.4 Configuration model (plan §2.4)

`core/Config.java` is a POJO with nested static classes for every module. `Config.load(Path)`
uses SnakeYAML, calls `apply(Map)` (unknown keys ignored), then `applyProfile()`.
Profiles are `Profile.BALANCED/HARD/FORTRESS` (`core/Profile.java`, with `level()` and
`atLeast()`). The annotation classes from plan §2.4 exist under `com.aegisj.annotations`
(`Obfuscate`, `NoObfuscate`, `Virtualize`, `EncryptString`, `Decoy`). Module A and B honor
`@NoObfuscate`/any `*Keep*` annotation and `@Decoy` by inspecting ASM `AnnotationNode`s;
the remaining annotations are not yet consumed by passes, so the primary controls remain
`excludedClasses`/`excludedMembers`, `virtualizer.methods` and the per-module toggles.
The CLI is `com.aegisj.Cli` (hand-written, no picocli), invoked by `AegisJ.main`; it requires
`--input` and `--output` even with `--config` and accepts `--profile`, `--seed`, `--mapping`,
`--emit-canary`, `--virtualize owner#name`, `--no-verify`, `--verbose`, `--help`.
Plan §2.8's `decompilerResistanceThreshold` lives in `verify`.

Full key reference (all keys are read by `Config.apply`):

| Section | Keys |
|---|---|
| top level | `profile`, `seed`, `input`, `output`, `mappingFile`, `canaryFile`, `emitMapping`, `verbose`, `excludedClasses`, `excludedMembers`, `entryPoints` |
| `renamer` | `enabled`, `overloads`, `homoglyphs`, `dictionary`, `flattenPackages`, `stripDebug`, `scrambleLineNumbers`, `stackTraceTranslator` |
| `trimmer` | `enabled`, `keepDecoys`, `poisonUnusedDeletion` |
| `constants` | `enabled`, `tier`, `encryptStrings`, `encryptInts`, `encryptLongs`, `callerCheck`, `keyFromEnvironment`, `integerLongMbaBlending`, `decoyConstants`, `writeFieldsTwice`, `runtimeAlgorithmStrings`, `nonzeroDerivedIv`, `callerDerivedKey`, `constantDynamic`, `encryptedStatics`, `decryptorNames` |
| `reflection` | `enabled`, `hideAccess`, `methodHandles`, `invokedynamic`, `callerCheckStackWalker`, `twoHopIndy`, `dummyBsmArgs`, `bsmArity`, `customBsmDescriptor`, `specialCallerMismatch` |
| `controlFlow` | `enabled`, `opaquePredicates`, `bogusFlow`, `flattening`, `mba`, `exceptionObfuscation`, `verifierHostile`, `ifAcmpeqPredicates`, `branchFlattening`, `mutableCallSiteMorphing`, `jsrRetDivergence`, `maxSpeedOverheadPercent` |
| `virtualizer` | `enabled`, `methods`, `randomizedIsaPerBuild`, `encryptedOperands`, `superinstructions`, `nativeInterpreter`, `hiddenClassPayload`, `statefulDecode` |
| `integrity` | `enabled`, `perClassChecksums`, `jarSignatureChecks`, `jarSealing`, `agentDebugDetection`, `rawByteChecksums`, `multiHashRegistry`, `watchdogSampling`, `nullCallerGuard`, `responsePolicy` |
| `bait` | `enabled`, `decoyClasses`, `honeypots`, `fakeDecryptors`, `beacon`, `canary`, `fakeChangelog`, `serviceDecoys`, `poisonedFallback`, `lureCount` |
| `packager` | `enabled`, `archiveEncryption`, `cipher`, `customClassLoader`, `hiddenClass`, `nativeBootstrap`, `multiReleaseHardening` |
| `keyDispatch` | `enabled`, `maxSites`, `maxMethods` (P59) |
| `keyedCff` | `enabled`, `maxMethods` (P60) |
| `verify` | `enabled`, `decompilerResistanceThreshold`, `runExternalTools`, `simulateTamper`, `regressionCommands` |

### 3.5 Correctness checklist (plan §2.6)

| Plan requirement | Implementation status / guard |
|---|---|
| Recompute stack map frames | Tree passes use `ClassWriter.COMPUTE_FRAMES` with a class-loading-aware `getCommonSuperClass`; ASM analysis is used by verification only. |
| Test on HotSpot, OpenJ9, GraalVM | Self-test runs on the installed JDK (Temurin 25 with `--release 21`). OpenJ9/GraalVM are **external** manual checks; see `docs/LIMITATIONS.md`. |
| Respect `invokedynamic`, lambdas, Kotlin, Scala, records, modules | `reflection.invokedynamic`, `Names.syntheticLambdaName`, `excludedClasses`/`excludedMembers`, `packager.multiReleaseHardening`. Per-language validation remains the caller's responsibility. |
| Avoid breaking reflection, serialization, RMI, annotations, dynamic proxies, native methods | `entryPoints`, `excludedClasses`, `excludedMembers`; `Config.isClassExcluded/isMemberExcluded`; plan §3.3 #33 reflection-literal caveat documented in README. |
| Budget overhead (CFO ≤ ~7–10%) | `controlFlow.maxSpeedOverheadPercent` (default 10); `Metrics` per-pass timings; `verify` perf check. |
| Avoid anti-tamper false positives; provide opt-outs | Four `ResponsePolicy` values, `watchdogSampling`, `integrity.enabled`, `agentDebugDetection`, `verify.runExternalTools=false` by default, all module-level `enabled` switches. |

### 3.6 Roadmap mapping (plan §2.7)

| Phase | Plan deliverable | AegisJ artifact |
|---|---|---|
| MVP (8–10 wks) | Ingest, ASM pipeline, renamer, string/int encryption, basic CFO, verifier harness | `ingest/Workspace`, `PassManager`, `ARenamer`, `CConstantEncryptor` (FAST/STRONG), `EControlFlowEngine`, `verify/*`, `TestMain` |
| Phase 2 (6–8 wks) | Caller-check + reflection rewrite, integrity/anti-tamper, decoy generator, stack-trace translator, build plugins | `DReflectionRewriter`, `AegisRuntime.sc/ic/jc/callerIs`, `GIntegrityInjector`, `AegisIntegrity`, `HBaitDecoyGenerator`, `renamer.stackTraceTranslator`, `pom.xml` shade plugin + `scripts/build.ps1` |
| Phase 3 (8–12 wks) | VM virtualizer (superinstructions, randomized ISA), native JNI bootstrap, archive encryption, canary watermarking | `FVirtualizer`, `AegisVM`/`Builder`, `virtualizer.*`; `IPackager`, `AegisClassLoader`, `AegisBootstrap`, `packager.*`; `AegisIntegrity.canary`, `bait.canary` — **native JNI bootstrap is not implemented** |
| Phase 4 (ongoing) | Adversarial evaluation jadx/CFR/java-deobfuscator/agent dumpers, anti-DSE research, LLM resistance | `patches/PatchCatalog`, all `constants.*`/`reflection.*`/`controlFlow.*`/`integrity.*` adversarial keys, `verify.runExternalTools`, `docs/ADVERSARIAL_PATCHES.md`, `docs/LIMITATIONS.md` — external tools must be run by the operator |

### 3.7 Success metrics (plan §2.8) and how verification measures them

| Plan metric | Target | How AegisJ measures it |
|---|---|---|
| Correctness | 100% regression tests pass post-obfuscation | `TestMain` builds a fixture JAR, obfuscates it, checks output structure and absence of raw literals; `verify.regressionCommands` allows project-specific commands; FAIL exits nonzero. |
| Size/speed | Within configured budgets | `Metrics` `pass.<id>.ms`, `controlFlow.maxSpeedOverheadPercent`, `verify` budget check. |
| Decompiler resistance | Unreadable/failing on ≥90% of methods | `verify.DecompilerResistanceScorer.score(Path)` returns a non-negative score; `verify.decompilerResistanceThreshold` (default 90) gates the report. The scorer is a **heuristic**, not a substitute for running jadx/CFR. |
| Deobfuscator survival | No string recovery / CFG flattening | `patches/PatchCatalog` encodes vendor-specific mitigations; external tools run only when `verify.runExternalTools=true` and results are aggregated by the operator. |
| Tamper detection | 100% detection of patched bytes, repackaging, agent attach | `verify.simulateTamper` + `AegisIntegrity.verifyAll`, `watchdog`, `AegisRuntime.realJvm`, `core/Workspace.inputHash`. |
| Traceability | Unique verifiable canary per build | `RandomSource.buildTag()`, `AegisIntegrity.canary()`, `bait.canary`, `canaryFile`; `TestMain` asserts the canary resource exists. |

---

## 4. Part 3 — Adversarial patches → implementation

Part 3 is encoded in two layers: `patches/PatchCatalog` (named mitigation entries with
vendor/pass/detection/patch metadata) and the concrete switches + runtime behaviors below.
A full narrative is in [`ADVERSARIAL_PATCHES.md`](ADVERSARIAL_PATCHES.md).

### 4.1 §3.0 Adversary internals → exploitation points

| Adversary fact (plan) | AegisJ response |
|---|---|
| No global master pipeline; per-vendor `Composed*` bundles | `PatchCatalog` entries are vendor-scoped; no single bypass defeats all layers. |
| `verifyBytecode()==false`, `continueOnError==false` | Poison decrypters (`CipherKit.POISON_STRING`, `AegisRuntime.jc` poison long) either abort the run or yield silent wrong constants. |
| `SequenceMatch` skips only Frame/Label/Line nodes | Insert **real** instructions (decoy constants, `DUP;POP`) via `constants.decoyConstants`, `Patches`. |
| `NOP` removed by `NopClean` | Patches use non-NOP padding; `constants.decoyConstants`. |
| Frame/symbolic passes (`FrameMatch`, `JumpPredictingAnalyzer`) | Change descriptors and dataflow (`reflection.bsmArity`, `customBsmDescriptor`, `callerDerivedKey`). |
| SSVM is Java-8-only, `Context.getSandBox()` singleton, third factory arg always null | `AegisRuntime.jc(...Object lookupClass)` null-caller guard → `0x0BADF00DDEADBEEFL`; `realJvm()` agent/CodeSource checks. |
| Only `ZelixLongEncryptionMPCTransformer` executes methods in SSVM | `integrity.nullCallerGuard`, `CipherKit.decryptLong` seed/owner mix. |

### 4.2 §3.1 Vendor-family patches (C1–C18)

| Patch | Config key(s) / code | Concrete behavior |
|---|---|---|
| C1 SkidNumber RNG trap | `constants.decoyConstants`, `patches/PatchCatalog` | Decoy `IntInsnNode`/real opcodes break the `Random` call-shape match. |
| C2 SkidTryCatch fake-throw | `controlFlow.exceptionObfuscation`, `Patches` | Exception objects kept live / handler shapes perturbed. |
| C3/C5 SkidFlow + SkidClean structural fingerprint | `renamer.homoglyphs`, `bait.decoyClasses`, `Patches` | Per-build name lengths/method counts/descriptors; matching decoy class without the `31` literal. |
| C4 SkidString closed-form | `constants.callerDerivedKey`, `nonzeroDerivedIv` | Runtime-derived key component in `CipherKit.key/iv`. |
| C6–C8 Branchlock | `controlFlow.ifAcmpeqPredicates`, `reflection.dummyBsmArgs`, `Patches` | `IF_ACMPEQ` opaque predicates; no try/catch for flow where possible; dummy BSM args. |
| C9–C11 GuardProtector | `constants.writeFieldsTwice`, `.decoyConstants` | `InlineStaticField` disqualified by two `PUTSTATIC`s; non-constant salts. |
| C12/C13 Superblaubeere | `constants.runtimeAlgorithmStrings`, `.nonzeroDerivedIv`, `reflection.customBsmDescriptor`, `.bsmArity=5` | Runtime `"AES" + "/" + "GCM" + "/" + "NoPadding"`; custom BSM descriptor avoids cleanup; non-numeric indy names. |
| C14/C15 HP888 | unpadded URL-safe Base64 in `CipherKit`/`AegisClassLoader` | `Base64.getUrlEncoder().withoutPadding()` → no `"=="` suffix for the packer key search; poison string on decode failure. |
| C16/C17 UnknownObf1 / WebExploit | `CipherKit.decryptString` uses `new String(bytes, UTF_8)`; `Patches` | Avoids `String.<init>([B)V`; markers split/encoded. |
| C18 SSVM / ZKM long-encryption | `integrity.nullCallerGuard`, `AegisRuntime.jc`, `.realJvm` | Null third arg → poison long; stack/CodeSource/agent checks; `POISON` values. |

### 4.3 §3.2 Allatori / ZKM / qProtect

| Patch family | Config key(s) / code |
|---|---|
| A1 Allatori string key extraction | `constants.decoyConstants`, `callerDerivedKey`, `reflection.twoHopIndy` |
| Z4 identity helper | `controlFlow.opaquePredicates`, `Patches` (helpers >2 insns) |
| Z5 parameter unpack | `reflection.bsmArity`, `constants.decoyConstants` (extra trailing params) |
| Z6 long encryption | `integrity.nullCallerGuard`, `constants.nonzeroDerivedIv`, `AegisRuntime.jc` |
| Z9 field flow | `constants.writeFieldsTwice`, `controlFlow.ifAcmpeqPredicates` |
| ZS Zelix strings | `constants.decoyConstants`, `runtimeAlgorithmStrings` |
| Q6/Q7 indy | `reflection.bsmArity=5`, `customBsmDescriptor`, `dummyBsmArgs` |
| Q9/Q10/QS14 strings | `constants.callerDerivedKey`, `runtimeAlgorithmStrings`, `nonzeroDerivedIv`, `writeFieldsTwice` |
| Universal passes (InlineStaticField, pools, local inlining, StringBuilder) | `constants.writeFieldsTwice`, `.decoyConstants`, `Patches` ("write twice", "one computed slot", "reuse a local") |

### 4.4 §3.3 General / peephole / universal passes

| Adversary assumption | AegisJ exploitation |
|---|---|
| ASM analysis == JVM verifier | `controlFlow.ifAcmpeqPredicates`, `jsrRetDivergence`, `verifierHostile` |
| Pool slots all constant/in range | `constants.decoyConstants`, `Patches` ("one computed slot kills the pool") |
| Constant inference complete | `constants.callerDerivedKey`, `runtimeAlgorithmStrings`, `constantDynamic` |
| Fixed pass order | `controlFlow.branchFlattening` with full frames; switch-before-constant exploitation in `Patches` |
| Renaming doesn't affect reflection strings | `excludedClasses`, `excludedMembers`, `renamer.stackTraceTranslator` |
| Unconditional passes (#4, #6, #7, #9–#12, #15, #33) | Made observable/expensive via `AegisIntegrity` checksums, `Patches` floods and `renamer` guards |

### 4.5 §3.4 ZKM-27 full deobfuscator

| ZKM family | AegisJ mitigation |
|---|---|
| XOR string/int switches | `constants.decoyConstants`, `Patches` (7 keys into `[I`, rotate mix changed) |
| String/AES/DES cipher factories | `constants.runtimeAlgorithmStrings`, `.nonzeroDerivedIv` (SHA-256(key)-derived 12-byte IV with nonzero bytes), `CipherKit.aesGcm` |
| Long-key state graph (`a0/a1/b0/c0/...`, int[64]) | `Patches` neutral glyph names, 32/128-entry permutations; `integrity.nullCallerGuard` |
| Member-indy 63-case `TABLESWITCH` (0..62) | `Patches` "bias lowValue=1", `reflection.bsmArity=5`, `dummyBsmArgs`, custom BSM descriptor |
| Opaque predicates (`IFEQ/IFNE/...`, single PUTSTATIC) | `controlFlow.ifAcmpeqPredicates`, `IFGT/IFLE`, `constants.writeFieldsTwice` |
| Exception identity / parameter unpack / residual islands | `Patches` (`DUP;POP`, leading dummy element, NOP between long operands) |
| Control-flow 12-round fixed point | `controlFlow.branchFlattening` + full frames; `mutableCallSiteMorphing` (FORTRESS) |
| Static guard removal (fundamental gap) | Acknowledged in `docs/LIMITATIONS.md`; runtime checks only raise cost |

### 4.6 §3.4 "Existing anti-bypass state" adopted

Already realized in this codebase: nonzero key-derived IV, runtime-assembled algorithm
string, unpadded URL-safe tokens, doubled field writes, caller-derived key inputs,
naming controls, integrity registry/watchdog, anti-debug environment checks, canary
watermark, poison values. Explicitly **not** realized: native ChaCha key root,
`defineHiddenClass` payload, JNI-root mixing, 3000-lure hardening in all profiles
(FORTRESS only), custom CallSite morphing by default.

### 4.7 Part 4 — consolidated checklist

Part 4's module-by-module adoption table is reproduced as implemented in §1 of this
document plus §4.2–§4.5 above. The verification-harness requirement (run Diobf, ZKM-27,
java-deobfuscator, jadx/CFR/FernFlower, a JVMTI dumper and an SSVM execution attempt)
is represented by `verify.runExternalTools`, `verify.regressionCommands` and the manual
procedure in `README.md`; the bundled self-test deliberately stays offline.

---

## 5. File/responsibility index

| File | Responsibility |
|---|---|
| `pom.xml` | Maven coordinates, ASM 9.7.1, SnakeYAML 1.32, Commons IO 2.15.1, optional picocli, JUnit 5, shade → `com.aegisj.AegisJ` |
| `src/main/java/com/aegisj/AegisJ.java` | `AegisJ.obfuscate(Path, Path, Config)` — orchestrates ingest, `PassManager`, packaging, verification and report writing |
| `core/Config.java` | Config POJO, profile tuning, YAML load/apply, exclusion predicates |
| `core/Profile.java` | Profile enum + `level()/atLeast()/parse` |
| `core/Pass.java` / `PassManager.java` / `PassContext.java` | Pass contract, fixed order, shared state/mappings/generated classes |
| `core/RandomSource.java` | Deterministic per-pass/per-member randomness and build tag |
| `core/Names.java` | Identifier generation strategies |
| `core/Metrics.java` / `AegisException.java` | Counters/timings, checked failures |
| `ingest/Workspace.java` | In-memory classes/resources/manifest |
| `analysis/AnalysisPass.java` / `AnalysisResult.java` | Call graph, reachability, reflection entrypoints |
| `module/A…I*.java` | The nine transformation passes |
| `analysis/AbiGuards.java` | P49/P50: reflected method-name pins and shape-sensitive classes |
| `analysis/ServiceProviderAbi.java` | P52: the `META-INF/services` contract |
| `analysis/StackIntrospection.java` | P58: classes that read their own call stack |
| `module/KeyDispatchPass.java` | P59: hidden `long` parameter plus per-site key |
| `module/ControlFlowFlattener.java` / `KeyedCffPass.java` | P60: token dispatcher with a poison path |
| `module/ReflectionMemberFilter.java` | P57: rewrites the reflective enumerations; the marker is a per-build name suffix |
| `module/ConcatLowering.java` | C3: replaces `makeConcatWithConstants` with a `StringBuilder` chain, removing the plaintext recipe |
| `gui/src/main/java/com/aegisj/gui/AegisGui.java` | AegisJ Studio: the whole Swing UI (hand-painted cards, toggles, console, result card) |
| `gui/src/main/java/com/aegisj/gui/Headless.java` | Child-JVM entry point for the GUI; rebuilds the `Config` and applies the switches after the profile |
| `src/test/java/com/aegisj/ConstantCoverageTest.java` | float/double/class-literal coverage and exact-value proof |
| `src/test/java/com/aegisj/MetadataScrubTest.java` | signature/Kotlin-metadata removal with a scrub-off control |
| `src/test/java/com/aegisj/TimeWasterHotLoopTest.java` | hot-loop back-edge guard and the opt-in differential |
| `src/test/java/com/aegisj/KeyedIndexTest.java` | keyed `.i4` HMAC, secret-dependent MAC, real run |
| `src/test/java/com/aegisj/RuntimeMemberScrubTest.java` | runtime member renaming, preserved entry points, seed-dependent names |
| `src/main/java/com/aegisj/module/ParameterPackingPass.java` | opt-in `Object[]` parameter packing for private static methods |
| `src/test/java/com/aegisj/ParameterPackingTest.java` | descriptor change, entry-point preservation, exact output |
| `src/main/java/com/aegisj/module/LocalSlotSplittingPass.java` | opt-in SSA slot splitter for multi-type locals |
| `src/test/java/com/aegisj/SsaSlotSplittingTest.java` | frame-based split plus a CFF acceptance check |
| `src/main/java/com/aegisj/module/J2cPass.java` | first-slice static-int J2C translator and Zig build |
| `src/main/java/com/aegisj/j2c/J2cLoader.java` | embedded native library loader and `RegisterNatives` bridge |
| `src/test/java/com/aegisj/J2cNativeTest.java` | native flag, loader, embedded library, exact result |
| `src/main/java/com/aegisj/rt/RuntimeStrings.java` | seed-keyed decoder for scrubbed runtime literals |
| `src/main/java/com/aegisj/module/RuntimeStringScrubPass.java` | rewrites eligible runtime LDC strings |
| `src/test/java/com/aegisj/RuntimeStringScrubTest.java` | raw-message absence, decoder call, execution |
| `docs/J2C.md` | clean-room J2C design informed by JNIC; not implemented |
| `THIRD_PARTY_NOTICES.md` | JNIC-Rebuild MIT notice and the no-copy position |
| `.github/workflows/ci.yml` | Windows full verification plus the dispatch/schedule JVM matrix |
| `.github/workflows/release.yml` | tag-driven CLI + Studio release with SHA-256 |
| `scripts/build-native-zig.ps1` | Zig-only Windows DLL + Linux `.so` build for the native root |
| `docs/ROUND6.md` | round-6 scope, status and acceptance gates |
| `scripts/build-gui.ps1` / `scripts/run-gui.ps1` | Build and launch the desktop GUI |
| `scripts/analyze-gui.ps1` | Pixel check for the GUI snapshot mode (`-Daegisj.gui.snapshot`) |
| `docs/GUI.md` | GUI guide: build, launch, behaviour, design notes, limits |
| `util/CodeSizeEstimator.java` | P55: byte-exact `Code` length, plus a real `code_length` reader |
| `util/VarargsMetadata.java` | P54: `ACC_VARARGS` / descriptor consistency |
| `util/Injector.appendParameter` | Appends a parameter and shifts every local reference out of its slots |
| `patches/PatchCatalog.java` | Vendor/adversary mitigation catalogue |
| `rt/CipherKit.java` | Tiered string/int/long crypto, MBA, nonzero IV, runtime algo string, poison string |
| `rt/AegisRuntime.java` | Decrypt helpers, caller checks, agent/debug detection, reflection helper |
| `rt/AegisVM.java` | Subset stack VM + deterministic bytecode builder |
| `rt/AegisIntegrity.java` | Hash registry, watchdog, response policies, canary |
| `rt/AegisClassLoader.java` / `AegisBootstrap.java` | Encrypted-at-rest loading and packaged entry point |
| `verify/*` | Decompiler-resistance scoring, tamper simulation, external-tool plan |
| `src/test/java/com/aegisj/TestFixtures.java` | Compiles a sample JAR in a temp dir via `ToolProvider` |
| `src/test/java/com/aegisj/TestMain.java` | Plain-Java end-to-end assertions for BALANCED and FORTRESS |
| `scripts/build.ps1` / `scripts/verify.ps1` | Offline build and self-test runners |
| `README.md`, `docs/IMPLEMENTATION.md`, `docs/ADVERSARIAL_PATCHES.md`, `docs/LIMITATIONS.md` | User/engineering documentation |

---

## 6. Round-2 blind-deobfuscation hardening (2026-11-26)

The second blind challenge (`challenge/round2/DEOBFUSCATION_LOG.md`) **succeeded**: a deobfuscator
that never ran the artifact recovered all 12 application classes, decrypted 36/36 payload entries
offline, decompiled them with CFR and Vineflower and reproduced the oracle output byte for byte.
Every weakness it exploited is now patched. The table below names the weakness, the fix and the
proof that the fix works against the *artifact*, not against the source.

| # | Weakness the attacker exploited | Fix | Files | Proof |
|---|---|---|---|---|
| P1 | Four of six application classes kept their original names, because the classes that own `main` or `<clinit>` were frozen as "entry points". | `AnalysisResult.entryClasses` now holds only classes resolved **by name** (so their *name* stays); the new `AnalysisResult.reachableClasses` holds the owners of reachable methods and is what the trimmer uses. | `analysis/AnalysisResult.java`, `analysis/CallGraph.java`, `analysis/ReflectionScanner.java`, `analysis/ReflectiveDispatchResolver.java` | `Round2HardeningTest` — "the application class was renamed", "no protected class keeps the original application name" |
| P2 | The `main` class was never renamed (it was the entry point). | The main class is renamed like every other class. `IPackager.findMainClass(PassContext)` resolves the configured `entryPoints` → the input JAR's `Main-Class` → a scan for `public static void main`, each mapped through `PassContext.resolveClassName`. | `module/IPackager.java`, `core/PassContext.java` | `RuntimeNameNeutralizationTest`, `Round2HardeningTest` |
| P3 | The payload key was derived from material that is all inside the artifact (`mix(seed, owner)` + two baked salt halves). | The archive key is derived by `AegisClassLoader.derive` through a 512-round iterated SHA-256 KDF over `domain ‖ seed ‖ owner ‖ saltA ‖ saltB ‖ secret`; the secret is the out-of-band deployment secret. The derivation fails closed when the secret is missing. | `rt/AegisClassLoader.java`, `rt/CipherKit.java` | `PayloadSecretBindingTest` (19 checks), `Round2HardeningTest` |
| P4 | The boot record was a single-byte XOR whose key came from the protection seed; brute-forcing 256 candidates recovered the seed. | The boot record is an authenticated AES-GCM ciphertext (`CipherKit.sealBootRecord` / `openBootRecord`) whose key is `SHA-256(domain ‖ secret ‖ seedBytes)`. | `rt/CipherKit.java`, `rt/AegisBootstrap.java`, `ingest/JarWriter.java` | `challenge/round2/analysis-tools/replay_attack.py` — "step1 legacy_xor_boot_candidates=… seeds_recovered=0" |
| P5 | The invokedynamic call-site selector was a keyed stream cipher over a seed that lived in the artifact. | `CipherKit.aegisj$protectSelector` / `unprotectSelector` mix the deployment secret into every counter block (`withSecret(SELECTOR_SECRET_DOMAIN, …)`). | `rt/CipherKit.java` | `JnicInspiredHardeningTest`, `PayloadSecretBindingTest` |
| P6 | The stateful decoder chain was reproducible from the artifact. | `CipherKit.statefulDigest` mixes the deployment secret (`withSecret(STATEFUL_SECRET_DOMAIN, …)`). | `rt/CipherKit.java`, `rt/StatefulDecoder.java` | `PayloadSecretBindingTest` |
| P7 | The string-fragment codec embedded its key as the literal `60028` in the generated helper class. | The key is now derived at run time (`CipherKit.fragKey()`), from the protection seed **and** the deployment secret. | `rt/CipherKit.java`, `module/CConstantEncryptor.java` | `PayloadSecretBindingTest`, `Round2HardeningTest` |
| P8 | A malformed generic `Signature` attribute was planted on real application classes — a fingerprint and a decompiler landmine. | Malformed signatures now live only on dedicated decoy classes (`com/aegisj/decoy/SigTrapN`, at most 8 per build); `BytecodeVerifier` sanitises the rest and `JarWriter`'s structure `Remapper` overrides `mapSignature(String, boolean)` to keep malformed signatures unchanged. | `module/DecompilerTrapPass.java`, `verify/BytecodeVerifier.java`, `ingest/JarWriter.java` | `DecompilerTrapPassTest` (31 checks), `Round2HardeningTest` — "no application class carries a malformed generic signature" |
| P9 | The MBA identity was the textbook `(a ^ b) - ((a & b) * -2)`, recognisable over a hundred thousand times in one artifact. | The correction coefficient rotates per call site: `MbaEmitter.emitXorAndMultiply` emits `a+b == (a^b) - k*(a&b) + (k+2)*(a&b)` with a random `k ∉ {0,-1,1,2,-2,-3}`; `ObfuscationEnhancementPass.Expr.expand` uses the matching `a+b == (a - (~b - (-k))) - (1-k)`. | `module/MbaEmitter.java`, `module/ObfuscationEnhancementPass.java` | `Round2HardeningTest` — "the textbook MBA identity is gone", `MbaEmitterTest` (19 checks) |
| P10 | Protector-generated synthetic methods were `public`, so the protected class exposed 18 public methods where the source exposed 5. | Every protector-generated synthetic member is package-private: the virtualizer's `aegisjVmSeq` probe, the stateful decoder's `aegisjDecodeSeq`, the decompiler-trap helpers, the method-extraction carrier operators and the relocated carrier methods. | `module/FVirtualizer.java`, `module/MethodExtractionPass.java`, `module/DecompilerTrapPass.java`, `module/StatefulDecoderPass.java`, `module/GIntegrityInjector.java`, `util/BytecodeNoise.java` | `Round2HardeningTest` — "no application class exposes a public synthetic method"; `StatefulDecoderTest` — "injected decoder method is not part of the public API" |
| P11 | The original package (`vlt`) survived in the artifact. | Every application package is moved to a neutral, seed-derived package (`x<base36>/`), one-to-one with the original. Package flattening (which would collapse the program into the default package) is explicitly pinned **off** in the FORTRESS profile, so `config/fortress.yaml` and `Config.applyProfile(FORTRESS)` cannot disagree about it. | `module/ARenamer.java`, `core/Config.java`, `config/fortress.yaml` | `Round2HardeningTest` — "the renamed class lives in a neutral package"; `ProfileYamlParityTest` — "the FORTRESS profile does not flatten the package hierarchy" |
| P12 | The payload resource names disclosed the class they carried (`aegisj-payload/sample/Other.class`). | Payload, multi-release and hidden-resource names are content-addressed: `CipherKit.neutralPayloadId(domain, value)` (truncated SHA-256, 40 hex) → `aegisj-payload/<2hex>/<38hex>.class`. | `rt/CipherKit.java`, `rt/AegisClassLoader.java`, `rt/AegisHiddenLoader.java`, `module/IPackager.java` | `Round2HardeningTest` — "no payload resource names an application class" |
| P13 | The build seed was published verbatim in the generated marker/index resources, so it could be inverted out of any `mix()` output. | The markers now carry `RandomSource.buildTag(seed, domain)` — a truncated SHA-256, which is not invertible. `AegisRuntime.BUILD_SEED` remains a documented **public, non-secret** compatibility value; the secret is the *protection* seed, which never appears in the artifact. | `core/RandomSource.java`, `module/ObfuscationEnhancementPass.java`, `module/UncommonObfuscationPass.java`, `module/GIntegrityInjector.java`, `module/CConstantEncryptor.java` | `Round2HardeningTest` — "no generated marker resource publishes the seed", "the protection seed does not appear in the artifact" |
| P14 | The application `long` constants (`EXPIRY`, `DAY`, `WINDOW_DAYS`) were recoverable: `mix(seed, owner)` was fully reproducible from the artifact. | `CipherKit.encryptInt/decryptInt/encryptLong/decryptLong` now derive their key through `secretBoundSeed(seed, INT_SECRET_DOMAIN / LONG_SECRET_DOMAIN)`, which mixes the deployment secret and fails closed (noise, never plaintext) when the secret is absent. | `rt/CipherKit.java` | `PayloadSecretBindingTest`, `Round2HardeningTest` |
| P15 | The virtualized method's 32-bit program key was stored **in the clear** at program bytes 4–7. It is the XOR mask of the opcodes and of the operands, so reading it decoded the whole program body. | The program key is now stored masked: `CipherKit.vmKeyMask()` derives a 32-bit mask from the deployment secret alone (never zero, never the poison value), the builder stores `key ^ mask` and `AegisVM.run` recovers `key = stored ^ mask`. Without the secret the program decodes to noise and the method returns the poison value. | `rt/CipherKit.java`, `rt/AegisVM.java` | `Round2HardeningTest` — "the virtualized program key is not stored in the clear", "the virtualized method fails closed without the deployment secret" |
| P16 | The polymorphic site envelope MAC was recomputable from the artifact. | `PolymorphicDecoder.siteMac` mixes the deployment secret. | `rt/PolymorphicDecoder.java`, `rt/CipherKit.java` | `JnicInspiredHardeningTest`, `SiteRegistrationDefenseTest` |
| P17 | The invokedynamic selector / site names formed a roadmap (`owner::method`). | The selector is encrypted into a Base64URL indy name with the `$s$` marker; the site envelope carries the owner separately. | `rt/CipherKit.java`, `rt/PolymorphicDecoder.java`, `module/DReflectionRewriter.java` | `JnicInspiredHardeningTest` |
| P18 | The load-bearing protection sites were not load-bearing: an analyst could delete them. | Synthetic indy targets call `AegisIntegrity.aegisj$noteSite(ownerId, methodId, siteId)`; the owning method calls `aegisj$verifySite(…)` after its indy, and an aggregate `aegisj$verifySites(…)` covers the class. | `rt/AegisIntegrity.java`, `module/DReflectionRewriter.java` | `SiteRegistrationDefenseTest` (12 checks) |
| P19 | A ghost `InnerClasses` entry (a null outer class) poisoned the class-file model. | `StructureLayoutPass` rejects ghost entries; records keep both `inner_name` and the `outer_class` link, because `Class.getSimpleName()` on HotSpot reads the link. | `module/StructureLayoutPass.java` | `StructureLayoutPassTest` (20 checks) |
| P20 | The shroud-style transforms corrupted the stack: `CheckcastNarrowingTransforms`, `GhostLocalTransforms` and `WideInstructionTransforms` were inserted **before** the ALOAD/ISTORE anchor. | The insertion point is **after** the anchor, as upstream does. | `module/DecompilerTrapPass.java` | `DecompilerTrapPassTest`, `BytecodeVerificationRegressionTest` |
| P21 | The `FinallyDepthBomb` transform produced partially overlapping exception ranges, which ASM cannot compute frames for. | Only strictly nested ranges are emitted; constructors are skipped. | `module/DecompilerTrapPass.java` | `DecompilerTrapPassTest` |
| P22 | The FORTRESS artifact was self-contained: every key was recomputable from the artifact alone. | `packager.payloadSecret` (default `false`, **always `true` in FORTRESS**) binds every derivation to an out-of-band deployment secret (`-Daegisj.key=…`, `AEGISJ_KEY` as fallback, the property wins). The build fails closed when the binding is on and no secret is available, and the artifact refuses to start without it. `CipherKit.requireDeploymentSecret()` turns the missing secret into an actionable message instead of a confusing `ClassNotFoundException`. | `core/Config.java`, `AegisJ.java`, `rt/CipherKit.java`, `rt/AegisBootstrap.java` | `PayloadSecretBindingTest`, `Round2HardeningTest` — "the build refuses to publish an artifact nobody can decrypt" |
| P23 | The replay probe modelled the old derivations, so it could not demonstrate the fix. | `challenge/round2/analysis-tools/replay_attack.py` now models `CipherKit.mix`, `bindEnvironment`, both salt halves, the 512-round KDF, the deployment-secret mixing, the secret-derived boot record and the AES-GCM boot record; step 1 brute-forces the legacy 256-key XOR, step 1b opens the authenticated boot record, step 2 decrypts the payload with and without the secret. | `challenge/round2/analysis-tools/replay_attack.py` | `python challenge\round2\analysis-tools\replay_attack.py <artifact> --seed 0x0D2D2BEEF1A5A5A5A5 --secret <secret>` |
| P24 | The `AshenDepths.jar` test input ships its own sources (`src/ashen/*.java`, 38 files) next to the classes. The protected JAR copied them verbatim, so it carried the complete readable program while the class files hid it. | `packager.stripSourceResources` (default **on**) removes every resource whose extension is a JVM source language (`.java`, `.kt`, `.kts`, `.scala`, `.groovy`, `.gvy`, `.gradle`) before the artifact is assembled. The flag is real: it can be switched off for an application that ships a source file as data. | `core/Config.java`, `ingest/JarWriter.java`, `config/*.yaml` | `Round2HardeningTest` — "the protected artifact ships no source-code resource", "the source strip can be switched off"; the AshenDepths run shows 0 source entries in the protected JAR |
| P25 | `config/fortress.yaml` claimed "Values match `Config.applyProfile()` for FORTRESS" but did not: it set `renamer.flattenPackages: true` and omitted 17 profile-governed flags. The contradiction was invisible in the built-in profile and fully effective when the YAML file was used. | The YAML now mirrors the profile flag for flag, the profile pins `renamer.flattenPackages = false`, and `ProfileYamlParityTest` compares every profile-governed flag between the file and `Config.applyProfile()` in both directions. | `config/fortress.yaml`, `core/Config.java`, `test/ProfileYamlParityTest.java` | `ProfileYamlParityTest` |
| P26 | **Regression introduced by P2.** The renamer obfuscates the entry point like every other class, but only the *packaged* path rewrote the manifest: `IPackager` replaces `Main-Class` with its own bootstrap and resolves the real entry point through `PassContext.resolveClassName`. The *unpackaged* path wrote the workspace manifest verbatim, so the protected JAR kept naming a class that no longer existed — `java -jar protected.jar` failed with `Could not find or load main class sample.Rich`. | `ARenamer` now rewrites the manifest's class-name attributes (`Main-Class`, `Launcher-Agent-Class`) through the renamer's class map when the workspace is rebuilt. A renamed class can never collide with an original name (the name generator reserves every original name), so the later `resolveClassName` call on the already-mapped value is a no-op and the packaged path keeps working. | `module/ARenamer.java` | `Round2HardeningTest` — "the unpackaged artifact does not declare the original main class", "the unpackaged artifact's Main-Class names a class it ships"; `StructureLayoutPassTest` — "the layout artifact runs"; `DecompilerTrapPassTest` — "the plain artifact exits with 0" |
| P27 | **P10 was incomplete.** Two protector-generated members were still planted on real application classes with `ACC_PUBLIC`: the SSVM null-caller factory (`GIntegrityInjector.addNullCallerFactory` → `public static create(JJLjava/lang/Object;)J`) and the decoy control-flow mirror (`ObfuscationEnhancementPass.addMirrors`, which copied the original method's access flags, so the mirror of a public method was public). Both grew the public method count of the application class — exactly the fingerprint the round-2 auditor counted. | The null-caller factory is planted package-private (nothing calls it: it is a shape decoy). The mirror drops `ACC_PUBLIC`/`ACC_PROTECTED`, so the mirror of a public method is package-private and the mirror of a private method stays private. The regression now reports *which* member grew the surface, with the access flags. | `module/GIntegrityInjector.java`, `module/ObfuscationEnhancementPass.java`, `test/Round2HardeningTest.java` | `Round2HardeningTest` — "no application class exposes a public synthetic method", "no application class grew its public method count" |
| P28 | The string-fragment codec derived its key at run time from `CipherKit.fragKey()` (→ `AegisRuntime.seed()`), but `ObfuscationEnhancementPass` never ensured the runtime classes were in the workspace. A standalone run therefore encrypted the fragments with the configured protection seed and decrypted them with the *runtime's* seed — a mismatch that produced noise of the right length instead of the plaintext. The full pipeline only worked because an earlier pass happened to inject the runtime first. | The pass calls `Injector.ensureRuntime(workspace, seed, cryptographicSeed, hideBuildSeed)` before it encrypts anything, exactly like `CConstantEncryptor`, `DReflectionRewriter`, `DecompilerTrapPass` and `GIntegrityInjector` do. The test harness additionally loads the artifact's own `com/aegisj/rt/**` child-first, because a parent-first loader would silently resolve the *tool's* copy of the runtime (whose seed is zero) instead of the artifact's patched copy. | `module/ObfuscationEnhancementPass.java`, `test/ObfuscationEnhancementTest.java` | `ObfuscationEnhancementTest` (79 checks) — "longString() equivalent after fragment splitting" |
| P29 | **Nest members were renamed into a package their host never entered.** `ARenamer.computeClassMap` froze every class that the analyzer had resolved *by name*, and a frozen class keeps its full internal name — package included. The host class, however, was moved to the neutral package `x<base36>/`, so the nested class ended up in the original package while its `NestHost` attribute pointed across packages. That is illegal under JVMS §5.4.5 and the JVM rejected the class with a `ClassFormatError` (nest host and nest members must be in the same package). | The frozen set is computed first, its packages are collected (`packagesOf`), and the package map is built so that a pinned package maps to **itself**. The per-class prefix selection honours the pinned packages first, then `flattenPackages`, then the neutral map. | `module/ARenamer.java` | `AnalysisBackendTest` — 18 checks, 0 failures (the nest-member `ClassFormatError` is gone) |
| P30 | **Interface fields were injected with illegal access flags.** JVMS §4.5 requires a field declared by an interface to be `public static final`. Four passes injected `private static` fields into interfaces (`CConstantEncryptor.addCondyMarker`, `ObfuscationEnhancementPass.createStateField`, `EControlFlowEngine.seededField`/field helper, `AiHardeningPass.identityField`), which makes the whole class fail to load with "interface field must be static, public and final". | One helper, `Injector.staticFieldAccess(ClassNode, int)`, derives the legal flags from the owner kind: it forces `ACC_PUBLIC|ACC_STATIC|ACC_FINAL` on an interface and always adds `ACC_STATIC`. Every field-injecting pass now goes through it. | `util/Injector.java`, `module/CConstantEncryptor.java`, `module/ObfuscationEnhancementPass.java`, `module/EControlFlowEngine.java`, `module/AiHardeningPass.java` | `AnalysisBackendTest` — 18 checks, 0 failures (the OpenJ9 `JVMCFRE009` error is gone) |
| P31 | **The aggregate site check compared counts for equality, so it rejected the untouched artifact of every flattened build.** `aegisj$verifySites(ownerId, methodId, expected)` compared `actual == expected`, but the expected count was computed from the method's straight-line prefix at accounting time. A later control-flow pass (the new-tool emitters' `LOOKUPSWITCH` dispatchers) merged the method's blocks, so by the time the aggregate ran, *more* sites had already executed than the build had counted: `expected=1 actual=4` in `sample/Sample#checkLicense`. | The aggregate is now a **lower bound**: `actual >= expected`. The sites it counts provably ran before it (it sits behind the straight-line prefix), so a *missing* site is tampering, while an extra site — one that the flattening moved into the same path — is not. | `rt/AegisIntegrity.java`, `module/DReflectionRewriter.java`, `test/SiteRegistrationDefenseTest.java` | `SiteRegistrationDefenseTest` — 15 checks, 0 failures, including "the aggregate accepts a superset of the expected sites" and "the aggregate rejects a missing site"; `AiResistanceTest` — "unhardened runtime execution" |
| P32 | **The AI-style analyzer's clean-room cipher was stale.** `PatternRecovery.derivedKey` used the old `\|aegisj-v1` domain, while the current `CipherKit.key()` selects `\|algo-runtime\|aegisj-v1` (when `constants.runtimeAlgorithmStrings` is on) or `\|algo-folded\|aegisj-v1`. The simulator therefore decrypted every string to noise and reported "nothing recovered" — for the *unhardened* build as well, which made the whole resistance metric meaningless. | The analyzer derives the key under **both** domains and keeps the first acceptable candidate, exactly as an analyst does after reading the domain selector out of the injected `CipherKit`. The caller-checked decryptors (`sc`/`ic`/`jc`) now also reproduce the runtime's key owner `owner + "#caller:" + expectedCaller`. | `aisim/PatternRecovery.java` | `AiResistanceTest` — "clean-room: explicit independent protection seed recovers the plaintext", "clean-room: BUILD_SEED alone cannot recover an independent protection seed" |
| P33 | **The analyzer could not see the constants of a flattened method.** `collectLiteralArgs` walks back at most 32 instructions from the decryptor call. In a flattened method the token and the owner live in a different basic block, the call itself reads its arguments from locals, and the block that is reached first holds the guard bait (`"aegisj-caller"`, the `sample.Sample/0xc0ffee` class-name decoy). The proximity scan therefore collected the bait instead of the constants, and the analyzer reported `constantsRecovered=0` for an artifact that a scripted analyst breaks in one pass. | A **shape based** scan recognises the constants wherever the control-flow pass moved them: the token is the string literal that decodes from Base64URL to a blob carrying the cipher magic `41 4A 01`; the owner is the string literal that has the shape of an internal class name (slash-separated Java identifiers, no dot, no semicolon, no hash). The two are adjacent in the constant pool, in the order (token, owner). The numeric ciphers get the same treatment through the (ciphertext, owner) adjacency. | `aisim/PatternRecovery.java`, `aisim/AiStyleAnalyzer.java` | `AiResistanceTest` — 24 checks, 0 failures. Unhardened build: `constantsRecovered=4`, `easyDecryptorShapes=1`, `readability=76.67`, `attackVerdict=SUCCEEDED`. Hardened build: `constantsRecovered=0`, `easyDecryptorShapes=0`, `readability=29.09`, `attackVerdict=FAILED` |

### 6.1 Round-3 correctness pass against a real third-party application (2026-11-27)

The round-2 hardening was then used on a *real* application that was never written for the
protector: `AshenDepths.jar` (219 513 bytes, 85 entries — 47 classes plus 38 shipped `.java`
sources). The original passes its own self-test:

```text
java -jar AshenDepths.jar --selftest 6000
-----------------------------
SELF-TEST PASSED
total time 3170ms          (exit 0)
```

The pass below was driven by that application: every entry is a defect the protector produced on
a program it did not control, and every entry is proved against the **artifact**, not against the
source.

| # | The defect the real application exposed | Fix | Files | Proof |
|---|---|---|---|---|
| P34 | **Duplicating a static write corrupted the operand stack.** `CConstantEncryptor.duplicateStaticWrites` cloned the *producer* of a `PUTSTATIC` so the field would be written twice. For `NEWARRAY` and `MULTIANEWARRAY` — both `IntInsnNode`s, like `BIPUSH` — the clone lost the element count the instruction *consumes*, so the stack underflowed and ASM aborted with `NegativeArraySizeException: -1` inside `Frame.merge`. The pass therefore only worked for fields whose producer was a `LDC`. | The producer is no longer cloned. The pass works on the **stack level**: it inserts `DUP` (or `DUP2` for a category-2 type, derived from `Type.getType(put.desc).getSize()`) immediately before the `PUTSTATIC` and a second `PUTSTATIC` immediately after it. The writes are collected into a list first, so the inserted write is not re-processed. The duplication now works for **every** static-final field, arrays included, with identical semantics. | `module/CConstantEncryptor.java`, `test/StaticWriteDuplicationTest.java` | `StaticWriteDuplicationTest` — 6 checks, 0 failures; the fixture allocates `new boolean[3]`-style arrays in a static initialiser |
| P35 | **P30 was incomplete.** Five more field injections in `DecompilerTrapPass` (`applyStringPool`, `applyAhegao`, `applyMemberPoison`, `trapField`, `addFieldDescriptorCollision`) and one in `HBaitDecoyGenerator.addStringField` still hard-coded their access flags, so an interface could still receive a `private static` field and fail to load. | Every field injection goes through `Injector.staticFieldAccess`. A source-wide scan (`grep staticFieldAccess src/main/java/com/aegisj/module`) shows eleven call sites in eight passes and no remaining hard-coded field flags. | `module/DecompilerTrapPass.java`, `module/HBaitDecoyGenerator.java`, `util/Injector.java` | `AnalysisBackendTest` — 18 checks, 0 failures (the OpenJ9 `JVMCFRE009` error is gone) |
| P36 | **A YAML override of a profile-pinned flag is silently reverted.** `Config.load` parses the YAML, applies it, and *then* calls `Config.applyProfile(profile)`, which re-pins a specific set of fields (`constants.tier`, `constants.keyFromEnvironment`, `reflection.twoHopIndy`, six `controlFlow` flags, `virtualizer.enabled`, `packager.enabled/payloadSecret`, `renamer.reorderMembers/junkAttributes/flattenPackages`, the `decompilerTraps.*` and `extraction.*` groups, `bait.lureCount`, `integrity.responsePolicy`). A bisect that flips one of those flags in the YAML therefore measures the *profile*, not the flag — and reports a false negative. | The semantics are now **documented and enforced by the tooling**: the profile wins, and the bisect harness overrides the field *after* `applyProfile` has run. `Temp/AshenProbe.java` (the in-process probe) reads `cfg:<field>=<value>` directives and applies them after the profile, so a flag sweep really switches the flag off. The probe also takes the directives from a **file**, because PowerShell's command-line parser eats the `;` separator of `-Cfg "a;b;c"`. | `core/Config.java`, `Temp/AshenProbe.java`, `scripts/ashen-probe.ps1` | The 19-case sweep (`alloff` + 17 single-flag cases + `only-flattenpair`) — every case is a *different* artifact and every case runs the real application to completion |
| P37 | **`EControlFlowEngine.stackEffect` under-counted the array allocations.** `NEWARRAY` and `ANEWARRAY` pop one element count and push one array reference, so their net effect is **0**, but the helper returned **-1**. The control-flow pass therefore believed the stack was one value *lower* than it really was, and the rewrites it produced could read a value that was never pushed. | `stackEffect` returns `0` for both opcodes. | `module/EControlFlowEngine.java` | `BytecodeVerificationRegressionTest`, `NewToolPatchTest`, and the 19-case AshenDepths sweep (the rewritten control flow is executed by the real game) |
| P38 | **The renamer renamed methods that implement an externally declared contract.** `ashen/Sound.java` passes `Sound::drainLoop` to a `Thread`; the thread then calls `Runnable.run()` on the generated lambda. The renamer had renamed `ashen/SelfTest.java#run` — an *unrelated* method with the same simple name — and the global name map rewrote the interface method's name too. The result was `java.lang.AbstractMethodError: java/lang/Runnable.run()V` **at thread start**, long after the build had "succeeded". | A new resolver, `analysis/ExternalContracts`, walks the supertypes of every class that are declared **outside** the JAR. JDK types are resolved reflectively; a third-party type that cannot be loaded is treated as *opaque*, which keeps every virtual method's name — the safe direction. A declaration is a contract when its name **and** its parameter descriptors match (the return type is ignored, so a covariant override still counts). The method plan consults it before it renames anything. | `analysis/ExternalContracts.java`, `module/ARenamer.java`, `test/ExternalContractRenameTest.java` | `ExternalContractRenameTest` — 5 checks, 0 failures (a `Runnable` and a `Comparator` fixture) |
| P39 | **With `renamer.overloads=false`, an override chain diverged.** Every declaration received its own generated name, so an implementation of an in-JAR interface method no longer implemented it. The interface's abstract method was not even part of the chain: `overridesSomething` excluded `ACC_ABSTRACT` and `ACC_NATIVE`, so an interface's abstract method was never unioned with its implementation in the override graph. | `ARenamer.overrideGroups` builds the override graph with a union-find over the in-JAR chains. A declaration joins the chain when it overrides a supertype declaration; only `ACC_PRIVATE` and `ACC_STATIC` are excluded (an *abstract* or *native* declaration overrides a supertype declaration just as a concrete one does). Package-private declarations only override within their own package. All declarations of one group share one generated name. | `module/ARenamer.java` | `LambdaContractRenameTest` — 8 checks, 0 failures; the AshenDepths artifact starts its audio thread and its `Integer::sum` merge function without an `AbstractMethodError` |
| P40 | **The FORTRESS artifact hung on a real application.** The control-flow pass injects an opaque-predicate literal (`"aegisj$opaque$"+16hex`) and the anti-LLM pass an identity-field literal (`"aegisj$ai$field$"+16hex`) into *every* method. The string-splitting pass then split those long literals into `FragCodec.dec` calls. `FragCodec.dec` asked `CipherKit.fragKey()` for the key, and every single call re-derived it: `sha256()` → `MessageDigest.getInstance("SHA-256")` → a new digest per call. A game whose inner loop ran 30 000 turns never finished. The bisect was decisive: `alloff` was OK, and exactly the three flags that put a long literal into every method (`opaquePredicates`, `exceptionObfuscation`, `antiLlmPatterns`) hung; the other fifteen were OK. | Two changes. (a) **Memoisation**: `CipherKit.payloadSecret()`, `fragKey(seed)`, `key(seed, owner, tier)`, `vmKeyMask()` and `bindEnvironment(seed)` are derived once and cached (bounded at 4096 entries); `clearCaches()` drops them again. (b) **Protector literals are never split**: `ObfuscationEnhancementPass.skipString` skips every literal that starts with `aegisj$` or `aj$e$`, because those are the protector's own guard constants — rewriting them would also break the identity predicates that compare two of them for reference equality. | `rt/CipherKit.java`, `module/ObfuscationEnhancementPass.java`, `module/EControlFlowEngine.java`, `module/AiHardeningPass.java` | The 19-case sweep is fully green (`alloff` + 17 single-flag cases + `only-flattenpair`); every case runs the real game to `SELF-TEST PASSED` |
| P41 | **The renamer rewrote the `invokedynamic` call-site name.** For a lambda or a method reference the call-site name **is** the name of the functional interface's single abstract method, and `LambdaMetafactory` uses it to generate the implementing class. The renamer rewrote it with its *global* name map, so any unrelated method in the JAR with the same simple name decided the new spelling. In the real application `ashen/Perks.java#apply`, `ashen/StatusEffect.java#apply` and `ashen/SelfTest.java#run` collided with `BiFunction.apply` and `Runnable.run`, and the artifact died with `AbstractMethodError: Receiver class ...$$Lambda/0x… does not define or inherit an implementation of the resolved method 'abstract void run()' of interface java.lang.Runnable`. | `AegisRemapper.mapInvokeDynamicMethodName` now **always returns the name unchanged**. The same name is also the recipe of a string-concatenation call site and the accessor name of a record's `ObjectMethods` bootstrap, so it is never a free label. On top of that, `ARenamer.functionalInterfaceSams` finds the single abstract method of every functional interface **inside** the JAR and freezes it (and its whole override group), so the interface and its implementations keep a consistent name. The methods of `java.lang.Object` never count as a SAM. | `module/ARenamer.java`, `test/LambdaContractRenameTest.java` | `LambdaContractRenameTest` — 8 checks, 0 failures: an internal functional interface keeps its SAM name, and a lambda, a method reference, `BiFunction.apply`, `IntUnaryOperator.applyAsInt` and `Runnable.run` all work in the protected artifact |
| P43 | **A package-private `static` method was injected into an interface.** JVMS §4.4.3 forbids it, and the JVM rejects the whole class before a single instruction of it runs: `java.lang.ClassFormatError: invalid modifiers for the interface method`. The null-caller factory (`GIntegrityInjector`) and the virtualizer's `aegisjVmSeq` probe (`FVirtualizer`) both used the package-private spelling that is correct on an ordinary class. | One helper, `Injector.methodAccess(ClassNode, int)`, derives the legal flags from the owner kind: on an interface it drops `final`, `synchronized`, `native` and `protected`, makes a static method `public` (or keeps it `private`) and an instance method `public`. The null-caller factory now skips interfaces entirely (it is an unused shape decoy), and the virtualizer's probe becomes `public static` there. | `util/Injector.java`, `module/GIntegrityInjector.java`, `module/FVirtualizer.java`, `test/LambdaContractRenameTest.java` | `LambdaContractRenameTest` — the interface of the fixture loads and runs; the `ClassFormatError` is gone |
| P44 | **The bisect harness reported a crash as a success.** `scripts/ashen-probe.ps1` accepted the *intermediate* line `all 15 floors generate` as proof that the artifact worked. The real application prints that line about two lines before it fails, so every case looked green while the artifact actually died with an `AbstractMethodError`. The harness also used `Start-Process -PassThru`, whose `ExitCode` is **never** populated in this PowerShell (verified: it stays empty even for `java -version`), so the exit code could not be checked at all. | The probe now requires **both** an exit code of `0` **and** the final `SELF-TEST PASSED` marker, and it launches the artifact through a `System.Diagnostics.Process` (which does report `ExitCode`), draining stdout and stderr asynchronously so a full pipe cannot deadlock. | `scripts/ashen-probe.ps1`, `scripts/ashen-fortress-build.ps1` | The 19-case sweep: the three cases that used to look green and actually crashed now report `FAILED` with the real stack trace, and a green case reports `OK (self-test passed, exit 0)` |
| P45 | **A protected hot loop was about 100× slower than the original.** Every read of an encrypted constant went through `CipherKit.decryptString` → `key(...)` → a fresh `AES/GCM/NoPadding` cipher (`Cipher.getInstance` does a provider lookup and allocates a cipher object) → a fresh SHA-256. A one-million-iteration loop over a single string literal took **894 ms** unprotected and **38 895 ms** protected on OpenJ9 (124 ms vs. 14 644 ms on HotSpot). A JFR profile of the protected run showed the hot frames in `sun.security.provider.SHA2.implCompress0` and `Cipher.getInstance`. | The plaintext of a ciphertext is a pure function of the ciphertext and of the key material, so it is memoised: `CipherKit.STRING_CACHE` (a `ConcurrentHashMap`) is keyed by `seed + "|" + owner + "|" + tier + "|" + token`, and the original body moved into `decryptStringUncached`. The cache is bounded (4096 entries) and dropped by `clearCaches()`. The key derivation itself was already memoised by P40. | `rt/CipherKit.java`, `test/RuntimePerformanceTest.java` | `RuntimePerformanceTest` — 2 checks, 0 failures: the protected artifact now stays inside the budget `max(30 000 ms, baseline × 20)` |
| P46 | **The "dead" exception regions were not dead.** The exception-obfuscation transforms stage an exception, compare two equal constants and skip the `ATHROW` — but the exception was **constructed first**, and constructing a `Throwable` captures a stack trace. The transform was applied to *every* method of *every* class, so a hot method paid three stack-trace captures per call. The real application never finished: a thread dump of the hung artifact showed the main thread at 99 % CPU inside `java.lang.Throwable.fillInStackTrace` → `IllegalStateException.<init>`, called from the game's own inner loop (`cpu=32828ms elapsed=33.21s`). The FORTRESS build itself hung, because its verifier runs the candidate artifact's self-test. | The always-true predicate is now evaluated **before** the exception is constructed, in all three emitters: `ObfuscationEnhancementPass.emitExceptionFlow` (three chained regions), `UncommonObfuscationPass.deadRegion` (two regions) and `EControlFlowEngine.addVerifierHostileEdge` (the never-taken edge that carries a `Throwable` into the fake handler). The exception and the `ATHROW` stay inside the protected range — that is the trap — but the branch that skips them is always taken, so nothing is allocated and no stack trace is captured on the executed path. The regions must stay *reachable*: ASM's `COMPUTE_FRAMES` deletes the exception table of an unreachable block (verified with a standalone probe: a try/catch behind an unconditional jump came out with `tcb=0`), so "jump over the dead code" was not an option. | `module/ObfuscationEnhancementPass.java`, `module/UncommonObfuscationPass.java`, `module/EControlFlowEngine.java` | The 19-case sweep: the three cases that hung before (`only-exceptionObfuscation`, `only-uncommonObfuscation`, `only-verifierHostile`) now finish and report `OK (self-test passed, exit 0)`; the full FORTRESS build of `AshenDepths.jar` completes and its self-test prints `SELF-TEST PASSED` |

### 6.5 Port round - ABI correctness, fingerprints, key dispatch and keyed CFF (P49-P60)

The first phase of `docs/PORT_ROUND.md`. Each item closes a contract that the *later*
phases (key dispatch, keyed control flow, parameter packing, native translation) would
otherwise break, and each one is proved on a shipped artifact, not on the analysis.

| id | problem | fix | files | proof |
|---|---|---|---|---|
| P49 | **A method resolved by name through reflection was renamed.** `ReflectionScanner` recorded `Class#getDeclaredMethod` as a reflection *marker*, but the method-name literal was never used to veto a rename, so `getDeclaredMethod("target")` became `NoSuchMethodException` in the protected artifact. | `AbiGuards.scan` derives the contract from the same bytecode pass: for every `getMethod`/`getDeclaredMethod` call whose name argument is a string constant, the literal is pinned on the receiver class **and** on every in-JAR supertype. A receiver that cannot be resolved pins the name on `*`, i.e. on every class. `ARenamer.computeMethodPlan` consults `AbiGuards.isMethodNamePinned` before it assigns a name. | `analysis/AbiGuards.java`, `analysis/AnalysisResult.java`, `analysis/ReflectionScanner.java`, `module/ARenamer.java` | `AbiContractTest` — `getDeclaredMethod("target").invoke(null)` returns `41` from the protected artifact; an unrelated method (`shape`) stays renamable |
| P50 | **`renamer.reorderMembers` shuffled classes whose shape is observed.** FORTRESS enables member reordering, but a class that enumerates `getDeclaredFields()`/`getDeclaredMethods()` observes the order. Nothing detected it, so `getDeclaredFields()[i]` returned a different field after protection. | `AbiGuards` records `shapeSensitiveClasses` (the literal receiver of `getFields`/`getDeclaredFields`/`getMethods`/`getDeclaredMethods`/`getConstructors`/`getDeclaredConstructors`/`getClasses`/`getRecordComponents`) and `unknownShapeObservation` (a shape observation whose receiver is not a class literal, which disables reordering build-wide). `StructureLayoutPass` skips `reorderMembers` for those classes, and `MethodExtractionPass` refuses to move methods out of them (moving a method removes it from the declared shape). | `analysis/AbiGuards.java`, `analysis/AnalysisResult.java`, `module/StructureLayoutPass.java`, `module/MethodExtractionPass.java` | `AbiContractTest` — the declared field order survives two builds with **different** seeds; the two-seed control is what makes the check meaningful, because an unguarded class shuffles differently per seed |
| P51 | **Serialization was broken by both field and method renames.** Only `serialVersionUID` was reserved. The default serialised form writes every non-static, non-transient field **under its own name**, and `ObjectStreamClass` resolves `writeObject`/`readObject`/`readObjectNoData`/`writeReplace`/`readResolve` by exact name plus parameter types. Renaming either silently changes the wire format or silently disables the custom form - no error at build time, and a stream written by one build cannot be read by the other. | `ARenamer` freezes the name of every field that participates in the default form (`isDefaultSerializedField`, plus `serialPersistentFields`) and of every serialization magic method with the exact descriptor that `ObjectStreamClass` uses (`isSerializationMagicMethod`). `serialPersistentFields` is also reserved as a generated name. Both are gated by the existing `renamer.freezeSerializationSchema` flag. | `module/ARenamer.java` | `AbiContractTest` — a stream written by the **plaintext** build is read by the **protected** build: `read amount=7 label=decoded:48879`. The custom `readObject` only produces that label when both magic methods and the `label` field name survived |
| P52 | **`META-INF/services` declarations were not rewritten.** The scanner knew nothing about them, and `JarWriter` only remapped `com/aegisj/**` inside text resources. After a rename, the declaration file kept the old service name (so `ServiceLoader` never found it) and named the old provider class (so instantiation failed with `ClassNotFoundException`). | New `analysis/ServiceProviderAbi` records the service interfaces and providers from the declaration files. `ARenamer.rewriteServiceResources` rewrites both halves through the class map: the **file name** becomes `META-INF/services/<new binary name of the service>` (binary names use dots, not slashes - `ServiceLoader` looks the resource up by binary name) and every **provider line** is remapped, keeping comments and blank lines. Versioned declarations (`META-INF/versions/<n>/META-INF/services/...`) are handled by the same `indexOf` scan. `BTrimmer` never prunes a provider class. | `analysis/ServiceProviderAbi.java`, `analysis/AnalysisResult.java`, `analysis/ReflectionScanner.java`, `module/ARenamer.java`, `module/BTrimmer.java` | `AbiContractTest` — `ServiceLoader.load(Plugin.class)` in the protected artifact prints `plugins=plugin-impl;` |
| P53 | **A bridge method could drift from its target.** A synthetic `ACC_BRIDGE` method is generated for a covariant return or a generic override. With `renamer.overloads=false` the bridge and the method it forwards to are separate override groups, so they received different names and the class no longer satisfied the erased contract: `((Base) sub).value()` resolved to `Base.value` and returned `"base"`. | `ARenamer.unionBridgeFamilies` unions a bridge with its forward target inside the same union-find that already handles override chains. The target is found by scanning the bridge body for the `INVOKE*` on its own name; an inherited target is resolved to the in-JAR declaration with that signature. | `module/ARenamer.java` | `AbiContractTest` — `((BaseMain) new Sub()).value()` returns `sub` from the protected artifact (the erased descriptor only reaches `Sub` through the bridge) |
| P54 | **`ACC_VARARGS` could disagree with the descriptor.** The flag is a promise that the last parameter is an array; a descriptor-rewriting pass can break it, and `MethodExtractionPass.moveToCarrier` **already did**: it rebuilt the access flags from `ACC_STATIC | ACC_SYNTHETIC | PUBLIC|PROTECTED` and dropped `ACC_VARARGS`, so an extracted variable-arity method stopped reporting `isVarArgs()`. | New `util/VarargsMetadata` with `isConsistent`, `normalize`, `normalizeAll` and `lastParameterIsArray`. `moveToCarrier` preserves the flag. `JarWriter.write` calls `normalizeAll` on the final workspace, so the invariant holds for every artifact regardless of which pass changed a descriptor. | `util/VarargsMetadata.java`, `module/MethodExtractionPass.java`, `ingest/JarWriter.java` | `AbiContractTest` — a `private static int sum(int...)` still reports `varargs=true` and still accepts `sum(1, 2, 3, 4) == 10` after the build |
| P55 | **Method growth was capped in instructions, never in bytes.** The `Code` attribute limit is 65 535 **bytes**, but the growth guards used `MAX_INSTRUCTIONS = 6000`. One `tableswitch` with a thousand targets is one instruction and four kilobytes, so a method could pass the instruction budget and be unloadable (`ClassFormatError: Code length exceeds limit of 65535 bytes`). | New `util/CodeSizeEstimator` follows JVMS chapter 6 form by form: the one-byte `xLOAD_n`/`xSTORE_n` forms for slots 0-3, the wide forms past 255, `iinc` with a large increment, `tableswitch`/`lookupswitch` with their offset-dependent zero-to-three padding bytes, `goto_w`/`jsr_w`, `multianewarray`, `invokeinterface`/`invokedynamic`, and the `ldc`/`ldc_w`/`ldc2_w` split. The layout is iterated until the branch widths and switch paddings stabilise, which reproduces the serializer exactly. `estimate` returns the short-`ldc` form (a lower bound); `estimateUpperBound` counts every `ldc` with three bytes and every `goto`/`jsr` with five, and that is what `withinBudget`/`fitsAfter` use. The budget is enforced in `ObfuscationEnhancementPass`, `MbaEmitter`, `EControlFlowEngine`, `AiHardeningPass` and `DecompilerTrapPass` (through `eligibleForBodyEdits`). `exactCodeLengths` parses a serialized class file and returns the real `code_length`. | `util/CodeSizeEstimator.java`, `module/ObfuscationEnhancementPass.java`, `module/MbaEmitter.java`, `module/EControlFlowEngine.java`, `module/AiHardeningPass.java`, `module/DecompilerTrapPass.java` | `CodeSizeBudgetTest` — 20 checks, 0 failures: the estimate is byte-exact for every instruction form (constants, wide locals, branches, four switch paddings, a lookupswitch, objects/arrays, fields, invokedynamic, and a `goto` that becomes `goto_w`); the upper bound never understates; a 64 257-byte method is left untouched by the whole pipeline and the artifact still loads |
| P56 | **The protector's own member names were a grep-able fingerprint.** Every planted member was called `aj$e$opq$…`, `aj$cf$…`, `aj$id$…` or `aegisj$…`. A deobfuscator only has to list the declared members and sort them by prefix to find the whole protection state - which is exactly how the round-2 attack located it. `StructureLayoutPass` renames classes and resources; it never touched members, and `JarWriter`'s `mapIdentifier` only recognised the `aegisj` family. | `mapIdentifier` is now driven by one narrow predicate, `isPlantedIdentifier` (shared with `Injector.isProtectorMemberName`): a name belongs to the protector when it starts with `aj$`, or with `aegisj` followed by `$` or an upper-case letter. A bare `aegisj` token inside a crypto domain string is never touched. Because the structure remapper renames **declarations and references together**, the rename is safe; string literals that name a member go through `mapIdentifierTokens` and follow the same map. | `ingest/JarWriter.java`, `util/Injector.java` | `ArtifactFingerprintTest` — 47 classes scanned in a structure-hidden build, **0** planted names |
| P57 | **The planted members were visible to the application's own reflection.** A framework that enumerates `getDeclaredFields()`/`getDeclaredMethods()` trips over a synthetic field it does not understand, and a deobfuscator gets the protector's state handed to it. | Two halves. (a) Every planted member carries a **per-build name suffix** derived from the protection seed (`CipherKit.memberMarker`, appended by `JarWriter.mapIdentifier`), so the artifact carries no runtime annotation that names the protector and two builds share no marker. (b) `module/ReflectionMemberFilter` inserts `AegisTraps.filterFields`/`filterMethods`/`filterConstructors` behind every `Class.getDeclaredFields`/`getFields`/`getDeclaredMethods`/`getMethods`/`getDeclaredConstructors`/`getConstructors` call site in the application. The filter returns the **same array instance** when nothing is marked, so an application without injected members observes no difference; the descriptor is synthesised from the accessor's return type. A build without structure hiding keeps the raw `aj$`/`aegisj$` prefixes, which the same test recognises. | `rt/AegisTraps.java`, `rt/CipherKit.java`, `module/ReflectionMemberFilter.java`, `util/Injector.java`, `ingest/JarWriter.java` | `ArtifactFingerprintTest` — the protected `getDeclaredFields()` returns `2` fields and `2` methods, exactly like the plaintext build, and **no member carries a runtime-visible annotation** |
| P58 | **Stack introspection observed the protection.** A method that reads its own frames sees the binary name of every class on the stack and the declaring class of every frame. Renaming a class changes the first, and the extraction pass moving a method changes the second. Nothing detected either, so a protected artifact could report a different caller than the plaintext build. | New `analysis/StackIntrospection` detects `StackWalker.getInstance/getCallerClass/walk/forEach` and `Throwable`/`Thread.getStackTrace`, records the reader classes and their **direct** in-JAR callers, and the call graph treats both as roots (which freezes their names). `MethodExtractionPass` refuses to move a method out of a reader. The propagation is deliberately one hop: an unbounded one would freeze every class that ever reaches a logger. | `analysis/StackIntrospection.java`, `analysis/AnalysisResult.java`, `analysis/ReflectionScanner.java`, `analysis/CallGraph.java`, `module/MethodExtractionPass.java` | `ArtifactFingerprintTest` — `StackWalker.getCallerClass()` reports `fp.Caller` from both the plaintext and the protected build |
| P59 | **Nothing bound a call to its caller.** Every key in the artifact was derived from `(seed, owner, caller)` statically, so a decompiled call carried no evidence that the caller was the real one. | New `module/KeyDispatchPass`. Every eligible method receives one hidden `long` parameter; every call site pushes a per-site key derived from the protection seed; the callee starts with `lload key; lconst_0; lcmp; ifne ok; aconst_null; athrow`. The argument is therefore **load-bearing**: removing it removes the check. Eligibility is the safety boundary - private methods, and static methods that are neither public nor protected - and a method is skipped when it is a constructor, `main`, a lambda target, an interface/bridge/synthetic/abstract/native member, a reflectively pinned name (P49), a shape-sensitive class (P50), a serialization magic method (P51) or a `MethodHandle` target (which could be invoked with the original descriptor). `MethodParameters`, parameter annotations and the generic signature are dropped with the descriptor because they are indexed by it. | `module/KeyDispatchPass.java`, `core/Config.java`, `core/PassManager.java` | `KeyDispatchTest` — 14 checks, 0 failures: a recursive private static method, a second private method and a public method coexist; the two private descriptors carry the `long`, the public one, `main`, `<init>` and the method-handle target do not; every one of the five rewritten call sites pushes its key; the flag-off build keeps `(II)I` |
| P60 | **The control-flow engine emitted no dispatcher.** It produced opaque predicates, MBA and bogus flow, all of which a decompiler can follow linearly. There was no state machine and therefore nothing for a keyed constant (P61/P62) to read live state from. | New `module/ControlFlowFlattener` + `module/KeyedCffPass`. The body is cut into basic blocks and rebuilt as `state = token(entry); loop: switch (state) { case token(block): …; state = token(next); goto loop; }`, with a per-block random 31-bit token, a sorted `lookupswitch`, and a poison path (`aconst_null; athrow`) for an unmatched token. The guard is what makes it correct: a method is only flattened when every **ordinary** block boundary has an empty operand stack and every local slot has **one** type; a **handler** block is kept outside the dispatcher (the exception table reaches it directly and the table's labels are remapped with the code), and it only has to start with an `astore` so the throwable is consumed immediately. `jsr`/`ret` is still declined. The pass runs directly behind the renamer, because the exception-region emitters add a handler to every method. Instructions are **cloned with a label map** rather than moved between lists. | `module/ControlFlowFlattener.java`, `module/KeyedCffPass.java`, `core/Config.java`, `core/PassManager.java` | `KeyedCffTest` — 14 checks, 0 failures: a four-block `classify` **and** a `try`/`catch` method both carry a dispatcher `lookupswitch`, the artifact prints `neg=2/zero=3/pos=4/guard=14/caught=-1` exactly like the plaintext build, the exception is still caught, and the flag-off build has no dispatcher |
| P70 | **Every direct external edge stayed readable.** Only reflective calls were indirected; every `System.out.println`, `StringBuilder.append`, `HashMap.get` and `Math.max` was still a cleartext owner/name pair in the caller's constant pool, which is exactly what a decompiler prints and a call-graph tool follows. | New `module/AccessIndirectionPass`. For a public member of a class outside the archive, the field access or call is replaced by an `INVOKESTATIC` to a generated wrapper: `GETSTATIC/PUTSTATIC/GETFIELD/PUTFIELD` become a value-returning wrapper, `INVOKEVIRTUAL/INVOKESTATIC/INVOKEINTERFACE` become a wrapper with the receiver prepended. The stack shape is unchanged, so no instruction is added at the site. Wrappers are deduplicated by `(kind, owner, name, desc)` inside one carrier pool per package, and their names are opaque `m<base36>` values. Constructors, `INVOKESPECIAL`, array owners, in-JAR owners, `MethodHandle` targets, caller-sensitive platform APIs (`MethodHandles.lookup`, `System.load`, `Class.forName`, reflective access checks, `Module` mutators) and stack-introspective classes are skipped; loadable owners must declare the member public; unloadable owners are trusted only after a supertype/nestmate check, because the carrier shares the caller's package. | `module/AccessIndirectionPass.java`, `core/Config.java`, `core/PassManager.java` | `AccessIndirectionTest` — 15 checks: no direct `Map.get/put`, `Math.max`, library call or field read in the caller, a carrier holds all four shapes, the output is identical, and the flag-off build keeps every direct edge |
| P71 | **`ConstantValue` strings survived the constant encryptor.** A `static final String FOO = "…"` is not an `LDC`: javac writes it into the `ConstantValue` attribute, where one line of `javap` or a byte scan recovers it no matter what the rest of the body does. | New `module/ConstantFieldStripper`, placed immediately behind `C-constants`. It removes the attribute and re-creates the value through the same cipher and decryptor: static fields are assigned at the head of `<clinit>` (before any user initialiser can read them), instance fields immediately after the `super()`/`this()` call of every constructor. Strings, ints and longs are covered (`constants.stripFieldValuesKinds`). The annotated-field path of `C-constants` leaves an encrypted token in `ConstantValue`; the stripper decrypts it with the field key and re-encrypts with the standard owner key, so the runtime decrypts once. Interfaces, enums, records, annotation types and `serialVersionUID` are skipped. | `module/ConstantFieldStripper.java`, `core/Config.java`, `core/PassManager.java` | `ConstantFieldStripperTest` — 12 checks: no field keeps a `ConstantValue`, both plaintext strings are absent from the class bytes, `<clinit>` calls the decryptor, the output is identical, and the flag-off build keeps the attributes |
| P72 | **Protection was all-or-nothing.** A global switch either touched every class or none, so a real application could not freeze its framework/DTO packages while aggressively protecting the rest. | New `core/ProtectionPolicy`, resolved once from `protection.profiles`. Entries are package prefixes (source or internal form); each facet is resolved by the longest matching prefix, falling back to the next entry that names it and finally to the global switch, so a profile only states what it changes. The policy is consulted per class by the renamer, constant encryptor, field stripper, control-flow engine, virtualizer, decompiler traps, extraction, indirection and integrity injector; a profile that enables a facet also makes the pass run. | `core/ProtectionPolicy.java`, `core/Config.java`, `core/PassContext.java`, the nine consuming passes | `ProtectionProfileTest` — 21 checks: longest-prefix and inheritance resolution, frozen package keeps its class name and plaintext `ConstantValue`, a renamed package can still opt out of constants, re-enabled package is renamed and encrypted, output identical |
| C1 | **A caller-checked constant returned poison in every packaged artifact.** With `packager.customClassLoader=true`, `AegisClassLoader.defineClass` gives the application classes a default `ProtectionDomain` whose `CodeSource` has a **null location**. `CipherKit.trustedCallerContext` compared `location(caller).equals(location(self))`; the caller's location is `null`, so the comparison threw and the catch turned it into `false`. `strict()` is on in HARD and FORTRESS, so every `jc`/`ic`/`sc` returned its poison value: the rich fixture printed `-559038686` instead of `58`, and the effect was invisible in the non-packaged build. | The exact caller-name binding (`callerIs(expectedCaller)`) is now evaluated **first** and is authoritative; a caller that is not the class the constant was encrypted for never reaches the rest. The `CodeSource`/loader comparison that used to follow it is removed from the decision because it can never succeed for a class defined from an in-memory buffer, and keeping it poisoned the normal packaged runtime. `CipherKit` also gained `hasNoCodeLocation`/`fromPayloadLoader` so the remaining callers of `trustedCallerContext` can express the same distinction. | `rt/AegisRuntime.java`, `rt/CipherKit.java` | `RuntimeNameNeutralizationTest` — the packaged artifact prints the expected line; a nine-variant in-process probe (legacy/hidden × caller-check/stateful/payload modes) prints the correct value in every variant |
| C2 | **The payload API was a public decryption oracle.** Round 3 decrypted all 45 payload classes with a 40-line driver that called `AegisClassLoader.decryptToken(byte[], long, String)` and `payloadResourceName(String)` directly — both were `public static` and checked nothing but the deployment secret, so no KDF re-implementation was needed. | `CipherKit.internalCaller(runtimePackage)` walks the stack, skips the gate's own frames (`CipherKit`, `internalCaller`, `requireInternalCaller`, `decryptToken`, `payloadResourceName`) and the platform frames, and accepts only a caller in the runtime package or the build tool (`com.aegisj.*`). `AegisClassLoader.requireInternalCaller()` guards both `decryptToken` overloads and `payloadResourceName`. The package is resolved at run time, so the gate keeps working after structure hiding renames everything. | `rt/CipherKit.java`, `rt/AegisClassLoader.java` | `LoaderApiGateTest` — 4 checks: the build tool still resolves a payload name, a `foreign.Caller` is rejected with `IllegalStateException("reserved")` |
| C3 | **The string-concat recipe stayed in the constant pool.** javac compiles `"a" + b + c` to an `invokedynamic` whose bootstrap argument is the plaintext recipe `"a\u0001\u0001"`. Round 3 read `"orchid-lantern-4711|\u0001|\u0001|\u0001"` straight out of the pool and recovered the licence-checksum format, even though the surrounding method was flattened and the strings were encrypted. | New `module/ConcatLowering`, called at the start of `CConstantEncryptor.apply`. Every `StringConcatFactory.makeConcatWithConstants` site is rewritten to a `StringBuilder` chain: the call-site arguments are stored into fresh locals, the recipe's literal parts become ordinary `LDC`s (which the constant encryptor then rewrites), `\u0001` becomes an argument append and `\u0002` a bootstrap-constant append. A recipe whose placeholder counts do not match the descriptor is left untouched rather than guessed at. | `module/ConcatLowering.java`, `module/CConstantEncryptor.java` | `ConcatRecipeTest` — 6 checks: identical output, no recipe in the artifact, and the literal prefix is no longer a constant-pool entry (verified by scanning the class bytes) |
| C4 | **The injected runtime leaked the protector's source file names and line numbers.** The runtime classes are added to the workspace *after* `ARenamer`, so they never passed through `handleDebugInfo`. Their `SourceFile` attribute said `CipherKit.java` / `AegisClassLoader.java` and their line tables pointed into the tool's source; round 3 quoted `CipherKit.java:295` and `AegisClassLoader.java:155` in its log and used the intact names as a class map. | `Injector.stripDebugInfo` clears `sourceFile`/`sourceDebug`, removes every `LineNumberNode` and drops the local-variable tables of each injected runtime class, at the single point where the class is loaded. | `util/Injector.java` | The round-3 rebuild no longer names `CipherKit.java`/`AegisClassLoader.java` in a stack trace; `StructureHidingTest` (26 checks) and `PayloadSecretBindingTest` (19) stay green |

### 6.6 Round 5 — referenced decoys, decompiler time-wasters, six tamper layers (2026-11-28)

The round-5 brief (`docs/HARDENING_ROUND_5.md`) asked for a material cost increase in four
directions. This section maps each delivered item to its code and its proof.

| id | item | files | proof |
|---|---|---|---|
| R5-B1 | **The decoy surface is referenced.** Every application class gets one structural (never executed) block in `<clinit>` that calls a decoy, a mirror, `Class.forName`, `ServiceLoader.load` and an `invokedynamic` site; decoys reference each other in a ring, so none is a leaf. | `module/DecoyCallGraphPass.java`, `core/Config.java` (`bait.decoyCallGraph`, `.decoyCallGraphClasses`, `.mirrorClasses`), `core/PassManager.java` | `DecoyCallGraphTest` — edges into generated classes grow at least 3x (measured on two artifacts), every decoy has an in-edge, no orphan island |
| R5-B2 | **Mirror world.** For a handful of real classes a same-simple-name class is generated in another neutral package with the same member names and descriptors and different bodies. | `DecoyCallGraphPass.buildMirror` | `DecoyCallGraphTest` — at least four mirrors share a real simple name and a member shape |
| R5-B3 | **Decoy indy sites, decoy `main`s, fake natives, synthetic accessors, fake forwarding overloads.** | `DecoyCallGraphPass` | `DecoyCallGraphTest` — counts of each shape in the artifact |
| R5-C1 | **Fourteen decompiler time-wasters** (environment predicate, `divideUnsigned`, `floorMod`, NaN compare, char/byte narrowing, duplicate-label switch, dead stores, split constants, injected loop, bogus LVT+SMAP, generic-signature noise, two-hop bootstrap, `Class.forName` chain, pool bloat). | `module/TimeWasterPass.java`, `core/Config.java` (`controlFlow.timeWasters`), `PassManager` | `TimeWasterTest` — every construct located in the emitted bytecode, flag-off control contains none, behavior identical, `CheckClassAdapter` clean |
| R5-A1 | **Independent archive byte digest.** A second digest per entry over the *final* JAR, different domain and salt from the per-class self-hash. | `module/TamperSealPass.java` (`sealJar`), `rt/AegisIntegrity.attestByteLayers`, `rt/ClassShape.altDigest` | `TamperLayerTest` — every index value recomputed and matched; a single changed byte → exit 7 |
| R5-A2 | **Structural shape index** (member signatures, real `code_length`, exception-table and `StackMapTable` counts), not a byte comparison. | `rt/ClassShape.java`, `TamperSealPass`, `AegisIntegrity.attestByteLayers` | `TamperLayerTest` — trailing bytes leave the shape unchanged while the byte digest changes; an added method changes the shape |
| R5-A3 | **Normalised manifest/resource digest** that survives re-zipping. | `rt/ClassShape.resourceDigest`, `TamperSealPass` | `TamperLayerTest` — an added manifest attribute and an edited text resource are rejected; a clean STORED re-zip passes |
| R5-A4 | **Decoder self-integrity**: the string decoder hashes its own entry once per JVM. | `rt/CipherKit.decryptStringUncached` → `AegisIntegrity.decoderSelfCheck` | `TamperLayerTest` — silent when unconfigured, memoised after the first call; the alt index covers the decoder entry |
| R5-A5 | **Loader integrity**: a payload class name that the parent loader can also resolve is a shadow copy. | `rt/AegisIntegrity.attestLoader` / `loaderStatus`, `TamperSealPass` | `TamperLayerTest` — `system`, `isolated` and `shadowed:` decisions on crafted loaders |
| R5-A6 | **Canary tripwire**: a generated method whose value the startup block compares with the build constant. | `TamperSealPass.plantCanary`, `AegisIntegrity.canary`/`canaryCheck` | `TamperLayerTest` — deleting the method fails closed with `NoSuchMethodError`; changing its body is rejected even after the byte/shape indices are *repaired* |
| R5-A7 | **Counter-driven escalation**: every 64th tick samples the deep attestation and a stalled counter fails progress. | `AegisIntegrity.tick`/`ticks`/`escalations`/`attestProgress`, `TamperSealPass` | `TamperLayerTest` — the counter advances, sampling escalates, a stalled counter fails |
| R5-D1 | **superblaubeere27/obfuscator (MIT)** — `TrashClasses` → the referenced decoy ring; `NumberObfuscationTransformer` → split constants. | `DecoyCallGraphPass.addRingEdge`, `TimeWasterPass` (split constant) | `DecoyCallGraphTest`, `TimeWasterTest` |
| R5-D2 | **skidfuscator (MIT)** — duplicate/fake member surface → synthetic overload members and same-shape mirrors. | `DecoyCallGraphPass.addForwardingOverloads`, `buildMirror` | `DecoyCallGraphTest` |
| R5-D3 | **radioegor146/native-obfuscator (GPL-3.0, ideas only)** — method-id table + `RegisterNatives` indirection → a neutral `.mid` method-id resource and a decoy bridge with `native` declarations and a guarded `System.loadLibrary`. | `DecoyCallGraphPass.buildNativeBridge`, `methodIdTable` | `DecoyCallGraphTest` — the table names shipped members; the bridge ships native declarations and never loads anything |
| R5-F1 | **Fixed:** a renamed inner class could be emitted with an empty `innerName` (ASM's default derivation skips an all-digit `$<n>` suffix). | `module/ARenamer.AegisRemapper.mapInnerClassName`, `ingest/JarWriter` structure remapper | `DecoyCallGraphTest`, `TimeWasterTest` and `TamperLayerTest` all build `sample/Rich` (a record plus three nested types) and pass `CheckClassAdapter` |

The layers are deliberately *not* collapsed into one check: the canary cases in
`TamperLayerTest` rewrite the class and then repair the byte and shape indices, so the only
remaining detection is the canary itself. That is the property an attacker would have to
defeat six times over.

`integrity.*` keys added: `byteLayerIndex`, `shapeIndex`, `resourceIndex`,
`decoderSelfCheck`, `loaderAttestation`, `canaryTripwire`, `counterEscalation`,
`counterEscalationAfter`. `config/fortress.yaml` mirrors all eight and
`ProfileYamlParityTest` now compares them in both directions.

### 6.2 Deployment model introduced by P22

```text
build JVM   :  java -Daegisj.key=<deployment secret> -jar build\aegisj.jar --config … --input … --output …
deployed JAR:  java -Daegisj.key=<deployment secret> -jar protected.jar
```

The secret is never written into the artifact, never into the mapping file and never into the
canary. `AegisJ.obfuscate` refuses to publish a FORTRESS artifact when `packager.payloadSecret`
is on and no secret is reachable from `aegisj.key` or `AEGISJ_KEY`; the runtime refuses to
decrypt anything without it. A build without a deployment secret must therefore be an explicit
decision (`packager.payloadSecret: false`), and it is a *weaker* artifact: without the secret
every derivation is reproducible from the artifact alone.

### 6.2 Verification

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
```

`scripts/verify.ps1` runs 47 plain-Java suites (no JUnit): `TestMain`,
`SafetyRegressionTest`, `BytecodeVerificationRegressionTest`, `MbaEmitterTest`,
`AiHardeningTest`, `DecoderSiteTest`, `PolymorphicDecoderTest`, `NativeFlagParityTest`,
`StatefulDecoderTest`, `StatefulDecoderPassSealJarTest`, `IntegrityEnforcementTest`,
`BaitReachabilityTest`, `SemanticBaitTest`, `NewToolPatchTest`, `StructureHidingTest`,
`StructureLayoutPassTest`, `DecompilerTrapPassTest`, `JnicInspiredHardeningTest`,
`RuntimeNameNeutralizationTest`, `PayloadSecretBindingTest`, `SiteRegistrationDefenseTest`,
`ProfileYamlParityTest`, `Round2HardeningTest`, `AnalysisBackendTest`, `HiddenClassTest`,
`GovernorTest`, `ConfigFlagsNamingTest`, `ObfuscationEnhancementTest`, `AiResistanceTest`,
`StaticWriteDuplicationTest`, `ExternalContractRenameTest`, `LambdaContractRenameTest`,
`RuntimePerformanceTest`, `HotMethodOverheadTest`, `EncryptedConstantHotPathTest`,
`AbiContractTest`, `CodeSizeBudgetTest`, `ArtifactFingerprintTest`, `KeyDispatchTest`,
`KeyedCffTest`, `ConcatRecipeTest`, `LoaderApiGateTest`, `DecoyCallGraphTest`,
`TimeWasterTest`, `TamperLayerTest`, `AntiTamperHardeningTest`.
`scripts/verify-all-jvms.ps1` repeats the whole set on every installed JDK (Temurin 21/25,
IBM Semeru OpenJ9 21, BellSoft Liberica NIK 23 / GraalVM).

### 6.4 The real-application proof

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\ashen-fortress-build.ps1
```

builds `C:\Users\SkibidiDario\Downloads\AshenDepths.jar` with the **full** FORTRESS profile
(all layers, 3000 lures, the deployment-secret binding on) and then runs the protected artifact
with the application's own self-test. The script asserts three things: the build succeeds, the
protected JAR contains **no** source-code resource, and the artifact prints `SELF-TEST PASSED`
and exits with `0`.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Temp\ashen-sweep.ps1
```

runs the 19-case flag sweep (`alloff`, 17 single-flag cases and the `flattening`/
`branchFlattening` pair). Every case builds its own artifact and runs the real game to
`SELF-TEST PASSED`; a case that hangs, crashes or fails the application's own assertion is
reported as `FAILED`.

`scripts\ashen-stackdump.ps1 -Label <case>` takes a thread dump of a hung artifact — that is
how P46 was found (`Throwable.fillInStackTrace` at 99 % CPU).

### 6.3 Offline-attack replay

```powershell
python challenge\round2\analysis-tools\replay_attack.py `
    C:\Users\SkibidiDario\AppData\Local\Temp\opencode\aegisj-r2gen\vlt-protected.jar `
    --seed 0x0D2D2BEEF1A5A5A5A5 --secret <deployment secret>
```

Expected: `step1 … seeds_recovered=0`, `step1b … without deployment secret: opened=0/N`,
`step2 … without deployment secret: decrypted=0/N`, and the same two steps succeeding when the
secret is supplied. The output is archived in `challenge/round2/REPLAY_RESULT.md`.

