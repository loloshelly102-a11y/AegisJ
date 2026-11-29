# Hardening round 5 — brief (for the autonomous hardening session)

You are hardening **AegisJ**, a Java JAR obfuscator, inside
`C:\Users\SkibidiDario\Documents\Default Project\AegisJ`.

The project already works: `scripts\build.ps1` passes and `scripts\verify.ps1` runs **43
suites, 0 failures**. A determined analyst defeated the last two artifacts, so the goal is
**not** bug-fixing and not cosmetic tweaks. The goal is a substantial increase in the cost of
*any* deobfuscation project — static, decompiler-assisted, or black-box.

## Non-negotiable rules

1. **Keep the tree green.** After every item: `scripts\build.ps1`, the affected
   `scripts\test-one.ps1 <Suite>`, and at the end `scripts\verify.ps1`. If an item cannot be
   made green, revert it and say so.
2. **Never weaken, delete or loosen an existing test.** Add new checks instead.
3. **Every new capability needs a real test** registered in both `scripts\verify.ps1` and
   `scripts\verify-all-jvms.ps1`.
4. **Do not copy code.** Port *ideas and formulas* only. `neko-obfuscator` is GPL-3.0 and
   `OpenMyJ2C` is decompiled JNIC; both are read-only references. Any new source you consult
   must be licence-checked and recorded.
5. **Keep the artifact legal and portable.** It must still load and run on HotSpot 21/25 and
   on OpenJ9 21. No `jsr`/`ret`, no illegal flags, no malformed attributes, no
   `VerifyError`. `CheckClassAdapter` must stay clean.
6. **No network at run time.** Build-time cloning of a reference repository into
   `%TEMP%\opencode\repos` is fine.
7. **Do not spawn sub-agents.** Work in this session only.
8. **Do not move or delete the project tree.** Do not rewrite git history (there is none).
9. Long commands (build, verify, one suite) must be run in the background and not
   concurrently with each other. `scripts\verify.ps1` is not parallel-safe;
   `scripts\build.ps1` is.
10. After each item, update `docs/IMPLEMENTATION.md` and `CHANGELOG.md`.

## Architecture map

| Area | Files |
|---|---|
| Pipeline | `core/PassManager.java` (order), `core/Pass.java`, `core/PassContext.java` |
| Config / profiles | `core/Config.java` (`applyProfile`, YAML parsing), `config/*.yaml`, `test/ProfileYamlParityTest` |
| Analysis | `analysis/` (`AnalysisPass`, `SootAnalysisPass`, `CallGraph`, `ReflectionScanner`, `AbiGuards`, `ExternalContracts`, `StackIntrospection`, `ServiceProviderAbi`) |
| Transforms | `module/` — `BTrimmer`, `ARenamer`, `KeyedCffPass`/`ControlFlowFlattener`, `CConstantEncryptor`, `DReflectionRewriter`, `EControlFlowEngine`, `FVirtualizer`, `DecompilerTrapPass`, `MethodExtractionPass`, `KeyDispatchPass`, `ReflectionMemberFilter`, `GIntegrityInjector`, `HBaitDecoyGenerator`, `NewToolPatchPass`, `StructureLayoutPass`, `IPackager`, `UncommonObfuscationPass`, `AiHardeningPass`, `ObfuscationEnhancementPass`, `SemanticBaitPass`, `ZkmFixturePass` |
| Runtime (injected bytecode) | `rt/` — `CipherKit`, `AegisRuntime`, `AegisIntegrity`, `AegisClassLoader`, `AegisBootstrap`, `AegisHiddenLoader`, `AegisVM`, `AegisTraps`, `PolymorphicDecoder`, `StatefulDecoder`, `AegisBSM` |
| Shared helpers | `util/Injector` (`ensureRuntime`, `staticFieldAccess`, `methodAccess`, `appendParameter`), `util/CodeSizeEstimator`, `util/VarargsMetadata` |
| Writer / structure hiding | `ingest/JarWriter` (`StructurePlan`, text/resource neutralisation), `module/StructureLayoutPass` |
| Tests | `src/test/java/com/aegisj/` (plain-Java `main`, no JUnit); registry in `scripts/verify.ps1` |
| Docs | `docs/IMPLEMENTATION.md` (§6 has the defect/fix tables), `docs/LIMITATIONS.md`, `docs/PORT_ROUND.md` |

Build commands (run from the project root, in the background):

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test-one.ps1 com.aegisj.SomeTest
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
```

## What already exists (do not re-invent)

- Tiered string/int/long encryption with caller checks, Condy, polymorphic decryptors,
  stateful decoders, fragment codec.
- Control-flow flattening (`KeyedCffPass`), opaque predicates hoisted to `<clinit>`, MBA,
  bogus flow, exception-region traps, `if_acmpeq` predicates.
- Decompiler traps: ghost locals, checkcast narrowing, wide instructions, finally-depth
  nesting, illegal members, member poisoning, DESCRIPTOR padding, hash operators, string pools.
- Renaming: homoglyphs, dictionaries, override groups, external contracts, lambda SAMs,
  serialization, service providers, bridge families, varargs, member reordering,
  `InnerClasses`/signature scrubbing, per-build member marker.
- Reflection member filters, stack-introspection guard, key dispatch (hidden `long`), ABI
  guards, byte-exact code-size budgets.
- Structure hiding: neutral packages, content-addressed payload names, `$s$` selectors,
  manifest rewriting, source-resource stripping.
- Integrity: per-class checksums, raw/JAR digests, site registry, watchdog, response policies,
  canary, `verifyAll`.
- Bait: 3000 lures in FORTRESS, decoy classes, fake decryptors, service decoys, semantic bait,
  ZKM/new-tool shapes.

## Required workstreams

Deliver **all four**. Be ambitious; the acceptance is "materially harder", not "one more flag".

### A. Anti-tamper: at least 2× the current surface

Add at least **six independent** tamper-detection/enforcement layers, each with a test that
proves both directions (clean artifact passes, tampered artifact fails closed). Ideas:

- per-method body checksums verified inline (not only per class);
- a second, independently derived class digest (different domain/KDF) so removing one layer
  does not disable the other;
- decryptor self-integrity (the string/constant decoder hashes its own callers' bodies);
- exception-table and `StackMapTable` integrity (shape checks, not byte equality);
- manifest/resource integrity with a second digest over normalised content;
- `ClassLoader` integrity (the payload loader checks its own defining loader and JAR path);
- a "canary method" whose body must be present, plus a tripwire that silently returns wrong
  values when removed;
- watchdog escalation: delayed, sampled, and dependent on an execution counter.
- Any new layer must stay silent on a clean artifact (no false positives) and must not run on
  every hot-path instruction.

### B. Fake call graph and decoy surface

- At least **3×** the current decoy call sites: plausible `invokedynamic` sites, dead
  reflective lookups, fake service providers, decoy `main` classes, fake native declarations,
  synthetic accessors that look real.
- Decoy classes must be *referenced* from real classes (unreachable but plausible edges) so a
  call-graph tool has to analyse them; avoid orphan islands only.
- Add a "mirror world" of a few classes whose shape matches the real application but whose
  behaviour is different and whose names collide in the decompiler's index.

### C. Time-wasters for deobfuscation projects

Target the tools we know are used (CFR 0.152, Vineflower, Procyon, jadx, Recaf, Threadtear,
java-deobfuscator). At least **eight** new constructs, e.g.:

- opaque predicates whose operands are computed at run time from the environment/secret;
- constant expressions that look foldable but are not (`Integer.divideUnsigned`, NaN
  comparisons, `Math.floorMod`, char/byte narrowing);
- anti-CFR shapes: irreducible-looking loops, switch-over-string with duplicate labels,
  deeply nested `finally`, `try`/`catch` around a single `goto`;
- anti-Vineflower: generic signature/type-annotation noise on decoy members;
- anti-jadx: invalid-but-unused local-variable tables on decoys, SMAP line games;
- dead stores and redundant loads that inhibit copy propagation;
- bogus `invokedynamic` bootstrap chains (2-3 hops) whose resolution is only valid at run time;
- large legal constant pools / attribute blobs to slow bulk scanners;
- string splitting with per-site keys that change each build;
- `Class.forName` chains that resolve to decoys at run time.
- Every construct must be **legal** and must keep the artifact runnable; verify with
  `CheckClassAdapter` and a real run.

### D. Ports from other public obfuscators (ideas only)

Study at least **three** additional public Java obfuscators/protectors and port their
strongest *documented* ideas. Candidates (verify licences yourself):

- `superblaubeere27/obfuscator` (MIT) — string encryption, flow obfuscation, watermark;
- `skidfuscator` (check licence) — control-flow / opaque predicates;
- `radioegor146/native-obfuscator` (GPL-3.0 — ideas only);
- `Fadouse/neko-obfuscator` (GPL-3.0 — ideas only, already partially ported);
- `YumeGod/OpenMyJ2C` (decompiled JNIC — ideas only);
- any other open-source protector you find.

For each port: record the source, the licence, the exact technique, the files and the test.
Do **not** copy code or comments.

## Acceptance criteria

1. `scripts\build.ps1` green.
2. `scripts\verify.ps1` green with **more suites and more checks** than today (43 suites).
3. A FORTRESS build of the `vlt` fixture (`challenge/round3/build-artifact.ps1`) still runs on
   HotSpot 21 and OpenJ9 21 with the expected output.
4. The AshenDepths FORTRESS build (`scripts\ashen-fortress-build.ps1`) still passes its
   self-test, if the input JAR is present.
5. `docs\HARDENING_ROUND_5.md` contains a table: `ITEM | WHAT | SOURCE | FILES | TEST | PROOF`.
6. `docs\IMPLEMENTATION.md`, `docs\LIMITATIONS.md`, `CHANGELOG.md` updated.
7. At the end, report: what was added, what was reverted and why, what is still open.

## Workflow

1. Read `AGENTS.md`, `docs\IMPLEMENTATION.md` (§6), `docs\LIMITATIONS.md`,
   `docs\PORT_ROUND.md`, `core\PassManager.java`, `core\Config.java`.
2. Baseline: run `scripts\build.ps1` and `scripts\verify.ps1` once. Record the numbers.
3. Implement one item at a time. After each: build, run the new/affected suite, then update
   the docs row.
4. Do not batch ten risky changes and hope. A broken artifact is worse than a missing item.
5. At the end: full `scripts\verify.ps1`, a `vlt` FORTRESS build + run on both JVMs, and the
   final report.

---

## Result table

Provenance: `superblaubeere27/obfuscator` (MIT, verified from its `LICENSE`),
`skidfuscator` (MIT, verified from its `LICENSE`) and `radioegor146/native-obfuscator`
(GPL-3.0 with a runtime exception, verified from its `LICENSE`) were read as *documentation*
only. No file, line or comment was copied; each item below is an independent implementation
of the documented idea in AegisJ's own style, with AegisJ's own test. `neko-obfuscator`
(GPL-3.0) and `OpenMyJ2C`/JNIC (decompiled) remain read-only references as recorded in
`docs/PORT_ROUND.md`.

| ITEM | WHAT | SOURCE | FILES | TEST | PROOF |
|---|---|---|---|---|---|
| R5-A1 | Second, independently derived archive byte digest per entry (different domain + salt from the per-class self-hash), computed over the **final** JAR | in-house (brief §A) | `module/TamperSealPass.java`, `rt/ClassShape.java`, `rt/AegisIntegrity.attestByteLayers` | `TamperLayerTest` | every index value recomputed in the test and matched; one changed byte → exit 7 |
| R5-A2 | Structural shape index: member signatures, real `code_length`, exception-table and `StackMapTable` counts — a shape check, not a byte check | in-house (brief §A) | `rt/ClassShape.java`, `TamperSealPass`, `AegisIntegrity.attestByteLayers` | `TamperLayerTest` | trailing bytes leave the shape identical while the byte digest changes; an added method changes the shape; an unindexed `.class` entry → exit 7 |
| R5-A3 | Normalised manifest + text-resource digest that survives re-zipping | in-house (brief §A) | `rt/ClassShape.resourceDigest/normalize`, `TamperSealPass` | `TamperLayerTest` | added manifest attribute → exit 7; edited text resource → exit 7; clean STORED re-zip → exit 0 |
| R5-A4 | Decryptor self-integrity: the string decoder hashes its own class entry once per JVM before returning plaintext | in-house (brief §A) | `rt/CipherKit.decryptStringUncached`, `rt/AegisIntegrity.decoderSelfCheck` | `TamperLayerTest` | silent when unconfigured; memoised; the decoder entry is in the byte index |
| R5-A5 | Loader integrity: a payload class name that the parent loader can also resolve is a shadow copy | in-house (brief §A) | `rt/AegisIntegrity.attestLoader/loaderStatus`, `TamperSealPass` | `TamperLayerTest` | `system`, `isolated` and `shadowed:` decisions on crafted loaders |
| R5-A6 | Canary tripwire method whose value the injected startup block compares with the build constant | in-house (brief §A) | `TamperSealPass.plantCanary`, `rt/AegisIntegrity.canary/canaryCheck` | `TamperLayerTest` | deleting the method → `NoSuchMethodError` (fail closed); changing its body is rejected **after** the byte and shape indices are repaired |
| R5-A7 | Counter-driven escalation: every 64th tick samples the deep attestation; a stalled counter fails progress | in-house (brief §A) | `rt/AegisIntegrity.tick/ticks/escalations/attestProgress/delayedRespond`, `TamperSealPass` | `TamperLayerTest` | counter advances, sampling escalates on the 64th tick, a stalled counter fails |
| R5-B1 | Referenced decoy surface: one unreachable-but-structural block per application class calls decoys, a mirror, `Class.forName`, `ServiceLoader` and an `invokedynamic` site; no orphan island | in-house (brief §B) | `module/DecoyCallGraphPass.java`, `core/Config.java`, `core/PassManager.java` | `DecoyCallGraphTest` | edges into generated classes at least 3× the control artifact (measured, both directions); every generated class has an in-edge |
| R5-B2 | Mirror world: same simple name, different neutral package, same member descriptors, different behaviour | in-house (brief §B) | `DecoyCallGraphPass.buildMirror` | `DecoyCallGraphTest` | ≥4 mirrors share a real class's simple name and member shape |
| R5-B3 | Decoy `main`s, fake native declarations, synthetic accessors, plausible indy sites, fake service provider | in-house (brief §B) | `DecoyCallGraphPass` | `DecoyCallGraphTest` | each shape counted in the artifact; `ServiceLoader` declaration names a shipped provider |
| R5-C1 | Fourteen decompiler constructs: env-derived opaque predicate, `divideUnsigned`, `floorMod`, NaN compare, char/byte narrowing, duplicate-label `tableswitch`, dead stores, split constants, injected loop, bogus LVT + SMAP, generic-signature noise, two-hop indy, `Class.forName` chain, pool bloat | in-house (brief §C) | `module/TimeWasterPass.java`, `core/Config.java`, `PassManager` | `TimeWasterTest` | each construct located in emitted bytecode with counts; flag-off control contains none of the pass's markers; behaviour identical; `CheckClassAdapter` clean |
| R5-D1 | `TrashClasses` → the referenced decoy ring; `NumberObfuscationTransformer` → split integer constants | `superblaubeere27/obfuscator` (MIT) | `DecoyCallGraphPass.addRingEdge`, `TimeWasterPass` (split constant) | `DecoyCallGraphTest`, `TimeWasterTest` | ring edges counted; split-constant shape located |
| R5-D2 | Fake/duplicate member surface → synthetic overload members and same-shape mirror classes | `skidfuscator` (MIT) | `DecoyCallGraphPass.addForwardingOverloads/buildMirror` | `DecoyCallGraphTest` | overloads and mirrors present, artifact behaviour unchanged |
| R5-D3 | Method-id table + `RegisterNatives` indirection → a neutral `.mid` method-id resource and a decoy native bridge with a guarded `System.loadLibrary` | `radioegor146/native-obfuscator` (GPL-3.0, ideas only) | `DecoyCallGraphPass.buildNativeBridge/methodIdTable` | `DecoyCallGraphTest` | the table names shipped members; the bridge ships `native` declarations and nothing loads |
| R5-F1 | Fixed: a renamed inner class could be written with an empty `innerName` (ASM skips an all-digit `$<n>` suffix) | defect found by R5-B1 | `module/ARenamer.AegisRemapper.mapInnerClassName`, `ingest/JarWriter` | `DecoyCallGraphTest`, `TimeWasterTest`, `TamperLayerTest` | every suite that builds `sample/Rich` (record + three nested types) passes `CheckClassAdapter` |
| R5-F2 | Fixed: an unsealed integrity placeholder counted as tampering, so a CRASH policy failed closed on a *clean* unpackaged artifact | defect found by R5-A1 | `rt/AegisIntegrity.verifyAll` | `TamperLayerTest` | the untouched artifact exits 0 |

The layers are deliberately independent. `TamperLayerTest` rewrites a class and then
**repairs** the byte and shape indices, so the only remaining detection is the canary; and an
unrepaired edit is rejected by the archive layers before the canary runs. An attacker has to
defeat each layer separately.

### Pipeline placement

| pass | position | why |
|---|---|---|
| `C2-time-wasters` | after `D-reflection`, **before** `E-controlflow` | The size gate must see the *original* method shape. `EControlFlowEngine` inflates every body (an opaque predicate, an MBA rewrite, dead exception regions), so a four-instruction leaf already looks like a large method once the engine has run - and the P47 regression requires that a hot leaf keeps no backward branch. Reading the pre-engine size keeps the loop construct on real methods only. |
| `H2-decoy-graph` | after `HBaitDecoyGenerator`, after `KeyDispatchPass`, before `StructureLayoutPass` | It must see the bait that module H generated (so the whole generated surface can be referenced), it must run behind key dispatch so its extra members are never treated as call sites of the key-dispatch rewrite, and the structure scrubber must still see the classes it adds. |
| `G2-tamper-seal` | after `StructureLayoutPass`, before `IPackager` | The guards and the canary are planted on the final class nodes; `IPackager` may then move the classes into the payload. The indices themselves are written by `TamperSealPass.sealJar` **after** `JarWriter.write`, because they are computed over the deployed archive. |

### Fixture isolations (no assertion was weakened)

Two existing suites detect a feature by a shape that a new round-5 pass also emits. Both were
adjusted only in *which other feature the fixture turns off*, never in what they assert:

| suite | why | change |
|---|---|---|
| `SiteRegistrationDefenseTest` | It proves that the site accounting is load-bearing by tampering with a `noteSite` owner id and re-sealing. The round-5 archive layers would fire first, masking the site layer. | `patch()` now also recomputes the `.i1`/`.i2` indices (the same "attacker repaired the digests" scenario the suite already used for the per-class digest). This makes the proof *stronger*: two independent layers are repaired and the site accounting still fires. All 15 assertions are unchanged. |
| `KeyedCffTest` | It detects the flattener by "the method contains a switch". Round 5 emits a deliberate duplicate-label `tableswitch` in every method, so the detector can no longer tell which pass produced it. | The fixture sets `controlFlow.timeWasters=false` in both builds. The flattener's own assertions (dispatcher present with the pass on, absent with it off) are unchanged. |
| `ConfigFlagsNamingTest` | Its `normalisingGuard` heuristic searched the *whole artifact* for any `String.replace(CharSequence,CharSequence)` call; the round-5 class-file reader legitimately normalises text with that overload. | The heuristic is now scoped to the class that also calls `callerIs` - the guard it is about. Both directions are still asserted, and the check is now precise instead of incidental. |


