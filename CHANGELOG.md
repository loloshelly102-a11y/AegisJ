# Changelog

All notable changes to AegisJ are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

Round 6, first tranche: constant and metadata coverage, neutral startup failure, a hot-loop
performance guard, keyed archive integrity and CI. The structural runtime work and the
research items are tracked in `docs/ROUND6.md`.

### Added
- `constants.encryptFloats`, `.encryptDoubles` and `.encryptClassLiterals`. Floats and
  doubles travel as raw bit patterns and are rebuilt with `Float.intBitsToFloat` /
  `Double.longBitsToDouble`; object and array class literals are decrypted and resolved
  against the declaring class's loader by `AegisRuntime.classFor`. HARD and FORTRESS enable
  class-literal encryption.
- `renamer.scrubMetadata`: removes generic `Signature` attributes, Kotlin `@Metadata`, Scala
  signature annotations and parameter names. FORTRESS pins it on.
- `integrity.keyedIndex`: an HMAC-SHA256 resource over the three archive indices, keyed from
  the deployment secret or the protection seed. FORTRESS pins it on; repairing the plain
  indices no longer passes.
- `controlFlow.timeWasterLoopOnLoopedMethods`: opt-in injected loop in methods that already
  contain a backward branch. Off by default to keep hot methods cheap.
- Packaged artifacts now report a single `Unable to start.` / exit 1 for every protector-side
  setup failure. `IPackager` writes the policy into `AegisBootstrap.<clinit>`; an in-process
  `AegisBootstrap.main` call keeps the detailed throw for diagnostics.
- `.github/workflows/ci.yml` and `release.yml`: Windows full verification, a dispatch/schedule
  JVM matrix (Temurin 25, Semeru 21, Liberica 23) and a tag-driven release with SHA-256.
- Suites `ConstantCoverageTest` (10), `MetadataScrubTest` (9), `TimeWasterHotLoopTest` (9)
  and `KeyedIndexTest` (9), registered in both verification scripts.
- Runtime member scrubbing: `StructurePlan` now assigns a seed-derived name to every
  non-preserved method and field of the injected runtime in the final archive, not just the
  planted `aegisj$`/`aj$` members. JVM entry points, `SecureClassLoader` overrides, the
  caller gate and the reflectively-invoked names are preserved. `RuntimeMemberScrubTest`
  (8 checks) proves the loader vocabulary is gone and two seeds differ.
- Runtime string scrubbing (`runtimeStringScrub`, on by default): readable injected-runtime
  literals are replaced with seed-keyed Base64 tokens decoded by `RuntimeStrings.d`.
  Paths, class names, placeholders and token-shaped strings are skipped. `RuntimeStringScrubTest`
  (8 checks) proves the raw message is gone and the artifact still runs.
- J2C semantics: int arithmetic now uses `uint32_t` wrapping, shift counts are masked,
  division by zero throws `ArithmeticException`, and `MIN_VALUE / -1` is handled. The suite
  compares a loop of edge inputs against the JVM, including FORTRESS+hiding.
- `module/ParameterPackingPass` (`P-pack-params`, opt-in `packing.enabled`): private static
  methods take one `Object[]`; every call site boxes into a fresh array and the prologue
  unboxes into the original slots. Constructors, overrides, natives, synthetic/bridge
  methods, `MethodHandle`/indy targets and shape-sensitive classes are excluded.
  `ParameterPackingTest` (11 checks) proves the descriptor change and identical output.
- `docs/J2C.md` and `THIRD_PARTY_NOTICES.md` record the JNIC-informed clean-room J2C design;
  no JNIC code is copied.
- `module/LocalSlotSplittingPass` (`P-ssa-slots`, opt-in `ssa.enabled`): ASM frame analysis
  splits a local slot that carries more than one verifier type into one slot per type and
  leaves the method untouched if any access cannot be mapped. `SsaSlotSplittingTest`
  (9 checks) proves the split and that `KeyedCffPass` then flattens the method.
- `module/J2cPass` (`J2C-native`, opt-in `j2c.enabled`): first slice translates static int
  methods to C, compiles with Zig, embeds the library and registers the methods with
  `RegisterNatives`. Unsupported opcodes fail the build. `J2cNativeTest` (12 checks) proves
  the native flag, loader initializer, embedded library and result. Non-portable by design;
  no profile enables it automatically. FORTRESS turns it on only when `j2c.methods` names a
  method.
- FORTRESS pins `ssa.enabled` and `packing.enabled`; J2C remains method-list gated.

### Changed
- `PayloadSecretBindingTest` now asserts that the missing/wrong-secret refusal is neutral
  instead of asserting the stage-specific message; the new checks are stricter.

## [1.7.0] - 2026-11-28

Port round 2 (`docs/PORT_ROUND_2.md`): the ideas studied in OpenParamorphism and OpenStringer,
re-implemented in AegisJ's own pass model. Three new protection layers, all semantics
preserving and each covered by a dedicated suite.

### Added
- **AegisJ Studio**, a Swing desktop GUI (`gui/`, `scripts\build-gui.ps1`,
  `scripts\run-gui.ps1`, `docs\GUI.md`): drag-and-drop JAR, profile selector, seed and
  deployment-secret fields, twelve per-layer switches applied **after** the profile, a live
  colour-coded console and a result card (score, classes, size, time). The UI runs the
  protector in a child JVM through `com.aegisj.gui.Headless`, so a crash, an OOM or Cancel
  never takes the window down. It has no external dependencies and its source tree is outside
  the product build and the verify registry. `scripts\build-gui.ps1` also emits
  `build\aegisj-studio.jar`, one self-contained file with both entry points (`java -jar`
  runs the CLI, `java -cp … com.aegisj.gui.AegisGui` opens the window).
- `module/AccessIndirectionPass` (`Q-access-indirection`): every access to a **public member
  of a class outside the archive** becomes an `INVOKESTATIC` to a generated wrapper in a
  per-package carrier. Fields and methods are covered, wrappers are deduplicated by
  `(kind, owner, name, desc)`, and the caller's constant pool no longer names the external
  edge. Constructors, `INVOKESPECIAL`, in-JAR owners, `MethodHandle` targets, caller-sensitive
  platform APIs, protected/nest-private members and stack-introspective classes are skipped.
  Config: `indirection.enabled`, `.maxSites`, `.carriers`, `.includeFields`,
  `.includeMethods`; FORTRESS on.
- `module/ConstantFieldStripper` (`R-constant-fields`): removes every eligible field's
  `ConstantValue` and re-creates it through `AegisRuntime.s/i/j` (`sc/ic/jc` when caller
  checks are on). Static fields are assigned at the head of `<clinit>`; instance fields
  immediately after `super()`/`this()`. The encrypted form produced by the annotated-field
  path is decrypted and re-encrypted once, so the runtime never double-decrypts. Config:
  `constants.stripFieldValues` (HARD/FORTRESS on), `.stripFieldValuesKinds`
  (`[string, int, long]`).
- `core/ProtectionPolicy` and `protection.profiles`: a per-package policy layer resolved by
  longest-prefix match with per-facet inheritance. A profile can switch `rename`, `constants`,
  `controlFlow`, `virtualizer`, `traps`, `extraction`, `indirection` and `integrity` for one
  package without changing the others. All checks resolve the post-rename class name back to
  the input name, so a renamed package can still carry its own policy.
- Suites `AccessIndirectionTest` (15 checks), `ConstantFieldStripperTest` (12) and
  `ProtectionProfileTest` (21), registered in `scripts/verify.ps1` and
  `scripts/verify-all-jvms.ps1`; all three pass on HotSpot 21/25, OpenJ9 21 and Liberica NIK.

### Changed
- `PassManager` runs `R-constant-fields` immediately behind `C-constants` and
  `Q-access-indirection` between `M-method-extraction` and `N-key-dispatch`.
- `DecompilerTrapPassTest`'s "generous envelope" raises
  `budgets.maxInstructionGrowthPercent` to 50 000: the new field initialisers legitimately add
  instructions to a constant-heavy class.

## [1.6.0] - 2026-11-28

Hardening round 5 (`docs/HARDENING_ROUND_5.md`). The goal was a material increase in the
cost of *any* deobfuscation project, not a repair of a defect: the previous round's artifact
was defeated by a determined analyst, and the round-2/round-3 audits had shown that the
decoy classes were an unreferenced island and that every integrity check was one function of
the bytes.

### Added
- `module/DecoyCallGraphPass` (`H2-decoy-graph`): every application class receives one
  unreachable-but-structural block in its `<clinit>` that calls a decoy, a mirror, a
  reflective `Class.forName`, a `ServiceLoader` lookup and an `invokedynamic` site, so the
  decoy surface is part of the call graph instead of an island. Decoys reference each other
  in a ring, decoy classes expose `main` entry points, fake native declarations and synthetic
  accessors, and a *mirror world* of same-simple-name classes shares the member descriptors of
  real classes. `bait.decoyCallGraph`, `.decoyCallGraphClasses`, `.mirrorClasses`.
- `module/TimeWasterPass` (`C2-time-wasters`): fourteen constructs aimed at CFR, Vineflower,
  Procyon, jadx, Recaf and Threadtear — environment-derived opaque predicate,
  `Integer.divideUnsigned`/`Math.floorMod` pseudo-foldable arithmetic, NaN comparison,
  char/byte narrowing, a `tableswitch` with duplicate case labels, dead stores and redundant
  loads, split constants, an injected real loop, a bogus local-variable table plus SMAP,
  generic-signature noise, a two-hop `invokedynamic` bootstrap, a reflective decoy chain and
  constant-pool bloat. `controlFlow.timeWasters`.
- `module/TamperSealPass` (`G2-tamper-seal`) with six further tamper layers, all computed
  over the **final archive**: (1) an alternative byte digest per entry under a different
  domain and salt (`integrity.byteLayerIndex`), (2) a structural shape index from the new
  `rt/ClassShape` reader — member signatures, real `code_length`, exception-table and
  `StackMapTable` counts (`integrity.shapeIndex`), (3) a digest over the normalised manifest
  and text resources that survives re-zipping (`integrity.resourceIndex`), (4) the string
  decoder hashing its own class entry once per JVM (`integrity.decoderSelfCheck`),
  (5) a payload-loader shadow-copy attestation (`integrity.loaderAttestation`), (6) a canary
  method whose value the injected startup block compares with the build constant
  (`integrity.canaryTripwire`). A sampled escalation driven by an execution counter
  (`integrity.counterEscalation`, `.counterEscalationAfter`) samples the deep attestation on
  every 64th tick and fails a program whose counter never advances.
- `rt/ClassShape`: a minimal, never-throwing class-file reader used by the build and the
  runtime to derive an independent structural fingerprint.
- `AegisIntegrity.attestByteLayers`, `.decoderSelfCheck`, `.attestLoader`/`.loaderStatus`,
  `.canary`/`.canaryCheck`, `.tick`/`.ticks`/`.escalations`/`.attestProgress`,
  `.delayedRespond`, plus the new status fields in `diagnostics()`.
- Ports (ideas only, no code copied): `superblaubeere27/obfuscator` (MIT) —
  `TrashClasses` becomes the referenced decoy ring and `NumberObfuscationTransformer` the
  split-constant construct; `skidfuscator` (MIT) — its fake/duplicate member surface becomes
  injected forwarding overloads and same-shape mirror classes; `radioegor146/native-obfuscator`
  (GPL-3.0, ideas only) — its method-id table and `RegisterNatives` indirection become a
  neutral method-id resource and a decoy bridge class. Provenance and licence are recorded in
  `docs/HARDENING_ROUND_5.md` and `docs/PORT_ROUND.md`.
- New suites `DecoyCallGraphTest`, `TimeWasterTest`, `TamperLayerTest`; the previously
  unregistered `AntiTamperHardeningTest` (53 checks, passing) is now part of the registry, so
  the five anti-tamper mechanisms it covers are gated again.

### Fixed
- **A renamed inner class could be emitted with an empty `innerName`.** ASM's default
  `Remapper.mapInnerClassName` derives the simple name from the renamed binary name by
  skipping everything up to an all-digit suffix after the last `$`. The name generator uses
  exactly that shape for collision suffixes (`Foo$3`), so `sample/Rich$Point` was written
  with `innerName = ""`; `CheckClassAdapter` rejects it ("Invalid inner class name (must not
  be null or empty)") and any consumer that reads the attribute sees a nameless named class.
  `ARenamer.AegisRemapper` and `JarWriter`'s structure remapper now fall back to the renamed
  class's own simple name, and still keep the meaningful `null` of an anonymous class.
- **An unsealed integrity placeholder counted as tampering.** `AegisIntegrity.verifyAll`
  compared the stored value with a computed digest even when the stored value was still the
  build-time marker (`@@AEGISJ_HASH@@…`), which is what an unpackaged build carries when
  structure hiding makes the pre-archive digest unusable. With the default
  `SILENT_WRONG` policy the mismatch was invisible; with `CRASH` it halted a **clean**
  artifact. A value that is not a 64-character hex digest is now skipped, and the archive
  layers cover those artifacts instead. Proved by `TamperLayerTest` ("the untouched artifact
  runs to completion").

## [1.5.0] - 2026-11-27

The port round described in `docs/PORT_ROUND.md`: the useful techniques of
`YumeGod/OpenMyJ2C` (decompiled JNIC) and `Fadouse/neko-obfuscator` (GPL-3.0) were
re-implemented from their documented behaviour. No code was copied from either
repository; see the licence position in that document.

### Added
- `analysis/AbiGuards` + `AnalysisResult.reflectedMethodNames`/`shapeSensitiveClasses`:
  a method resolved through `getDeclaredMethod("name")` keeps its spelling, and a class
  that enumerates its declared members keeps their order (**P49**, **P50**).
- `ARenamer` freezes the default-serialised field names and the serialization magic
  methods (`writeObject`, `readObject`, `readObjectNoData`, `writeReplace`,
  `readResolve`) of every `Serializable` class (**P51**).
- `analysis/ServiceProviderAbi` + `ARenamer.rewriteServiceResources`: the
  `META-INF/services` declaration **file name** and every **provider line** follow the
  class rename, so `ServiceLoader` keeps working (**P52**).
- `ARenamer.unionBridgeFamilies`: a synthetic bridge and its target share one name, so a
  covariant override still satisfies the erased contract (**P53**).
- `util/VarargsMetadata`: `ACC_VARARGS` is kept consistent with the descriptor, and
  `MethodExtractionPass` no longer drops the flag when it moves a method (**P54**).
- `util/CodeSizeEstimator`: a byte-exact model of the `Code` attribute (wide locals,
  switch padding, `goto_w`, `ldc` forms) with a real `code_length` reader, enforced as a
  64 000-byte budget in every growth pass (**P55**).
- `JarWriter.mapIdentifier` now also renames the `aj$…` family, so no planted member name
  survives a structure-hidden build (**P56**).
- `AegisTraps.filter*` + `module/ReflectionMemberFilter`: the protector's members are hidden
  from the application's own reflective enumeration. The marker is a per-build **name
  suffix** derived from the protection seed, so the artifact carries no runtime annotation
  that names the protector (**P57**).
- `analysis/StackIntrospection`: a class that reads its own stack keeps its name, and a
  method that reads the stack is never moved to another class (**P58**).
- `module/KeyDispatchPass`: every eligible method receives a hidden `long` parameter, every
  call site pushes its key, and the callee fails closed on a zero key (**P59**).
- `module/ControlFlowFlattener` + `module/KeyedCffPass`: eligible bodies become a
  dispatcher loop over random block tokens with a poison path. Handler blocks stay outside
  the dispatcher, so a method with a `try`/`catch` is flattened too (**P60**).
- New test suites: `AbiContractTest` (19 checks), `CodeSizeBudgetTest` (20),
  `ArtifactFingerprintTest` (11), `KeyDispatchTest` (14), `KeyedCffTest` (14). The verify
  registry now runs 41 suites.

### Fixed
- **Round 3 (blind deobfuscation) closed three leaks.** (a) `AegisClassLoader.decryptToken`
  and `payloadResourceName` were a public decryption oracle; they now reject a caller outside
  the runtime package or the build tool (`CipherKit.internalCaller`). (b) String
  concatenation left its `StringConcatFactory` recipe in the constant pool, which handed the
  attacker a licence-checksum format; `ConcatLowering` rewrites every concat site to a
  `StringBuilder` chain, so the parts are ordinary encrypted `LDC`s. (c) The injected runtime
  classes kept `SourceFile` and line tables, leaking the protector's own class names;
  `Injector.stripDebugInfo` removes them.
- **A caller-checked constant returned poison in every packaged artifact.** With
  `packager.customClassLoader=true` the payload classes are defined from an in-memory buffer,
  so their `CodeSource` has a null location; the strict caller check compared locations,
  failed, and every caller-checked constant decryptor returned its poison value. The exact
  caller-name binding is now evaluated first and is authoritative.
- `MethodExtractionPass.moveToCarrier` dropped `ACC_VARARGS` when it rebuilt the access
  flags, so an extracted variable-arity method stopped reporting `isVarArgs()`.
- Appending a parameter (`KeyDispatchPass` and the pre-existing
  `decompilerTraps.descriptorPadding`) overwrote the method's first local slot. Both now go
  through `Injector.appendParameter`, which shifts every variable reference out of the new
  parameter's slots.
- The reflective member filter initially passed the accessor's return-only descriptor to
  the static filter, which produced `NoSuchMethodError` at run time; the descriptor is now
  synthesised from the return type (`([T)[T`).
- `Round2HardeningTest` cleared the deployment-secret property but not the memoised
  derivation, so its "fails closed without the secret" probe still saw the cached secret.
  `CipherKit.clearCaches()` is now public and the probe drops the caches before the
  secret-less run.
- `ControlFlowFlattener` reused instruction nodes across `InsnList`s, which left stale
  `next` pointers and corrupted `InsnList.size`; it now clones with a label map.

## [1.4.0] - 2026-11-27

### Added
- `Injector.methodAccess(ClassNode, int)`: one helper that derives legal access flags for an
  injected method from the kind of its owner. JVMS §4.4.3 forbids a package-private `static`
  method on an interface; the null-caller factory and the virtualizer's `aegisjVmSeq` probe
  used exactly that spelling, and the JVM rejected the whole class with
  `ClassFormatError: invalid modifiers for the interface method`.
- `analysis/ExternalContracts`: the renamer now resolves the supertypes that are declared
  **outside** the JAR and keeps the name of every declaration that implements one of their
  contracts. A method that overrides `Runnable.run()` or `Comparator.compare()` keeps its name,
  so the protected program no longer dies with `AbstractMethodError` when the interface is
  invoked.
- `ARenamer.functionalInterfaceSams`: the single abstract method of a functional interface that
  lives inside the JAR keeps its name. It is the call-site name of every lambda and method
  reference that targets the interface, and `LambdaMetafactory` uses it to generate the
  implementing class.
- `ARenamer.overrideGroups`: an override graph (union-find) over the in-JAR declarations, so an
  interface method and its implementation share one generated name even with
  `renamer.overloads=false`.
- `CipherKit.STRING_CACHE`: the plaintext of an encrypted constant is memoised. Without it a
  hot loop paid a fresh `AES/GCM/NoPadding` cipher and a fresh SHA-256 for **every** read — a
  protected hot loop ran about 100× slower than the original.
- New test suites: `StaticWriteDuplicationTest`, `ExternalContractRenameTest`,
  `LambdaContractRenameTest`, `RuntimePerformanceTest`. The verify registry now runs 33 suites.
- `scripts/ashen-fortress-build.ps1` and `scripts/ashen-stackdump.ps1`: build the real
  `AshenDepths.jar` with the full FORTRESS profile and take a thread dump of a hung artifact.

### Fixed
- **The "dead" exception regions were not dead.** The exception-obfuscation transforms staged an
  exception, compared two equal constants and skipped the `ATHROW` — but the exception was
  *constructed* first, and constructing a `Throwable` captures a stack trace. The transform ran
  on every method of every class, so a hot method paid three stack-trace captures per call. A
  real third-party application never finished its self-test (a thread dump showed the main
  thread at 99 % CPU inside `Throwable.fillInStackTrace`), and the FORTRESS build hung with it.
  The always-true predicate is now evaluated *before* the construction in
  `ObfuscationEnhancementPass.emitExceptionFlow`, `UncommonObfuscationPass.deadRegion` and
  `EControlFlowEngine.addVerifierHostileEdge`; the exception and the `ATHROW` stay inside the
  protected range, but nothing is allocated on the executed path.
- **The renamer rewrote the `invokedynamic` call-site name.** For a lambda or a method reference
  the call-site name *is* the name of the functional interface's single abstract method. The
  renamer rewrote it with its global name map, so any unrelated method with the same simple name
  decided the new spelling, and the artifact died with `AbstractMethodError: ... does not define
  or inherit an implementation of the resolved method 'abstract void run()' of interface
  java.lang.Runnable`. The call-site name is never rewritten now.
- **The renamer renamed methods that implement an externally declared contract** (see
  `ExternalContracts` above).
- **Duplicating a static write corrupted the operand stack.** The duplication cloned the
  *producer* of a `PUTSTATIC`; for `NEWARRAY` and `MULTIANEWARRAY` the clone lost the element
  count the instruction consumes, so the stack underflowed and ASM aborted with
  `NegativeArraySizeException: -1`. The pass now duplicates on the stack level (`DUP`/`DUP2`).
- `EControlFlowEngine.stackEffect` returned `-1` for `NEWARRAY`/`ANEWARRAY`; their net effect is
  `0`.
- **Five more field injections still hard-coded their access flags** and could put a
  `private static` field into an interface, which makes the whole class fail to load. Every
  field injection goes through `Injector.staticFieldAccess` now.
- `scripts/ashen-probe.ps1` accepted the intermediate line `all 15 floors generate` as proof
  that an artifact worked, and it used `Start-Process -PassThru`, whose `ExitCode` is never
  populated in this PowerShell. The probe now requires an exit code of `0` **and** the final
  `SELF-TEST PASSED` marker, and it launches the artifact through a `System.Diagnostics.Process`.

### Changed
- A YAML override of a profile-pinned flag is silently reverted: `Config.applyProfile` runs
  after the YAML is parsed. The bisect harness therefore overrides the field *after* the
  profile, and reads its directives from a file (PowerShell eats the `;` separator of a
  `-Cfg "a;b;c"` argument).

## [1.3.1] - 2026-11-27

### Added
- `Injector.staticFieldAccess(ClassNode, int)`: one helper that derives legal access flags for
  an injected static field from the kind of its owner. JVMS §4.5 requires an interface field to
  be `public static final`; four passes used to inject `private static` fields into interfaces,
  which made the whole class fail to load.
- `PatternRecovery.findConstantPairs` / `findNumericPairs`: the AI-style analyzer now finds the
  encrypted constants of a **flattened** method by shape (the token is the string literal that
  decodes from Base64URL to a blob carrying the cipher magic `41 4A 01`; the owner is the string
  literal that has the shape of an internal class name) instead of by proximity to the call
  site, where the guard bait would be picked up instead.
- `PatternRecovery.reimplementedStrings`: the clean-room cipher now derives the key under both
  the `|algo-runtime|aegisj-v1` and the `|algo-folded|aegisj-v1` domain, matching the current
  `CipherKit.key()`. The caller-checked decryptors (`sc`/`ic`/`jc`) reproduce the runtime's key
  owner `owner + "#caller:" + expectedCaller`.
- The verify registries now run 28 suites: `AnalysisBackendTest`, `HiddenClassTest`,
  `GovernorTest`, `ConfigFlagsNamingTest`, `ObfuscationEnhancementTest` and `AiResistanceTest`
  joined the list.

### Fixed
- **Nest members were renamed into a package their host never entered.** A frozen class keeps
  its full internal name, but its host was moved to the neutral package, so the nested class and
  its `NestHost` ended up in different packages — illegal under JVMS §5.4.5, and the JVM
  rejected the class with a `ClassFormatError`. The package map now pins the packages of the
  frozen classes to themselves.
- **The aggregate site check compared counts for equality**, so it rejected the untouched
  artifact of every flattened build: the expected count was computed from the method's
  straight-line prefix, but a later control-flow pass merged the blocks and let more sites run
  before the aggregate executed (`expected=1 actual=4`). The aggregate is now a lower bound
  (`actual >= expected`): only a *missing* site is tampering.
- The AI-style analyzer reported `constantsRecovered=0` for an artifact that a scripted analyst
  breaks in one pass, because the proximity scan collected the guard bait (`"aegisj-caller"`,
  the `sample.Sample/0xc0ffee` class-name decoy) instead of the real constants.
- `GovernorTest`, `HiddenClassTest` and `ConfigFlagsNamingTest` looked up their runtime classes
  and payload resources by their old names; they now recognise them by shape (a distinctive
  method they declare, the content-addressed resource layout, the encrypted indy selector), which
  is what the structure hiding makes necessary.
- `GovernorTest` skipped four checks after an early `return`; all 44 now run.

## [1.3.0] - 2026-11-26

### Added
- **Deployment-secret binding** (`packager.payloadSecret`, default `false`, always `true` in
  FORTRESS). Every key derivation — the archive key, the invokedynamic selector cipher, the
  stateful decoder chain, the polymorphic site MAC, the string-fragment codec, the boot record,
  the integer/long constant ciphers and the virtualized program key — now mixes an out-of-band
  deployment secret (`-Daegisj.key=…`, `AEGISJ_KEY` as fallback). The build fails closed when
  the binding is on and no secret is available; the artifact refuses to start without it.
- `AegisClassLoader.derive` now uses a 512-round iterated SHA-256 KDF over
  `domain ‖ seed ‖ owner ‖ saltA ‖ saltB ‖ secret` instead of a one-shot digest.
- `CipherKit.vmKeyMask()`: the 32-bit key of a virtualized method is no longer stored in the
  clear at program bytes 4–7; it is masked with the deployment secret and unmasked by
  `AegisVM.run`.
- `CipherKit.neutralPayloadId(domain, value)`: payload, multi-release and hidden-resource names
  are content-addressed, so the JAR layout no longer discloses the application's package
  structure.
- `CipherKit.sealBootRecord` / `openBootRecord`: the boot record is an authenticated AES-GCM
  ciphertext instead of a brute-forceable single-byte XOR.
- `CipherKit.secretBoundSeed(seed, domain)`: the integer and long constant ciphers are bound to
  the deployment secret.
- `AnalysisResult.reachableClasses`: the trimmer now works on reachability while only classes
  resolved *by name* keep their name, so the main class and the `<clinit>` owners are renamed
  too.
- `IPackager.findMainClass(PassContext)`: the entry point is resolved through the name mapping.
- `RandomSource.buildTag(seed, domain)`: the generated marker/index resources carry a
  non-invertible build tag instead of the seed.
- New test suites: `JnicInspiredHardeningTest`, `RuntimeNameNeutralizationTest`,
  `PayloadSecretBindingTest`, `SiteRegistrationDefenseTest`, `DecompilerTrapPassTest`,
  `StructureLayoutPassTest`, `ProfileYamlParityTest`, `Round2HardeningTest`. The verify
  registry now runs 23 suites.
- `packager.stripSourceResources` (default on): source-code resources (`.java`, `.kt`,
  `.kts`, `.scala`, `.groovy`, `.gvy`, `.gradle`) are removed from the protected artifact.
  An input JAR that ships its own sources would otherwise hand the complete readable
  program to whoever opens the protected JAR.

### Changed
- The main class is renamed like every other class; the real entry point lives only in the
  encrypted boot record.
- Every application package is moved to a neutral, seed-derived package (`x<base36>/`).
- Protector-generated synthetic members are package-private: they no longer enlarge the public
  API surface of a real application class.
- Malformed generic `Signature` attributes live only on dedicated decoy classes, never on a
  real application class.
- The MBA correction coefficient rotates per call site instead of always being `-2`.
- `scripts/verify.ps1` and `scripts/verify-all-jvms.ps1` register the new suites.
- `config/fortress.yaml` now mirrors `Config.applyProfile(FORTRESS)` flag for flag, and the
  FORTRESS profile pins `renamer.flattenPackages = false` (the neutral, seed-derived package
  mapping replaces package flattening).
- The virtualized-method interpreter fails closed with the poison value instead of
  propagating an exception when the program key cannot be recovered.

### Fixed
- The shroud-style `CheckcastNarrowing` / `GhostLocal` / `WideInstruction` transforms inserted
  their instructions *before* the ALOAD/ISTORE anchor and corrupted the stack; the insertion
  point is now after the anchor.
- `FinallyDepthBomb` produced partially overlapping exception ranges that ASM cannot compute
  frames for; only strictly nested ranges are emitted and constructors are skipped.
- `CheckClassAdapter.verify` rejected malformed generic `Signature` attributes; the verifier now
  sanitises them and the structure remapper keeps them unchanged.
- Ghost (`null` outer class) `InnerClasses` entries are rejected instead of written.
- The round-2 offline attack could brute-force the boot-record XOR and recover the protection
  seed; the record is authenticated and secret-bound.
- `NativeFlagParityTest` and `ConfigFlagsTest` looked up payload resources under their old
  name-based path; they now use `AegisClassLoader.payloadResourceName`.

## [1.2.0] - 2026-11-25

### Added
- All 14 previously inert config flags are now wired to real behaviour (environment-bound keys,
  archive-encryption toggle, IV/algorithm-string selection, VM operand encryption/stateful decode,
  overload naming, stack-trace mapping toggle, decoy trimming, honeypots/fake decryptors,
  hide-access, special-caller mismatch, custom BSM descriptor).
- Five new anti-tamper mechanisms: timing anti-emulation, class-load-order attestation,
  stack-frame shape attestation, strict three-layer digest cross-check, native-root attestation.
- Seven new obfuscation families: Collatz/Fibonacci/Fermat/hash predicates, 3-level MBA,
  chained exception regions, mutable-state bogus flow, split strings, 32-bit decoy VM programs,
  opposite-semantics CFG mirrors.
- 4 new test suites (33+45+53+68 checks) and reports under `docs/reports/`.

### Fixed
- PowerShell splitting of `-Dflag=value` in both verify scripts.
- AiHardening regression: MBA destroyed guard shapes; string-splitting broke `IF_ACMPNE`
  identity predicates. Both fixed; 5 predicate shapes now emitted with working runtime.

## [1.1.0] - 2026-11-25

### Added
- Full gap-closing effort: native ChaCha root (Windows DLL + POSIX `.so` via Zig), Soot +
  Byte Buddy backend, bundled adversary harness, annotation-driven configuration,
  ZKM-shaped emitters, hidden-class loader, governor, stateful decoders, and 98-entry
  patch catalogue with 94 emitted shapes (`aegisj --emitted`).
- Anti-AI hardening: per-build confusable identifiers, four+ opaque-predicate families,
  five polymorphic decryptor shapes, unlabelled semantic bait, and an AI-style attack
  simulator that measures recovery before/after hardening.
- Blind challenge: a real FORTRESS JAR was deobfuscated and the exact bypasses were patched
  (hidden seed, per-build randomized package/manifest names, anti-dump guard).
- Verification suite expanded to 14 suites (~450 assertions) including multi-JVM runs on
  HotSpot 21/25, OpenJ9 21 and GraalVM 23.

### Fixed
- `verify.ps1` failed to launch `NativeFlagParityTest` because PowerShell split an unquoted
  `-Dflag=value` argument; both verify scripts now quote it.

## [1.0.0] - 2026-11-22

### Added
- Complete multi-layer pipeline (modules A-I) driven by ordered, deterministic passes.
- `BALANCED`, `HARD` and `FORTRESS` protection profiles with YAML configuration.
- ASM 9.x Tree API pass manager: trimmer, renamer, multi-tier constant encryption,
  reflection/hide-access rewriting, control-flow engine, bytecode virtualizer,
  integrity/anti-tamper injector, bait/decoy generator and packager.
- JDK-only injected runtime (`com.aegisj.rt`) with caller checks, environment guards,
  integrity registry, watchdog, AES-GCM cipher with nonzero key-derived IV, and VM interpreter.
- Adversarial patch catalogue encoding the vendor-specific mitigations from plan.md Part 3.
- Pure-Java verification harness: structural regression, decompiler-resistance heuristic,
  tamper simulation and optional external adversary tool plan.
- Offline PowerShell build and verification scripts, plus plain-Java self-tests.
