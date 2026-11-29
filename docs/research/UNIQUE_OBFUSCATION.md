# AegisJ — Unique / lesser-known obfuscation research (candidate backlog)

> Research subagent deliverable. Date 2026-11-23. **No Java source was modified.**
> Scope: methods that are **not** in the current AegisJ pipeline and that attack the
> *analyst / decompiler / deobfuscator / LLM* rather than relying on textbook renaming or XOR.
> Every claim is either cited to a primary source (URL) or to a `file:line` in this repository.

---

## 0. Method, scope, and the "already implemented" boundary

**Sources consulted.** `docs/plan.md` Parts 1/3; `docs/research/AI_DEOBFUSCATION.md`;
`docs/research/RESIDUAL_GAPS.md`; local AegisJ sources (all `src/main/java/com/aegisj/...`);
the [Recaf obfuscation docs](https://recaf.coley.software/user/obfuscation/zip.html),
[Recaf class-parsing exploitation](https://recaf.coley.software/user/obfuscation/crash.html),
[Recaf native transpiling](https://recaf.coley.software/user/obfuscation/transpiling.html);
[CAFED00D](https://github.com/Col-E/CAFED00D) (the reader Recaf uses to sanitise hostile classes);
[JEP 309 / CONSTANT_Dynamic](https://openjdk.org/jeps/309);
the [OpenJDK JDK-24u commit 8338661](https://github.com/openjdk/jdk24u/commit/e88a3b0574c0a6c6acb5faf7b67674d5b7f0797c)
(proves dead-code stack-map frames verify);
[purplesyringa, "JVM exceptions are weird: a decompiler perspective"](https://readpipe.org/posts/edb2736a-7446-44d4-95bc-745ccfca05c3);
[freeqaz/strip-obf-exceptions](https://github.com/freeqaz/strip-obf-exceptions);
the [obfuscator-list](https://github.com/3000IQPlay/obfuscator-list);
[masxinlingvonta](https://github.com/superblaubeere27/masxinlingvonta),
[JNIC](https://jnic.dev), [JVMTP](https://jvmtp.dev/);
and the JVMS class-file chapters (§4.1, §4.2.2, §4.7.1/3/4/11/16–19, §4.9.1) at
`docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html`.

**What is already present — do not re-invest.** The current pipeline already contains:
XOR/AES constant encryption with caller checks and polymorphic decryptors (`CConstantEncryptor.java`);
two-hop indy and a *single* condy marker (`DReflectionRewriter.java:225-235`,
`CConstantEncryptor.java:689-719`); a real MutableCallSite + SwitchPoint **fixture**
(`zkm/E4Emitter.java:18-22`) but not applied to protected methods; shared fake try/catch
handlers and one "verifier-hostile" edge (`EControlFlowEngine.java:145-183`); an
`HandlerBeforeEnd` **fixture** (`patchemit/GeneralEmitters.java:343-355`); a known-attribute
annotation blob fixture (`GeneralEmitters.java:229-236`); multi-release hardening
(`governor/MultiReleaseHardener.java:54-89`); hidden-class loaders (`rt/AegisHiddenLoader.java`,
`Config.java:156,195`); homoglyph/zero-width naming (`core/Names.java`, `module/ARenamer.java`);
and a native JNI root (`nativebridge/NativeRoot.java`, `Config.java:155,196`).
The anti-AI naming/bait story is treated in `docs/research/AI_DEOBFUSCATION.md`.

**Legality taxonomy used below.**

| Class | Meaning | In this backlog? |
|---|---|---|
| **L** | JVM-legal, verifiable, runs on stock HotSpot; tools may still choke | Yes — U1–U9 |
| **C** | Container-level ambiguity: bytecode legal, ZIP/JAR not strictly spec-clean | Yes, opt-in — U5 |
| **F** | Feasibility only; needs native/toolchain work or is illegal for modern class versions | U10–U11 (no implementation) |

**Cost/benefit ranking** (cost = engineering effort + correctness risk; benefit = added
analyst/AI cost). Rank 1 is the best buy.

| Rank | ID | Technique | Class | Cost | Benefit | New to AegisJ? |
|---:|---|---|:---:|:---:|:---:|:---|
| 1 | U1 | Non-nested, partially-overlapping exception ranges with dead-`ATHROW` handlers | L | Med | **Very high** (proven decompiler failures) | Yes (fixture only today) |
| 2 | U2 | Condy / `ConstantBootstraps.invoke` as an *executable constant pool* + MH-chain guard | L | Low–Med | **High** vs SSVM + offline reimplementation | Yes (only inert marker today) |
| 3 | U3 | SourceDebugExtension / SMAP deception | L | **Low** | Med–High (IDE/LLM misdirection) | Yes |
| 4 | U4 | Junk / redundant StackMapTable frames in reachable and dead code | L | Med | Med–High (breaks ASM structurers) | Yes |
| 5 | U5 | ZIP/JAR structural ambiguity (LFH↔CEN conflict, trailing `/`, duplicate CEN, data descriptors, polyglot prefix) | C | Med | High vs GUI tools/unpackers | Yes |
| 6 | U6 | Structurally valid unknown attributes + annotation noise | L | **Low** | Med | Partly (known-attribute fixture only) |
| 7 | U7 | Constant-pool flood / decoy CP entries (incl. near-collision names) | L | Low | Low–Med (context pressure) | Partly (names only) |
| 8 | U8 | Exotic BSM + SwitchPoint/MutableCallSite morphing on *real* protected methods | L | Med–High | High | Partly (fixture only) |
| 9 | U9 | Multi-release *behavioural* shadowing | L/C | Med | Med | Partly (hardening only) |
| 10 | U10 | Java→LLVM IR→native translation / hidden-class loaders | F | **Very high** | Very high | Feasibility only |
| 11 | U11 | JSR/RET return-address divergence | F | — | — | **Rejected: illegal for v51+** |

---

## U1 — Non-nested, partially-overlapping exception ranges with dead-`ATHROW` handlers

**Rank 1 · Class L · Cost Med · Benefit Very high**

### How it works
The JVM stores exception handlers in a flat `exception_table` of
`(start_pc, end_pc, handler_pc, catch_type)` quadruples. It imposes **no nesting
requirement**: ranges may overlap without nesting, `handler_pc` may lie *before*
`start_pc` or even *inside* the protected range, and the first matching row wins.
An obfuscator emits, on top of the one genuine range, dozens of bogus ranges that
(a) partially overlap each other with *different* handlers, e.g. `[15,34)→37` and
`[23,45)→48` share `[23,34)` but neither contains the other; and (b) target dead,
unreachable `athrow` instructions. To the JVM these are semantic no-ops; to a
decompiler's dominator-based structurer they are fatal.

### Why analysts / AI struggle
Vineflower's `DomHelper.parseGraph` can resolve *multiple-entry* ranges but not
**non-nested, partially-overlapping** ranges with distinct handlers. After preprocessing,
the injected handler blocks cross-protect one another, no block post-dominates the try
region, structuring fails and the method is emitted as `// $VF: Couldn't be decompiled` /
`Statement cannot be decomposed although reducible!`. CFR ignores them but many pipelines
run Vineflower first. `strip-obf-exceptions` reports a real target JAR where this produced
**238 undecompilable methods across 41 of 71 classes**; stripping only the bogus ranges
(dead-`athrow` handlers) reduced failures **238 → 4**, with 0 `VerifyError`s, cross-checked
against CFR and a Krakatau reassembly path. An LLM that receives no source for the
protected method falls back to reading raw bytecode — exactly the W3/context failure
mode described in `docs/research/AI_DEOBFUSCATION.md` §5.

### JVM-legality evidence
- JVMS §4.7.3: `start_pc` < `end_pc`, both valid code indices (end may equal
  `code_length`), `handler_pc` an opcode index, `catch_type` a `Throwable` subclass or 0.
  **No nesting or ordering constraint between rows.**
- purplesyringa (2025): *"JVM imposes no requirements on the nesting structure of those
  regions: for example, it’s possible for two ranges to intersect without one being
  nested in the other, and it’s possible for `target` to be located before `from` or even
  inside the `from`…`to` range."* Real `javac` output already violates the "obvious"
  assumptions (finally-handler region covers its own first instruction).
- HotSpot accepts these tables; the `strip-obf-exceptions` fix rewrites **only** the table,
  leaving frames and maxs valid.

### Implementation feasibility in AegisJ
`module/EControlFlowEngine.java:145-183` is the natural home: it already creates
`protectedStart/protectedEnd/fakeHandler` and two rows sharing labels (lines 178-181).
Change from "two rows sharing *all* labels" to **N staggered rows with distinct handler
labels and distinct catch types**, each handler being a label + `CHECKCAST Throwable; ATHROW`
(or `ASTORE; ALOAD; ATHROW` so a local is live and peephole cleanup cannot remove it).
Because `JarWriter.serialize` recomputes frames (`ingest/JarWriter.java:152-156,250`), the
dead handlers are fine as long as their frame has a single Throwable on the stack — the
same invariant the existing code relies on at lines 163-167. Gate behind a new
`Config.ControlFlow` flag (near `Config.java:129-130`). Add a captor in
`patchemit/GeneralEmitters.java` analogous to `tryCatchRepair()` at lines 343-355 but
with the staggered layout, so the adversarial deobfuscator battery measures the real
effect rather than the existing benign fixture.

### Concrete test idea
Emit a protected method with 6 bogus overlapping rows + 1 real row. Assert:
(1) `java -verify -cp ...` loads it and the regression call returns the correct value;
(2) CFR produces equivalent source but Vineflower/Procyon fail or emit
`MISSING_BLOCK_LABEL` for the method;
(3) running `strip-obf-exceptions` removes exactly the 6 bogus rows and *changes* the
decompiler verdict from failure to success (proving the rows are the cause, not the frames);
(4) `verify/DecompilerResistanceScorer.java` gains a dedicated signal for "handler blocks
with no live outgoing edge".

---

## U2 — Condy / `ConstantBootstraps.invoke` as an *executable constant pool* + MethodHandle-chain guard

**Rank 2 · Class L · Cost Low–Med · Benefit High**

### How it works
JEP 309 added `CONSTANT_Dynamic` (tag 17): resolving an `LDC` of a condy **invokes a
bootstrap method** with `(Lookup, name, Class type, bsmArgs...)` and uses its return value
as the constant. Therefore a constant-pool entry can execute arbitrary Java at first-use
time and can be typed as `Class`, `MethodHandle`, `MethodType`, or a primitive wrapper —
not just `String`. `java.lang.invoke.ConstantBootstraps.invoke` makes an arbitary static
method the bootstrap, so the pool itself is a call graph that never appears in any
`MethodInsnNode`. Layer a MethodHandle chain (`filterReturnValue`, `collectArguments`,
`foldArguments`, `guardWithTest`) on top: the decrypted value is produced by a chain of
combinators with no direct call site.

### Why analysts / AI struggle
Static tools see an `LDC` where they expect a literal and either skip it or try to
evaluate the BSM. There is no `INVOKESTATIC` to grep for, so the "decryptor call shape"
heuristic in `docs/research/AI_DEOBFUSCATION.md` §3 signal 4 does not fire. The OpenJDK
Leyden notes on condensing bootstraps explicitly call this *"unscrambling the egg"*:
*"indy linkage is so flexible and expressive that it can be very difficult to look at a
resulting method handle chain and be confident we understand the environmental
dependencies"* and note condy is harder still because it *"may appear in more places, and
may take on arbitrary types"*. For sandbox emulators this is decisive: the Diobf harness
boots **SSVM from a Java-8 `rt.jar` and hardcodes `getJvmVersion()==8`**
(`docs/plan.md:346-349`), so a class using condy (>= Java 11 constant-pool tag) is a
version/feature the emulator was never built to resolve — it aborts, and with
`continueOnError=false` the entire deobfuscator run dies (`plan.md:336-339`).

### JVM-legality evidence
- JEP 309 / JVMS §4.4.10 (`CONSTANT_Dynamic_info`): tag 17, valid
  `bootstrap_method_attr_index`, `NameAndType` with a **field descriptor**; bootstrap gets
  `Lookup`, name, type, static args; result converted to the declared type. Fully legal
  in class files ≥ 55.0 (AegisJ targets Java 21, `pom.xml:17`).
- `ConstantBootstraps` is a standard JDK class; `SwitchPoint` is specified as being
  implementable over `MutableCallSite` (JDK API docs), so both are ordinary runtime APIs.
- `plan.md:336-339,346-350` documents the SSVM Java-8 emulation boundary and the
  `continueOnError=false` amplification.

### Implementation feasibility in AegisJ
`module/CConstantEncryptor.java:689-719` already emits **one inert condy marker** through
`AegisBSM.condy` (BSM defined at `module/DReflectionRewriter.java:225-235`, which merely
returns its third argument). Generalise it:
1. Add a config flag near `Config.java:98` (`constants.constantDynamic` already exists and
   is currently the on/off switch for the marker).
2. In `CConstantEncryptor`, replace selected `LDC String` / `LDC long` sites with a condy
   whose BSM is `ConstantBootstraps.invoke` (or a renamed local copy) that calls the
   existing decryptor `s/sc/i/j` with the ciphertext as a BSM argument; pass a
   per-call-site salt in the `name` component. The BSM returns the plaintext typed as
   `String`/`long`.
3. In `DReflectionRewriter.rewriteSite` (`module/DReflectionRewriter.java:248-...`) add a
   `MethodHandle` combinator chain for the decryptor so no direct call remains.
4. Keep the existing inert marker as a decoy; the *real* condy should use a per-build
   randomised BSM name/descriptor (ties into GAP-01/P1 in `AI_DEOBFUSCATION.md`).
**Caveat:** the BSM must still work under the integrity/caller-check guards — route the
`Lookup` argument into the existing `callerIs()` logic instead of bypassing it.

### Concrete test idea
Build a fixture whose only way to compute `checkLicense`'s boolean is an `LDC` condy with
`ConstantBootstraps.invoke`. Assert (a) HotSpot returns the correct value; (b) `javap -v`
shows tag 17 and a `BootstrapMethods` entry, but no `INVOKESTATIC` of the decryptor in
that method; (c) the bundled `tools/adversary` SSVM probe (already invoked at
`verify/VerificationHarness.java:85`) reports `ABORTED` with a Java-8/condy-related
exception; (d) an LLM summariser given only CFR output cannot identify the decryptor.

---

## U3 — SourceDebugExtension / SMAP deception

**Rank 3 · Class L · Cost Low · Benefit Med–High**

### How it works
JSR-45 defines the `SourceDebugExtension` attribute (JVMS §4.7.11, class-file version ≥
49.0). Its content is an SMAP — a sectioned text map (`SMAP`, `*S`, `*F`, `*L`, `*E`,
`*D` with `STRC`, `LSRC`, `SJG` line sections) that tells a debugger/IDE how bytecode
lines map to *non-Java* source files. The JVM **does not interpret it at all**: JVMS says
there may be at most one and the bytes are ignored by the VM. An obfuscator can therefore
ship an arbitrary, large, self-consistent SMAP that claims the protected method came from
`com/acme/ObsoleteShim.java` lines 1–12, or from a JSP/Scala/Kotlin stratum with dozens of
invented files — while `SourceFile` and `LineNumberTable` (already stripped/scrambled by
`ARenamer`, `Config.java:67-68`) tell a different story.

### Why analysts / AI struggle
IDE-backed decompilers (IntelliJ/FernFlower) and stack-trace translation tools prefer SMAP
line info when present; an analyst following the debugger sees a plausible but wrong
source file and line numbers, and breadcrumbs that point at a decoy class. LLM pipelines
that ingest decompiler comments and file names as semantic anchors (`AI_DEOBFUSCATION.md`
§3 signal 7) get a second, contradictory "provenance" channel. Because the attribute is
ignored by the JVM, there is no runtime behaviour to contradict it — only other metadata.
This is a cheap force multiplier for the existing `SemanticBaitPass` story, but unlike that
pass it is not self-labelled `AEGISJ-*`/`TEST-ONLY BAIT` (the self-labelling problem in
`docs/research/RESIDUAL_GAPS.md` GAP-14).

### JVM-legality evidence
- JVMS §4.7.11: `SourceDebugExtension` is an **optional** attribute of `ClassFile`;
  "There may be at most one SourceDebugExtension attribute"; its bytes are not used by
  the JVM. Introduced in class-file 49.0 / Java 5.
- JVMS §4.7.1: JVMs must silently ignore attributes they do not recognise — and this one
  it recognises but does not act on. No verifier impact.
- JSR-45 is the standard specifying the SMAP structure (used by JSP, Kotlin, Scala — see
  the Haxe JSR-45 issue and Kotlin/Scala debugging discussions).

### Implementation feasibility in AegisJ
ASM exposes it directly: `ClassNode.sourceDebug` (a `String` holding the SMAP text) is
written by `ClassWriter.visitSource`. Add a small pass between `ARenamer` and
`CConstantEncryptor` in `core/PassManager.java:32-45`, or fold it into
`module/ARenamer.java:720-758` where `SourceFile`/line numbers are already handled.
Generate the SMAP from `RandomSource.forPass("smap", ...)` with per-build random file
names and line ranges; optionally point `*S` strata at decoy classes created by
`HBaitDecoyGenerator`. Gate with a new `Config.Renamer.smapDecoy` flag near
`Config.java:67-71`. **Zero verifier risk** — no bytecode changes.

### Concrete test idea
Inject an SMAP claiming `// com/acme/LegacyUiShim.java:40` for the real license-check
method. Assert: `javap -v` shows the `SourceDebugExtension` bytes; the class loads and
regression passes; IntelliJ/CFR stack-trace translation reports the decoy file line; and
the `META-INF/aegisj/source-map.json` story resource produced by
`module/SemanticBaitPass.java` can be made *consistent* with the SMAP (closing the
inconsistency noted in `RESIDUAL_GAPS.md` §2 item 6).

---

## U4 — Junk / redundant StackMapTable frames in reachable and dead code

**Rank 4 · Class L · Cost Med · Benefit Med–High**

### How it works
Since Java 6 the verifier is a single linear pass: every instruction that does not follow
its predecessor must carry a stack-map frame, *even if it is unreachable*. This means an
obfuscator can legitimately pepper a method with extra `F_SAME`/`F_APPEND` frames at
arbitrary instruction boundaries, including long runs of unreachable code. Frames are
basic-block boundaries for ASM's tree model and for decompiler structurers; dozens of
spurious ones split blocks, inflate the instruction list with `FrameNode`s and can drive
`Analyzer`/`SourceInterpreter` based deobfuscators into wrong merges or exceptions.

### Why analysts / AI struggle
Deobfuscators built on `SequenceMatch` skip only `FrameNode`, `LabelNode` and
`LineNumberNode` (`plan.md:340-342`), so frames alone don't break them — but decompilers
that build a CFG from frame boundaries do. LLMs reading decompiled output see a method
fragmented into many labelled blocks and `MISSING_BLOCK_LABEL`s, which degrades the
context-length and structure-recovery behaviour documented in `AI_DEOBFUSCATION.md` §5.
Combined with U1's dead handlers, frames provide the type-correct entry states that let the
bogus exception ranges survive verification.

### JVM-legality evidence
- JVMS §4.7.4 defines the frame types and requires frame offsets to be increasing and to
  point at opcode boundaries; it does **not** require a frame to be at a "necessary"
  location. Extra frames are tolerated.
- HotSpot bug/commit **8338661 "StackMapTable is invalid if frames appear in dead code"**
  (`openjdk/jdk24u@e88a3b0`, 2024-08-21) adds a test `testDeadCodeCountersWithCustomSMTA`
  that builds `lconst_0; lreturn;` followed by dead code with two *custom* frames in dead
  code and asserts `ClassFile.of().verify(bytes)` is empty — i.e. **dead-code frames
  verify successfully**. It also teaches `StackCounter` to seed `maxStack` from frame
  contents, confirming frames are first-class inputs to verification.
- ASM's `COMPUTE_FRAMES` replaces unreachable code with `nop...athrow` precisely to give it
  a valid frame (StackOverflow answers by Holger / Rafael Winterhalter), confirming
  unreachable code is legal but needs a frame.

### Implementation feasibility in AegisJ
Two insertion points, both delicate:
1. **Tree-level:** `module/EControlFlowEngine.java` after line 190 (`mn.instructions.insert(head)`
   / `add(tail)`), append `FrameNode`s (e.g. `F_SAME`) in dead code and at selected reachable
   boundaries. Requires manual `maxStack`/`maxLocals` correctness.
2. **Byte-level post-processing:** `ingest/JarWriter.java:152-156` currently uses
   `WorkspaceClassWriter` with `COMPUTE_FRAMES|COMPUTE_MAXS` (line 250), which **discards
   manually inserted FrameNodes**. Therefore U4 must either (a) add a "preserve frames"
   serialisation mode — `new ClassWriter(COMPUTE_MAXS)` plus explicit frame writes — or
   (b) patch the emitted `StackMapTable` attribute bytes after `serialize(...)`. Option (b)
   is safer for the rest of the pipeline (integrity digests must then be computed on the
   final bytes: see `JarWriter.java:112-117`). Add a `Config.ControlFlow.junkFrames` flag
   near `Config.java:130`.

### Concrete test idea
Take a trivial `int f(){return 1;}` class, append 30 dead `nop`s with `F_SAME` frames and
verify with `java -Xverify:all` plus `VerificationHarness.verify(...)`; assert: class loads,
`javap -v` lists 30+ frames, ASM `ClassReader(..., EXPAND_FRAMES)` yields the same count,
and jadx/CFR emit at least one additional label or `MISSING_BLOCK_LABEL` versus the
unmodified class. Also assert `strip-obf-exceptions`-style tools that rewrite the table
leave frames untouched (U1 composability).

---

## U5 — ZIP/JAR structural ambiguity (LFH↔CEN conflict, trailing `/`, duplicate CEN, data descriptors, polyglot prefix)

**Rank 5 · Class C (opt-in) · Cost Med · Benefit High vs tooling**

### How it works
A JAR is a ZIP, and the JVM has **four different readers** with different trust models:
`java -jar` (libzip, reads the Central Directory backwards), `ZipFile` (pure Java since 9),
`ZipInputStream` (streams Local File Headers forwards), and `FileSystem`/zipfs (skips
directories). Recaf documents the resulting abuse surface:
- Central Directory wins over Local File Header for names → LFH can be junk;
- neither size field is trusted by libzip — it scans to the next `PK..` header, so
  `(un)compressed size` and CRC can be bogus/zero;
- an entry name ending in `/` makes `ZipEntry.isDirectory()` true (or is silently dropped
  by libzip) while still containing full class bytes → tools show a folder;
- multiple CEN records can point at one LFH → extractors duplicate the entry;
- a JAR can have leading junk (image/EXE) → polyglot; a `ZipInputStream` user can read a
  file with **no** CEN/EoCD at all, which most tools refuse;
- general-purpose bit 3 (data descriptor) legitimately leaves LFH sizes at zero with a
  descriptor after the data.
`ambien`'s "RedHerring" prepends a fake JAR; `Paramorphism` used duplicate names and the
fake-directory trick; `Binscure` was known for ZIP tricks (`obfuscator-list`).

### Why analysts / AI struggle
Different tools in the analyst's pipeline see **different archives**. `java -jar` runs the
real class; Recaf/WinRAR/7-Zip show the fake one; an AV or unpacker that scans only the CEN
misses the payload entirely (ClamAV issue #1894 shows a duplicate/overlapping CEN record
making the whole archive scan as `CL_CLEAN`). An LLM agent's first "Observe" step
(`AI_DEOBFUSCATION.md` §4 step 0: `unzip -l`) yields the wrong inventory and it may build
its whole plan on decoy classes.

### JVM-legality evidence
- The bytecode itself is unchanged and verifies; only the container is ambiguous.
- ZIP spec allows duplicate entry names; JDK enhancement **JDK-8355940** explicitly says
  "`ZipOutputStream` does not allow creating a ZIP/JAR with duplicate entry names,
  **the ZIP specification does allow it**" and adds `jar --validate` warnings for
  duplicate names, LOC/CEN order mismatch, and non-compliant names — i.e. the runtime
  deliberately does **not** guarantee a single interpretation. Use is therefore
  *unspecified behaviour*, not a verifier violation.
- Recaf documentation (primary source above) confirms each reader's behavior and that
  Recaf must offer three parsing strategies to cope.
**Risk:** this is the one class here that can break honest tooling. Keep it **off by
default**, always smoke-test `java -jar` + the regression suite, and record the chosen
strategy in the report.

### Implementation feasibility in AegisJ
The in-memory `Workspace` (`ingest/Workspace.java:11-16`) is a `Map<String,byte[]>`, so it
**cannot represent duplicate names or LFH/CEN divergence** — this must be a final
byte-level stage. `ingest/JarWriter.java:119-127` writes via `JarOutputStream` and
`writeEntry` (`:158-165`) with DEFLATED and fixed timestamps. Add a
`config.packager.zipAmbiguity` flag (`Config.java:190-198`) and, when enabled, post-process
the produced JAR bytes in a new `governor/ZipAmbiguator` invoked from
`JarWriter.write` **after** the stream is closed: rewrite selected CEN names to add a
trailing `/`, zero selected LFH size/CRC fields, add one duplicate CEN→LFH pointer for a
decoy class, and optionally prepend a polyglot prefix (adjusting CEN offsets). Coordinate
with `FlagWiring.addRawDigests` (`JarWriter.java:112-117`) so checksums cover the final
bytes. `JarIngestor.java:97-103` currently treats `.class` outside `META-INF/` as
transformable — a trailing `/` would make a class look like a resource to a re-ingest;
document that this is intentional.

### Concrete test idea
Build two JARs from the same classes: clean and ambiguated. Assert:
(1) `java -jar clean.jar` and `java -jar ambig.jar` produce identical regression output;
(2) `jar --validate ambig.jar` reports the expected warnings (proving the divergence exists);
(3) `new ZipFile(...)` / `new ZipInputStream(...)` / zipfs enumerate **different** entry
sets, with at least one decoy-only entry in one view;
(4) Recaf's three parsing strategies resolve to different class lists;
(5) `AdversaryRunner`'s tool discovery (`adversary/ToolDiscovery.java`) still reaches the
real class under at least one strategy (fail-closed check).

---

## U6 — Structurally valid unknown attributes + annotation noise

**Rank 6 · Class L · Cost Low · Benefit Med**

### How it works
JVMS §4.7.1 requires the JVM to **silently ignore any attribute it does not recognise**.
An obfuscator can attach custom attributes (at class/field/method/Code level) with a valid
`attribute_name_index` + `attribute_length` + arbitrary payload: decoy "source" blobs,
fake provenance, megabyte-scale padding, or binary data that looks like a key to a string
scanner. ASM carries these as `Attribute` objects in `ClassNode.attrs` and writes their
`content` verbatim. Separately, annotation attributes (`RuntimeVisibleAnnotations`,
`RuntimeInvisibleAnnotations`, `RuntimeVisibleTypeAnnotations`, `AnnotationDefault`) can be
structurally valid yet carry surprising values: element descriptors naming classes that
do not exist in the JAR, deeply nested annotation arrays, duplicate-looking element names,
or very large `array_value` payloads. `AegisJ` already has a tiny version of this: the
`P13KnownAttribute` fixture uses a *known* attribute so `UnknownAttributeClean` ignores it
(`patchemit/GeneralEmitters.java:229-236`) — the new idea is to use genuinely unknown,
validly structured attributes on **protected** classes and to make the annotation values
large/inconsistent rather than a 256-char marker.

> Honest boundary: **duplicate** annotation attributes, `Code` on a field, EOF-truncated
> attributes and forward-versioned classes are what CAFED00D strips (its README lists
> `setDropDupeAnnotations`, `setDropEofAttributes`, `setDropForwardVersioned`). Those are
> *illegal or crasher* shapes and are **excluded** here; only well-formed unknown
> attributes and structurally valid annotation values are recommended.

### Why analysts / AI struggle
Tools that parse all attributes strictly (rather than skipping unknown ones) throw or
desynchronise; CAFED00D exists precisely to sanitise this, but sanitisation *removes*
evidence an analyst might want and adds a preprocessing step many scripts omit.
Annotation values are rendered by decompilers as Java annotations near the top of a class,
so an LLM treating them as documentation ("`@Developers Note: real check removed`") can be
misled — the M3 misdirection failure mode from `AI_DEOBFUSCATION.md` §5. Large array values
also consume context.

### JVM-legality evidence
- JVMS §4.7.1: *"A Java virtual machine implementation is required to silently ignore any
  or all attributes in the attributes table ... that it does not recognise."*
- JVMS §4.7.16–19: annotation `type_index` must point to a UTF-8 field descriptor denoting
  a class type; the spec requires **structural validity**, not that the annotation class
  be present or loadable. (Caveat: reflective `getAnnotations()` on such a class may throw
  `TypeNotPresentException` — keep these annotations invisible and off classes the app
  reflects over.)
- Recaf `crash.html` confirms the category and that CAFED00D is the mitigation.

### Implementation feasibility in AegisJ
Add a small pass next to `AnnotationPass` (`annotations/AnnotationPass.java`) or as an
option on `module/HBaitDecoyGenerator`. For unknown attributes: create
`new Attribute(randomName)` instances, set their public `content` byte[], and add to
`cn.attrs` / `mn.attrs`. For annotations: append `AnnotationNode`s with descriptor strings
built from a per-build random prefix (avoid the self-identifying `Lcom/aegisj/...` used in
`GeneralEmitters.java:233,338`) and nested `AnnotationNode`/array values. Gate with
`Config.Bait.structuralAttributes` near `Config.java:175-188`. No frame/bytecode changes,
so `JarWriter` serialisation needs no change.

### Concrete test idea
Attach one unknown attribute with a 64 KiB payload and one invisible annotation naming a
non-existent type to a protected class. Assert: `java -cp ...` loads and runs the class;
`javap -v` shows both; ASM `ClassReader` accepts them; a strict parser (or an intentionally
naive script) throws; Recaf with CAFED00D strips them and still decompiles; and reflection
over *other* annotations on that class is unaffected.

---

## U7 — Constant-pool flood / decoy CP entries (incl. near-collision names)

**Rank 7 · Class L · Cost Low · Benefit Low–Med**

### How it works
`constant_pool_count` is a `u2`, so a class may hold up to **65,535** entries (JVMS §4.1).
An obfuscator fills most of them with unreferenced `CONSTANT_Utf8`/`CONSTANT_Class`/
`CONSTANT_NameAndType` entries that look like interesting API names, decryptor names,
endpoints or configuration keys, plus near-collision identifiers (`l`/`1`, `O`/`0`,
Cyrillic `О`, zero-width joiners). Tools that enumerate the pool to build an inventory or
string-scanners that grep `javap -v` output now drown in plausible decoys; LLM context is
consumed before the real logic is reached.

### Why analysts / AI struggle
Ostorlab-style signature inventories weight descriptors/constants/CFG
(`AI_DEOBFUSCATION.md` §4 step 3); a flooded pool corrupts those features. Near-collision
names are bytecode-legal but hard to distinguish in monospace decompiler output. The
benefit is smaller than U1–U3 because a competent analyst ignores unreferenced entries
and this does not stop semantic recovery (per [S2]/[S5] in that report).

### JVM-legality evidence
- JVMS §4.1: 16-bit `constant_pool_count` → 65,535-entry ceiling; unused entries are
  permitted (the verifier only validates entries that are referenced).
- JVMS §4.2.2 unqualified-name rules forbid only `. ; [ /` (and `< >` for non-special
  method names); homoglyphs and zero-width code points are legal — already exploited in
  `core/Names.java` and `module/ARenamer.java`.
- Cap at ~60k entries and watch `Code` 64 KiB limits / class size; HotSpot allocates the
  pool eagerly, so this has a real memory/startup cost — keep it opt-in.

### Implementation feasibility in AegisJ
A post-pass on each `ClassNode` cannot easily add raw CP entries through the tree API
(unreferenced entries may be dropped). Best place is a byte-level post-processor on the
output of `JarWriter.serialize` (`ingest/JarWriter.java:152-156`): append N `CONSTANT_Utf8`
entries and bump `constant_pool_count`, preserving all existing indices. Do this in the
same helper as U5/U4 if a "final bytes" stage is introduced. Reuse `core/Names.java`
confusables and `RandomSource.forPass("cpflood", ...)` for deterministic near-collisions.
Flag: `Config.Bait.constantPoolFlood` near `Config.java:175-188`.

### Concrete test idea
Flood one class to 60k entries. Assert: class loads, `javap -v` shows 60k+, a keyword
scanner reports >100 false-positive "decryptor/endpoint" strings, and HotSpot startup
memory overhead stays under a declared budget. Verify the obfuscator's own
`DecompilerResistanceScorer` does not award points merely for pool size (GAP-13).

---

## U8 — Exotic BSM + SwitchPoint/MutableCallSite morphing on *real* protected methods

**Rank 8 · Class L · Cost Med–High · Benefit High**

### How it works
`zkm/E4Emitter.java:18-22` already builds a genuine SwitchPoint + MutableCallSite, but only
as a demo class under `zkm/fx/`. The unique step is to route **selected real calls** in
protected methods through an `invokedynamic` whose BSM returns a `MutableCallSite` guarded
by a `SwitchPoint`; at runtime the target is invalidated and retargeted between several
semantically equivalent implementations (e.g. the real decryptor and a decoy that returns
the same value for valid input but poison for an emulator). Combine with a custom BSM
descriptor and `MethodHandle` combinators so vendor deobfuscators keyed on
`(Lookup,String,MethodType)CallSite` or 3/4-Object descriptors miss the pass entirely
(`plan.md:598-620`, patches Q6/Q7).

### Why analysts / AI struggle
The call target is not present in the bytecode at all; it is a runtime object graph.
Vendor cleanups delete methods with fixed descriptors, so a custom descriptor protects both
the BSM and the real target. The `plan.md:622-641` "universal" passes cannot fold a target
that genuinely changes. LLMs see `invokedynamic` and typically render raw bootstrap calls,
which is a high-confidence "obfuscation here" signal — but not a recoverable value.

### JVM-legality evidence
- JVMS §4.7.23 `BootstrapMethods` + §6.5 `invokedynamic`: arbitrary static BSM with
  `(Lookup, String, MethodType, args...)` returning a `CallSite`. Legal since Java 7.
- JDK API: `CallSite` is sealed with `ConstantCallSite`, `MutableCallSite`, `VolatileCallSite`;
  `SwitchPoint.guardWithTest` and `invalidateAll` are specified public APIs (JDK docs quoted
  in the research above).
- `plan.md:404-407` already recommends E4 as a counter to fixed-point flow cleaners.

### Implementation feasibility in AegisJ
`Config.Reflection` already has `bsmArity`, `customBsmDescriptor`, `twoHopIndy`,
`dummyBsmArgs` (`Config.java:115-120`) and `Config.ControlFlow.e4CallSiteMorphing`
(`:141`). Wire a new path in `module/DReflectionRewriter.rewriteSite` (`:248-...`) that,
when `e4CallSiteMorphing` is set for a site, emits the E4 BSM shape (reuse
`zkm/E4Emitter.java:72-120` as a template but with per-build randomised names/descriptor)
instead of the current `ConstantCallSite` builder at `DReflectionRewriter.java:213-218`.
Because frames are recomputed by `JarWriter`, the extra stack values in the BSM must be
typed consistently.

### Concrete test idea
Pick a `String.valueOf` or decryptor call site; assert HotSpot gets the right value across
1000 invocations spanning at least one `SwitchPoint.invalidateAll`; `javap -v` shows an
`invokedynamic` with a nonstandard BSM descriptor; the ZKM-27 and Diobf call-site cleanup
stages (`plan.md:598-620`) report `changed=0` for that method; and SSVM aborts on the
morphing BSM.

---

## U9 — Multi-release *behavioural* shadowing (extension of existing hardening)

**Rank 9 · Class L/C · Cost Med · Benefit Med**

### How it works
JEP 238 multi-release JARs place version-specific classes in
`META-INF/versions/N/...` with `Multi-Release: true` in the manifest; the JVM selects the
highest `N` ≤ its version. `MultiReleaseHardener` currently only re-encrypts/hardens those
copies. The unique twist is to make the base and versioned classes **structurally different
but semantically equivalent** (e.g. base class uses U1/U4 shapes, versioned class uses U2
condy), so a static analyst who opens "the" class with a tool that ignores `Multi-Release`
sees a different protection scheme than the JVM actually executes. A decoy versioned entry
for a *non-existent* future version (e.g. `versions/99/`) is visible to inventory tools but
never loaded.

### Why analysts / AI struggle
Tool disagreement again: zipfs/`jar tf` list the entries, but only a manifest-aware reader
resolves the active class. An LLM that summarises the base class misdescribes the executed
code. Note that `docs/research/RESIDUAL_GAPS.md` §2 item 17 flags multi-release hardening
as present but not exercised by default — this is cheaper to exercise than to invent.

### JVM-legality evidence
JEP 238 + `JarWriter.java:85-95,190-214` manifest handling; `MultiReleaseHardener.java:44-48`
already recognises `META-INF/versions/N/**` (and packed `aegisj-payload/mr/N/**`). Each
versioned class is individually valid; selection is a specified JVM behaviour.

### Implementation feasibility in AegisJ
Extend `governor/MultiReleaseHardener.apply` (`MultiReleaseHardener.java:121-187`) so the
versioned copy receives a *different* transform set from the base copy (e.g. condy for the
base, junk frames + overlapping handlers for the versioned). Add an opt-in flag
`Config.Packager.mrShadowing` near `Config.java:197`. Ensure `JarWriter` keeps the
`Multi-Release` manifest attribute — currently `mergeManifest`/`buildManifest`
(`JarWriter.java:167-214`) preserve main attributes from the workspace.

### Concrete test idea
Ship a class with both a base and a `versions/17/` copy; on Java 21 run the regression and
assert the versioned body executed (via a sentinel); static tools that ignore the manifest
report the base body; the `versions/99/` decoy appears in `jar tf` but never loads.

---

## U10 — Java→LLVM IR / native translation and hidden-class loaders (feasibility only — DO NOT implement here)

**Rank 10 · Class F · Cost Very high · Benefit Very high**

### How it works
`masxinlingvonta` (superblaubeere27) compiles Java bytecode to LLVM IR and native code for
obfuscation; `radioegor146/native-obfuscator` converts `.class` to `.cpp` for JNI;
`J2CC`/`JNIC`/`JVMTP` translate selected methods to C/C++ and relink them through JNI, so
the original method body no longer exists in the class file. From there LLVM passes or
commercial VM protectors (VMP/Themida) can be applied. Hidden-class loaders
(`Lookup.defineHiddenClass`, already present as `rt/AegisHiddenLoader.java`) can then load
the remaining Java logic from encrypted bytes that never appear as a JAR entry.

### Why analysts / AI struggle
Recaf's own docs: native reversing needs IDA/Ghidra and a completely different skill set;
there is no Java source or bytecode to decompile. BAR 2026 showed agents can still dump
unpacked memory and write emulators for custom VMs, so this raises cost rather than
eliminating it (`AI_DEOBFUSCATION.md` §5).

### JVM-legality / feasibility evidence
- `obfuscator-list` entries for Masxinlingvonta, JNIC, JVMTP, native-obfuscator,
  JarShield, Virbox confirm the approach is deployed; JNIC supports Java 8+ and all Java
  language features.
- AegisJ already has the *hooks*: `Config.Virtualizer.nativeInterpreter`/`hiddenClassPayload`
  (`Config.java:155-156`), `Config.Packager.nativeBootstrap`/`customClassLoader`
  (`:195-196`), `Config.NativeConfig` (`:54-59`), `nativebridge/NativeRoot.java`, and a
  `native/` directory.
- **Why not here:** cross-compilation, JNI ABI correctness, platform matrix, and the
  "no native engines installed" environment constraint (global AGENTS.md). Per
  `docs/LIMITATIONS.md` this is a Phase-3/4 item. Recommended next step: a **design note**
  only — choose method granularity, JNI signature marshalling, and how integrity digests
  cover native payloads; do not add Java source in this work stream.

### Concrete test idea (future, not this repo)
Translate one `checkLicense` method to native via a prototype transpiler, assert byte-for-byte
I/O equivalence on 10k inputs, confirm `javap` shows only a `native` stub, and confirm an
LLM given the JAR cannot state the license algorithm.

---

## U11 — JSR/RET return-address divergence — REJECTED for modern class files

**Rank 11 · Class F · Cost — · Benefit —**

### How it works / why it would help
`jsr`/`ret` return-address subroutines historically produced ambiguous dataflow that
`JsrInliner` and ASM's `getVarUsages` mishandle (a `RET` target stored by `ASTORE` looks
unused and gets replaced by `POP`; multiple `RET`s or a shared entry make adapters throw).
`PatchCatalog.java:183,209-215,239-243,488-491` records exactly these adversary patches —
but also records the blocker.

### JVM-legality evidence (rejection)
JVMS §4.9.1: *"If the class file version number is 51.0 or above, then instances of
instructions using the `jsr`, `jsr_w`, or `ret` opcodes must not appear in the `code`
array."* AegisJ emits Java 21 class files (major 65). Downgrading to ≤50 would forfeit
condy, indy-based features, `StackMapTable`, modules and records. **Therefore this is not a
legal option for this codebase** and is listed only to close the candidate area. The legal
substitute is U1 + U4 (exception edges and junk frames) which reproduces the
"unreachable-but-verifier-visible" confusion without forbidden opcodes.

### Implementation feasibility / test idea
None — do not implement. If a future build deliberately targets class-file 50, add a
dedicated verifier test first; otherwise treat any `JSR`/`RET` in output as a build failure
in `verify/VerificationHarness.java`.

---

## 12. Cross-cutting notes and interactions

- **Ordering:** U3/U6 are pure metadata and can be applied anywhere before `JarWriter.write`.
  U1/U4/U7/U8 touch bytecode/frames and must run before integrity sealing
  (`JarWriter.java:112-117` computes raw digests over final bytes). U5 is strictly last,
  after all digests.
- **Verifier-first discipline:** every L-class candidate must pass `java -Xverify:all` and
  `VerificationHarness.verify` (`verify/VerificationHarness.java:34-72`) before any
  resistance score is considered. `RESIDUAL_GAPS.md` GAP-01/02/03 must be fixed first,
  otherwise the harness cannot honestly measure whether U1–U9 worked.
- **Composition:** U1 + U4 are mutually reinforcing (frames give the bogus handlers valid
  entry states). U2 + U8 compound against SSVM. U5 + U3 compound against the LLM's
  inventory/Observe step.
- **Self-identification:** all injected names/resources must come from
  `RandomSource.forPass(...)`, not fixed `aegisj` prefixes (`RESIDUAL_GAPS.md` GAP-16),
  or an LLM will cluster and neutralise these tricks with a single grep.
- **Legal baseline reminder:** per `plan.md` §0, these are cost-raisers, not unbreakable;
  an attacker with execution can still dump decrypted values. The goal is to maximize cost
  across static, deobfuscator, emulator and LLM attack surfaces simultaneously.

---

## 13. Source index

1. Recaf — Jar/Zip obfuscation: https://recaf.coley.software/user/obfuscation/zip.html
2. Recaf — Class parsing library exploitation: https://recaf.coley.software/user/obfuscation/crash.html
3. Recaf — Java to native obfuscation: https://recaf.coley.software/user/obfuscation/transpiling.html
4. CAFED00D (obfuscation-resilient class reader): https://github.com/Col-E/CAFED00D
5. JEP 309 — Dynamic Class-File Constants: https://openjdk.org/jeps/309
6. OpenJDK 8338661 — dead-code StackMapTable frames verify: https://github.com/openjdk/jdk24u/commit/e88a3b0574c0a6c6acb5faf7b67674d5b7f0797c
7. purplesyringa — JVM exceptions are weird (decompiler perspective): https://readpipe.org/posts/edb2736a-7446-44d4-95bc-745ccfca05c3
8. freeqaz/strip-obf-exceptions (238→4 result): https://github.com/freeqaz/strip-obf-exceptions
9. JDK-8355940 — `jar --validate` duplicate/order issues: https://bugs.openjdk.org/browse/JDK-8355940
10. ClamAV #1894 — duplicate/overlapping CEN makes archive unscanned: https://github.com/Cisco-Talos/clamav/issues/1894
11. JSR-45: https://jcp.org/en/jsr/detail?id=45 ; JVMS §4.7.11: https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html
12. OpenJDK Leyden — Condensing Indy Bootstraps ("unscrambling the egg", condy complexity): https://openjdk.org/projects/leyden/notes/04-condensing-bootstraps
13. obfuscator-list: https://github.com/3000IQPlay/obfuscator-list
14. masxinlingvonta: https://github.com/superblaubeere27/masxinlingvonta ; JNIC: https://jnic.dev ; JVMTP: https://jvmtp.dev/
15. ASM 4 guide / StackOverflow (unreachable code needs frames; COMPUTE_FRAMES replaces with nop+athrow): https://asm.ow2.io/asm4-guide.pdf
16. AegisJ local: `docs/plan.md` Part 1 §0, Part 3 §3.0/3.1/3.2; `docs/research/AI_DEOBFUSCATION.md`; `docs/research/RESIDUAL_GAPS.md`; all `file:line` citations above.
