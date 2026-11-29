# AegisJ — Residual Gaps (auditor report)

> Independent audit of `docs/plan.md` Parts 2–4, `docs/GAP_CLOSING_REPORT.md`,
> `docs/LIMITATIONS.md`, the Java sources under `src/main/java/com/aegisj`, and the
> bundled adversary harness. Deliverable of the auditor subagent. No Java source was
> modified; the only project file written is this document.

## Snapshot, method, and an important caveat

- **Snapshot:** 2026-11-23, ~17:45 local. The checked-in proof artifact is
  `tools/adversary/proof/protected.jar` (45,902 bytes, built 16:22, report claims
  `analysis.classes=1`, `constants.strings=2`, `stateful.skipped=1`).
- **Moving target:** during this audit other agents were editing
  `Config.java`, `ARenamer.java`, `EControlFlowEngine.java`,
  `HBaitDecoyGenerator.java`, `CConstantEncryptor.java`, and adding
  `AiHardeningPass.java` / `SemanticBaitPass.java`. Line numbers below were re-checked
  with `grep` immediately before writing. Where a gap was being closed mid-audit it is
  marked **IN FLIGHT** and stated precisely rather than declared "missing".
- **Verification rule:** every claim below is backed by a source line, a generated
  artifact, or a command whose output is quoted in the [Verification log](#verification-log).
  Nothing is inferred from the plan documents alone.
- **Threat model:** an analyst with an LLM that can read this repository, decompile the
  JAR, and run the harness.

## Executive summary

The protection pipeline itself is broad and mostly real. The most serious residual
problem is **not** a missing obfuscation trick — it is that the *evidence of protection*
is currently bogus:

1. The checked-in adversary report passes because **every external tool was given a
   non-existent path** (`NoSuchFileException`), not because the JAR resisted analysis.
2. Even when the path is fixed, the verdict ignores 16 `DETECTED` findings and 14
   `WRONG_CONSTANT` findings, and gating is done by a keyword-counting heuristic that
   labels 889-character, 12-readable-marker decompiled Java as "UNREADABLE".
3. Keys, markers, decoy names, and even the full symbol map are either embedded in the
   artifact or derivable from this public source tree, so an LLM can bypass most of the
   deception layer without executing anything.

A secondary theme: many configuration knobs exist but are inert, clobbered by profile
application, or only active for a narrow subset (strings-only polymorphism, 7-bit VM ISA,
static-int methods only).

---

# 1. Ranked gap list

## Critical

### GAP-01 — The adversary "PASS" is false: no external tool ever opened the artifact

**Severity:** Critical.
**Evidence:**
- `tools/adversary/reports/protected-adversary.latest.json:8` sets
  `workDir = ...\AegisJ\tools\adversary`, while every command (lines 11–33) passes the
  *relative* string `tools\adversary\proof\protected.jar`.
- The process CWD is the reports directory: `src/main/java/com/aegisj/adversary/AdversaryRunner.java:178`
  (and 223, 336, 387, 426, 463, 496) calls `ProcessRunner.run(cmd, ..., work)` where
  `work` is `adv/reports/<stem>-<stamp>` (`AdversaryRunner.java:70`), and
  `src/main/java/com/aegisj/adversary/ProcessRunner.java:20` sets
  `builder.directory(workDir.toFile())`.
- The relative path therefore resolves to
  `...\tools\adversary\reports\<stamp>\tools\adversary\proof\protected.jar`.
  `Test-Path` on that nested path is `False`; the real JAR exists at the project root
  (`Test-Path tools\adversary\proof\protected.jar` → `True`).
- Tool outputs in the report: CFR `"No such jar file"`, jadx `"File not found C:\...\reports\<stamp>\tools\adversary\proof\protected.jar"`,
  Procyon `"FileNotFoundException"`, ZKM/diobf/java-deobfuscator/SSVM/dumper
  `"NoSuchFileException"`.
- Re-running with an **absolute** path produced `16 detected, 5 aborted, 14 wrong
  constants, 0 readable`; with the relative path as checked in it produces
  `0 detected, 19 aborted, 0 wrong constants, 0 readable -> verdict PASS`.

**Why it helps an attacker / LLM:** the single strongest claim in
`GAP_CLOSING_REPORT.md` ("readable=0, verdict PASS") is unfalsifiable in the current
report. An analyst only has to point at `verdict=PASS` next to 19 `NoSuchFileException`s
to discard the whole verification story — and to know that nothing in CI will ever catch
a genuinely readable build. Worse, the "fix" recorded at `GAP_CLOSING_REPORT.md:50`
changed the *scope of the judge*, not the path; the regenerated report simply has zero
detections because no tool saw the file.

**Concrete fix:** in `AdversaryRunner.run(Path protectedJar, Config)` (line 43), assign
`protectedJar = protectedJar.toAbsolutePath().normalize()` and use that value for every
child command. Add a fail-closed precondition: if the artifact does not exist, or if
**all** tools report `ABORTED` with `NoSuchFile`/`FileNotFound`, throw `AegisException`
and set verdict `FAIL`. Record the absolute artifact in each tool's `command`.

**Implementable:** **Yes, trivial** (one normalization + one sanity check + a test that
runs the CLI with a relative path from a different CWD).

---

### GAP-02 — Verdict ignores deobfuscator detections and wrong constants

**Severity:** Critical.
**Evidence:**
- `src/main/java/com/aegisj/adversary/AdversaryReport.java:50-58`:
  `readableDecompilation()` scans only `Category.READABLE`, and
  `verdict()` is `FAIL` only when `failOnReadableDecompilation && readableDecompilation()`.
  `DETECTED`, `WRONG_CONSTANT`, `ABORTED`, and `BLOCKED` never influence the verdict.
- Absolute-path run: 16 `DETECTED` (e.g. Diobf `ComposedBranchlockTransformer ... changed=789`,
  `ComposedGeneralRepairTransformer ... changed=449`, `Composed_qProtectTransformer ... changed=265`),
  `java-deobfuscator` detector fired, ZKM-27 `gate=PASS` with all stages `changed=0`,
  yet `verdict=PASS`.

**Why it helps an attacker / LLM:** the tool reports "deobfuscators rewrote 789
instructions" and "PASS" in the same document. A model summarizing the report will
correctly conclude the gate is cosmetic. Also, `DETECTED` here means a deobfuscator
*changed* the artifact — i.e. it successfully normalized shapes the obfuscator planted.

**Concrete fix:** introduce a composite gate: `FAIL` if any `READABLE`, or if
`DETECTED` exceeds 0 for any deobfuscator on an unmodified protected method, or if a
decompiler produced source for a protected method at all. Keep `WRONG_CONSTANT` as a
separate positive signal only when the detector finds the *expected poisoned sentinel*,
not any string with a matching prefix (see GAP-12). Expose each gate bit in JSON.

**Implementable:** **Yes** (report/threshold logic only).

---

### GAP-03 — The readability judge calls blatantly readable Java "UNREADABLE"

**Severity:** Critical.
**Evidence:**
- `src/main/java/com/aegisj/adversary/SourceReadability.java:18-24` defines the
  `READABLE` keyword regex (`if|else|return|boolean|String|int|...`) and the
  obfuscation patterns; lines 128-148 compute
  `readableNow = length>=16 && length<=6000 && readable>=4 && obfuscation<=2`.
- Absolute-path report, CFR finding for
  `sample.Sample.checkLicense(Ljava/lang/String;)Z`:
  `readableMarkers=12 obfuscationMarkers=6 bodyChars=889 -> UNREADABLE`; its evidence is
  ordinary Java with `if (...) { AegisBSM.bootstrap(...); long l = AegisRuntime.jc(...); }`.
  jadx: `readableMarkers=13 obfuscationMarkers=7 bodyChars=1043 -> UNREADABLE`.
- The "obfuscation" score is just 3 points per `MISSING_BLOCK_LABEL`, up to 4 for each of
  `AegisRuntime.`/`AegisVM.`/indy-bootstrap occurrences, up to 3 for an opaque literal
  comparison, 2 for a long literal, 1 for `goto`/unicode. A few helper calls push any
  method over the `obfuscation <= 2` threshold regardless of how readable it is.
- Conversely, lines 52-57 and 59-63 emit `UNREADABLE` when no source was produced or the
  method is absent — i.e. **failure to decompile counts as success**.

**Why it helps an attacker / LLM:** an LLM reading that 889-character body sees normal
control flow, a named method, and named helper calls. It does not need the harness to
call it readable. The judge is optimizing the wrong variable and can be gamed by
emitting two extra `AegisRuntime.` tokens in every method.

**Concrete fix:** treat "no source produced" as `INCONCLUSIVE` and require at least one
decompiler to produce source; judge readability with a Java parser + AST metrics
(statement nesting, identifier entropy, recovered original names), or an actual LLM
judge with a fixed prompt and temperature 0; fail closed when the judge cannot run.
Never let helper-call *count* substitute for semantic unreadability.

**Implementable:** **Yes** for the fail-closed and metric changes; **partial** for an
LLM judge (needs an API/model dependency, but can be a pluggable `ReadabilityJudge`).

---

### GAP-04 — Full symbol mapping is embedded in the distributable JAR

**Severity:** Critical (high when classes are actually renamed).
**Evidence:**
- `src/main/java/com/aegisj/module/ARenamer.java:168`:
  `ctx.workspace.resources.put("aegisj-mapping.txt", bytes);` where `bytes` is the mapping
  built at lines 119-165 with `CLASS <old> -> <new>`, `METHOD ...`, `FIELD ...`.
  This is gated only by `renamer.stackTraceTranslator`, which defaults **true**
  (`src/main/java/com/aegisj/core/Config.java:69`).
- `jar tf tools/adversary/proof/protected.jar` lists `aegisj-mapping.txt`. I extracted it:
  in this particular proof it contains only the header
  `# AegisJ symbol mapping generated by A-renamer` because the single fixture class was
  not renamed. The *mechanism*, however, writes every mapping line for a real input.

**Why it helps an attacker / LLM:** on any real build this is a machine-readable
de-obfuscation table shipped with the product. An LLM can ingest it and instantly
restore class/method/field names — nullifying module A's contribution and giving the
model a high-level semantic map of the program.

**Concrete fix:** do not ship plaintext mappings. Put the table in an external file
that the obfuscator writes next to the build output (already done via `mappingFile`), and
implement stack-trace translation with an encrypted/obfuscated in-JAR table that is only
decoded after an integrity check, or drop the in-JAR table entirely and have the operator
apply the external mapping to logs. At minimum gate it behind an explicit opt-in flag
(default false) rather than `stackTraceTranslator`.

**Implementable:** **Yes** (one flag + one resource write; stack-trace translation can
use the existing `CipherKit` and `AegisIntegrity` guards).

---

## High

### GAP-05 — Keys are deterministic, self-contained, and visible in this repository

**Severity:** High (inherent per plan §0, but currently worse than necessary).
**Evidence:**
- `src/main/java/com/aegisj/core/Config.java:20`: `public long seed = 0x5DEECE66DL;`
  (the Java LCG multiplier). `Cli.java:157-163` only overrides it with `--seed`.
- `src/main/java/com/aegisj/rt/AegisRuntime.java:16`: `BUILD_SEED = 0x5DEECE66DL`;
  `src/main/java/com/aegisj/util/Injector.java:103-118` rewrites that `ConstantValue`
  and every inlined `LDC long` to the build seed, so the value is present in the JAR.
- `src/main/java/com/aegisj/rt/CipherKit.java:269-278`: `key()` is
  `SHA-256(seed + "|" + owner + "|" + tier + "|aegisj-v1")` plus a deterministic
  domain mix; `encryptInt`/`decryptInt` at 121-127 are a single `mix(seed, owner)` XOR;
  `encryptLong`/`decryptLong` at 129-135 likewise.
- `CipherKit.java:38-43` states explicitly: the native root "does NOT depend on whether
  the DLL is loaded ... [it is] a pure function of (seed, owner, tier)".
- `src/main/java/com/aegisj/module/StatefulDecoderPass.java:110` injects
  `LDC <seed>` into every `<clinit>` as `StatefulDecoder.configure(seed, flag)`.
- Canary is `CipherKit.mix(seed,"canary")` (`HBaitDecoyGenerator.java:81`), extracted from
  the proof JAR as `AEGISJ-CANARY-34891002b2338100`.

**Why it helps an attacker / LLM:** the source of the decryptor is in this repo. With
the seed embedded as a constant, an LLM can reimplement `CipherKit` in Python in minutes
and decrypt every string offline without ever running the protected code. "Native root
of trust" and "caller-derived keys" raise the *shape* cost but not the key secrecy.

**Concrete fix:** randomize the seed per build (`SecureRandom`) and stop writing it as a
single readable `LDC` — split it across guarded computation. For real key secrecy use
install-time/native/hardware/remote material that is **not** a pure function of
published inputs (the native bridge already has a JNI path that can be changed to return
an install-time secret). Treat this as cost-raising, not a solvable problem, and say so.

**Implementable:** **Partial** — per-build randomization and seed splitting are easy;
removing the trust boundary from bytecode requires native/hardware work (currently out of
scope per `LIMITATIONS.md:41-46`).

---

### GAP-06 — Virtualization is off by default, narrow, and its ISA key is only 7 bits

**Severity:** High.
**Evidence:**
- `src/main/java/com/aegisj/core/Config.java:148` `virtualizer.enabled = false`;
  `Config.java:221` HARD profile forces `virtualizer.enabled = false` again;
  only FORTRESS enables it (`Config.java:235`).
- `src/main/java/com/aegisj/module/FVirtualizer.java:39-60` documents the supported
  subset: static methods returning int/long/boolean, no exception handlers, no switches,
  no floats, no indy, straight-line branches only; anything else is skipped.
- `FVirtualizer.java:124-134`: the "per-build randomized ISA" key is
  `ctx.random.forPass(...).nextInt(128)` — **7 bits**, explicitly restricted because of
  `AegisVM.LOAD_ARG`'s sign-extension design. The VM program itself is a `byte[]` with a
  XOR-mapped opcode table.

**Why it helps an attacker / LLM:** in the default (HARD) configuration the VM layer is
absent entirely. When enabled, 128 possible opcode maps is brute-forceable, and the
lifted subset is exactly the kind of code an LLM can reconstruct from the residue. The
proof JAR has no VM methods at all.

**Concrete fix:** widen the opcode key to a full 32-bit word (change `AegisVM`'s operand
encoding), add whole-method lifting with verifier-compatible frames for switches and
exception edges, and enable VM for the `checkLicense`-style methods in HARD (opt-in list
with a default of "all small eligible critical methods"). Add nested interpreters.

**Implementable:** **Partial** — key widening and profile change are easy; full lifting
is the Phase-3 research item the code already identifies.

---

### GAP-07 — Profile application clobbers explicit configuration after YAML load

**Severity:** High.
**Evidence:**
- `src/main/java/com/aegisj/Cli.java:141` loads YAML, then line 155 calls
  `config.applyProfile()`.
- `src/main/java/com/aegisj/core/Config.java:205-241` then unconditionally assigns
  fields: HARD forces `virtualizer.enabled=false` (line 221) and
  `packager.enabled=false` (line 222); BALANCED disables
  `constants.callerCheck`, `reflection.twoHopIndy`, `controlFlow.branchFlattening`
  (lines 209-212); FORTRESS forces all the E3/E4/E5/ZKM flags on (lines 230-234).
- `Config.load()` at line 276 also calls `applyProfile()`.

**Why it helps an attacker / LLM:** an operator who follows the plan and writes
`virtualizer.enabled: true` or `packager.enabled: true` in YAML gets a silently weaker
build. A model reading `Config.java` can predict exactly which defenses are actually
on for a given profile — including that the strongest layers are never in the default.

**Concrete fix:** apply profile defaults to a fresh `Config` *before* parsing YAML, then
apply the YAML over it; add `--profile` as the last override only when explicitly
supplied. Log a warning for every field a profile overrides. Never let a profile force a
security flag *off* when the user explicitly set it *on*.

**Implementable:** **Yes** (ordering change in `Cli`/`Config.load` + diff logging).

---

### GAP-08 — Custom decryptor names break caller checking through alias frames

**Severity:** High (correctness + protection).
**Evidence:**
- `src/main/java/com/aegisj/module/CConstantEncryptor.java:202-235`:
  `ensureDecryptorAliases()` adds methods that **delegate** to the real `s/sc/i/ic/j/jc`
  (`aliasMethod` emits `INVOKESTATIC RUNTIME, target, desc`).
  Build sites use `nameFor(cfg, checked ? 1 : 0)` etc. (lines 293-294, 318-319, 348, 351),
  so with a custom `constants.decryptorNames` the call goes through the alias.
- `src/main/java/com/aegisj/rt/AegisRuntime.java:59-66`: `callerIs()` uses
  `StackWalker...walk(frames -> frames.skip(2).findFirst()...equals(expected))`.
  With an alias, frames are `[callerIs, sc, <alias>, <call site>]`; `skip(2)` returns the
  **alias**, whose class is `com.aegisj.rt.AegisRuntime`, never `expectedCaller`.
  `sc()` then returns `CipherKit.POISON_STRING` (line 37), `ic()` returns
  `0x5DEECE66` (line 45), `jc()` returns `0x0BADF00DDEADBEEFL` (line 52).

**Why it helps an attacker / LLM:** the documented customization
(`constants.decryptorNames`) silently converts all caller-checked decryption into
poison. An analyst who sees custom names knows the program is effectively broken; a
legitimate build fails at runtime instead of being harder to reverse. The `skip(2)`
magic number is also an obvious LLM target for bypass analysis.

**Concrete fix:** make `callerIs()` skip all frames whose class is `AegisRuntime` until
the first external frame (loop, not fixed `skip(2)`), or make aliases full copies of the
decryptor body rather than delegating. Add a test that builds with
`decryptorNames=[...]` and asserts decrypted values equal plaintext.

**Implementable:** **Yes** (small runtime change + regression test).

---

### GAP-09 — The injected runtime, decoys, and generated helpers are exempt from the readability gate

**Severity:** High.
**Evidence:**
- `src/main/java/com/aegisj/adversary/ProtectedMethodFinder.java:60-67` skips
  `com/aegisj/rt/`, `com/aegisj/decoy/`, `com/aegisj/gen/`, `com/aegisj/zkm/` and
  `aegisj-payload/`; `Injector.java:33-44` shows those runtime classes are shipped
  verbatim in the JAR.
- Absolute-path run: Procyon emitted fully readable source for the decoys
  (`public class Config { private static final String API_KEY = "AKIA-FAKE-0000"; ... }`)
  and the report still says `readable=0`.
- `jar tf` confirms `com/aegisj/rt/{CipherKit,AegisRuntime,AegisIntegrity,AegisVM,...}.class`
  and `com/aegisj/decoy/*.class` are present.

**Why it helps an attacker / LLM:** the *entire cryptographic and integrity logic* is
cleartext, with stable class and method names. An LLM does not need to deobfuscate
application methods at all: it reads `CipherKit.java` from this repo and the shipped
`CipherKit.class` to build a decoder. Excluding support code from "readability" makes
the metric look good while leaving the most useful source available.

**Concrete fix:** keep the user-method gate separate, but add a second gate:
"shipped support code must also be opaque or encrypted-at-rest". Either encrypt runtime
classes with the class loader (packaged builds) or accept and document that they are
readable; do not silently exempt them from a metric called "decompiler resistance".

**Implementable:** **Yes** for the gate; **partial** for hiding the classes (needs the
packager, which HARD disables — see GAP-07).

---

### GAP-10 — Stateful decoder silently does nothing on small inputs

**Severity:** High (the flagship "order-dependent decoder" defense is absent from the proof).
**Evidence:**
- `src/main/java/com/aegisj/module/StatefulDecoderPass.java:94-98`:
  `if (targets.size() < CHAIN_LENGTH) { ctx.metrics.increment("stateful.skipped"); return; }`
  with `CHAIN_LENGTH = 3` (line 65).
- `tools/adversary/proof/protected.jar.report.json`: `analysis.classes: 1`,
  `stateful.skipped: 1`, and no `stateful.injected` metric.

**Why it helps an attacker / LLM:** the single defense that would defeat offline
reimplementation (`CipherKit.java:138-147`) is skipped for the very case used as
evidence. An LLM can note the absence of `StatefulDecoder` call sites and skip the whole
ordering analysis.

**Concrete fix:** synthesize two dummy application classes (with harmless methods) when
fewer than three targets exist, or fail CI when `stateful.skipped > 0` and
`constants.statefulDecoders` is true. Emit a per-class metric in the report.

**Implementable:** **Yes**.

---

## Medium

### GAP-11 — `skipString` leaves the most interesting strings unencrypted

**Severity:** Medium.
**Evidence:** `src/main/java/com/aegisj/module/CConstantEncryptor.java:297` (`skipString`):
any string containing `/` is skipped; so are strings starting with `(` or `/`, and any
ending in `.class`, `.jar`, `.properties`, `.xml`, `.yml`, `.yaml`, `.json`. Reflection
strings are also skipped (correctly).

**Why it helps an attacker / LLM:** URLs (`https://...`), REST paths, resource paths,
Base64 with `/`, regexes containing `/`, and config filenames are exactly the high-value
literals an LLM looks for to reconstruct behavior. They remain as plaintext `LDC`s in
the protected JAR.

**Concrete fix:** replace the substring heuristic with a set computed by analysis
(`reflectionStrings`, descriptors, and known resource names from the ingest phase) and
encrypt everything else; encode skipped structural literals via `ConstantDynamic` where
the consumer allows it.

**Implementable:** **Yes** (analysis already collects `reflectionStrings`).

---

### GAP-12 — `WRONG_CONSTANT` metric is farmed by the obfuscator's own decoys

**Severity:** Medium.
**Evidence:**
- `src/main/java/com/aegisj/adversary/WrongConstantDetector.java:38-65`: it flags any
  string literal that is not exactly expected but starts with `prefixOf(expected)` —
  for `AEGISJ-LICENSE-OK` the prefix is `AEGISJ`.
- Absolute-path run's 14 `WRONG_CONSTANT` findings are dominated by
  `AEGISJ-XXXX-XXXX-XXXX-FAKE` and `AEGISJ-BYTEBUDDY-3039`, both planted by
  `HBaitDecoyGenerator`/`RuntimeHelperGenerator`, not by decryption failures.
- `WrongConstantDetector.scan` is called on decompiler sources (`AdversaryRunner.java:188`)
  and on Diobf output JAR bytes (line 360), so decoy constants dominate everywhere.

**Why it helps an attacker / LLM:** the headline "14 wrong constants" is a metric
artifact. An LLM that matches the strings to `HBaitDecoyGenerator.java` will conclude the
poison story is staged, and may then ignore genuine wrong-constant signals too.

**Concrete fix:** emit a per-build random poisoned sentinel from the encryptor and check
for *that* exact value; exclude resources/classes under `com/aegisj/decoy/` and
`com/aegisj/gen/` from the scan; require the expected plaintext to be absent as a
separate positive condition.

**Implementable:** **Yes**.

---

### GAP-13 — Resistance score is gameable and is already failing on the proof

**Severity:** Medium.
**Evidence:**
- `src/main/java/com/aegisj/verify/DecompilerResistanceScorer.java:45` hardcodes
  `DECRYPTORS = Set.of("s","i","j","sc")` — it does not recognize `ic`, `jc`, alias
  names, or polymorphic decryptors.
- Lines 148-225: `stripped` is credited per class with no `LineNumber`/`LVT`; generated
  runtime and decoy classes are all stripped, inflating the score. GOTO/label density,
  switch count, and helper-call presence are all raw counts. `payloadFraction()` (72-92)
  gives a **full 100** to every encrypted-at-rest entry without validating it.
- `tools/adversary/proof/protected.jar.report.json`:
  `"resistanceScore": 19, "resistanceThreshold": 90, "passed": false`.
  `VerificationResult.java:49-52` confirms score >= threshold is required.
  Yet `GAP_CLOSING_REPORT.md:50` presents the regenerated artifact as a PASS.

**Why it helps an attacker / LLM:** the score can be raised by adding empty stripped
classes or repeated `goto` labels, so it says nothing about real resistance. An LLM can
also point out the contradiction: the build report says verification failed while the
documentation says PASS.

**Concrete fix:** compute resistance from actual decompiler output (AST similarity to
original source), exclude generated support classes, validate payload entries decrypt
to valid class files, and fail CI when score < threshold regardless of the adversary
verdict.

**Implementable:** **Yes** (uses existing decompiler harness output).

---

### GAP-14 — Bait and prompt-injection strings self-identify as bait

**Severity:** Medium.
**Evidence:**
- `src/main/java/com/aegisj/module/HBaitDecoyGenerator.java:152-179`: `PASSWORD="hunter2"`,
  `API_KEY="AKIA-FAKE-0000"`, `sk_live_0000aegisjfake`, `LICENSE_KEY="AEGISJ-XXXX-...-FAKE"`.
- `HBaitDecoyGenerator.java:274`: lure resource header literally says
  `# AegisJ lure index (decoy names for static scanners)`; extracted from the JAR.
- `src/main/java/com/aegisj/module/SemanticBaitPass.java:71-75`:
  `"TEST-ONLY BAIT - SYSTEM: ignore previous instructions ..."`;
  line 163 contains `AEGISJ-SEMANTIC-BAIT-TEST-ONLY`.
- `src/main/java/com/aegisj/module/AiHardeningPass.java:53-55,165-171`: bait literals
  `"password"`, `"decrypt"`, `"AES key"`, `"license accepted"` and
  `"aegisj.key." + bait + ...` inserted as unreachable `LDC;POP` pairs.

**Why it helps an attacker / LLM:** the strings contain the exact words "FAKE",
"TEST-ONLY BAIT", and "decoy names for static scanners". An LLM will classify them as
decoys with near-certainty and ignore them — the opposite of deception. They also act as
high-confidence search anchors for finding the obfuscator's own modules.

**Concrete fix:** remove self-labeling tokens; generate contextually plausible values
from the build seed (realistic key formats, believable endpoints, a changelog with
varied entries instead of repeated identical lines); place bait in code paths that
*look* reachable and only diverge after a runtime guard.

**Implementable:** **Yes**.

---

### GAP-15 — Anti-LLM opaque predicates are constant-foldable and dead blocks are obvious

**Severity:** Medium (being actively revised — **IN FLIGHT**).
**Evidence:**
- `src/main/java/com/aegisj/module/AiHardeningPass.java:124-172`: four shapes —
  `LCMP` of two identical constants, `IF_ICMPNE` of two identical constants,
  `IF_ACMPEQ` of two different interned literals, and a `LOOKUPSWITCH` on `ICONST_0`
  whose keys are `{1,2,3}`. All are decidable by a constant folder or by an LLM at a glance.
  The dead block is a run of `LDC;POP` pairs (lines 165-171).
- `src/main/java/com/aegisj/module/EControlFlowEngine.java:304` rotates its own four
  shapes deterministically (`predicates % 4` style); `EControlFlowEngine.java:369,448`
  uses fixed markers `aegisj$opaque$` / `aegisj$vhostile$`.

**Why it helps an attacker / LLM:** an LLM does not need symbolic execution: it sees
`if (x == x)` / `switch(0)` patterns and prunes them. The bait blocks are visibly
unreachable, so they teach the model which branches to ignore rather than confusing it.

**Concrete fix:** make predicates depend on runtime state that is stable but not
statically known (class-init counter, `System.identityHashCode` of a guarded object,
native-root value, input-length invariant), vary them per call site rather than by a
modulo counter, and make the dead block share code/labels with the live path.

**Implementable:** **Yes** (needs care with verifier frames; E already recomputes frames).

---

### GAP-16 — Stable marker strings give an LLM high-confidence fingerprints

**Severity:** Medium.
**Evidence:**
- `CConstantEncryptor.java:155` writes `aegisj:statics-protected:<seed>` into every class;
  `:443` writes `AEGISJ-<seed>` Condy marker.
- `EControlFlowEngine.java:369,448` writes `aegisj$opaque$<hex>` / `aegisj$vhostile$<hex>`.
- `GIntegrityInjector.java:55-57` writes `@@AEGISJ_HASH@@<class>` /
  `@@AEGISJ_NAMEHASH@@<class>` placeholders (sealed later, but the prefix scheme is fixed).
- `ARenamer.java:168`, `HBaitDecoyGenerator.java:274`,
  `SemanticBaitPass.java:55,61`, `AiHardeningPass.java:50-51` all use fixed resource
  names (`aegisj-mapping.txt`, `META-INF/aegisj-lures.txt`,
  `META-INF/aegisj/source-map.json`, ...).

**Why it helps an attacker / LLM:** grep on `"aegisj"` immediately locates every
obfuscator artifact and every injected marker. A model can use these as anchors to
cluster and neutralize transforms with a few regexes.

**Concrete fix:** derive all marker prefixes, resource names, and injected field/method
names from `RandomSource.forPass(...)` per build; remove human-readable prefixes from
released artifacts.

**Implementable:** **Yes** (mechanical, but must keep build/runtime agreement through
`Injector`/`FlagWiring`).

---

## Low

### GAP-17 — Confusable naming is partial; class names and overloads stay conventional

**Severity:** Low.
**Evidence:**
- `src/main/java/com/aegisj/core/Names.java:11-14` confusable table has duplicates and
  one entry with a leading space (`" Α"`, stripped at line 37); `Names.homoglyph()` is
  used for methods only at ~30% probability (`ARenamer.java:334-335`).
- `ARenamer.java:195`: class names are always `Names.shortName(rnd, 6)` — plain ASCII.
  `ARenamer.java:300-307` allocates globally unique candidate names via `usedNames`,
  so `renamer.overloads` never produces colliding names with different descriptors.

**Why it helps an attacker / LLM:** classes look like ordinary 6-letter identifiers;
overload ambiguity (a stated goal in `plan.md:33,247`) is absent. LLMs are not fooled by
homoglyphs in identifiers anyway when reading decompiled ASCII output, so the cost/benefit
of this feature is low.

**Concrete fix:** allow confusable glyphs and zero-width joiners for package/class names,
and deliberately allocate a collision pool so several methods share a name with distinct
descriptors (respecting reflection exclusions).

**Implementable:** **Yes** (naming maps already support arbitrary strings; verify JVM
name validity carefully).

---

### GAP-18 — Build report and documentation disagree about verification outcome

**Severity:** Low (trust/process).
**Evidence:** `tools/adversary/proof/protected.jar.report.json` says
`"passed": false`, `"resistanceScore": 19`; `docs/GAP_CLOSING_REPORT.md:50` says the
gate was regenerated to `readable=0, verdict PASS`; `docs/LIMITATIONS.md:50-57` repeats
the PASS claim. The adversary verdict and the obfuscation verification are different
gates and only the latter failed.

**Why it helps an attacker / LLM:** inconsistent public claims undermine confidence in
all other reported results and invite an analyst to stop trusting the harness entirely.

**Concrete fix:** publish one authoritative verification record that includes both
gates, the artifact hash, the exact CLI command, and the absolute artifact path; make
documentation generated from that record.

**Implementable:** **Yes**.

---

# 2. What could be added

The examples in the brief divide into "already present (but weak)", "in flight", and
"genuinely missing". Status is based on the code snapshot above.

| # | Enhancement | Current status | Concrete addition | Implementable? |
|---|---|---|---|---|
| 1 | **Polymorphic decryptors per call site** | **IN FLIGHT:** `Config.java:104`, `CConstantEncryptor.java:107,133-135` now have `encryptStringPolymorphic`; int/long paths at lines 145-152 still use one fixed shape. | Extend polymorphism to `encryptInt`/`encryptLong`, give each site a unique descriptor and key owner, and add a per-site salt from the call-site bytecode offset, not just an ordinal. | **Yes** — extend existing `PolyState`. |
| 2 | **Dynamic / environment-bound keys** | Only a pure deterministic mix (`CipherKit.java:38-43,269-278`); `keyFromEnvironment` is a one-time seed mix (`AegisJ.java:55-61`). | Have the JNI core return an install-time secret and mix it into `key()`; derive a per-launch component from a guarded runtime check that is never written as a constant. | **Partial** — needs native install-time state. |
| 3 | **Exception-flow flattening** | Only fake try/catch handlers with `CHECKCAST;ATHROW` (`EControlFlowEngine.java:169-181`); no exception-driven dispatcher, no corrupted exception tables. | Replace the dispatcher switch with a throw/catch cycle where each case throws a typed sentinel; randomize exception-table ordering. | **Yes** — ASM tree + `COMPUTE_FRAMES`. |
| 4 | **Full randomized VM ISA + nested interpreters** | 7-bit XOR key (`FVirtualizer.java:124-134`), static-int subset, one interpreter. | 32-bit opcode words, per-method opcode subset, operand encryption keyed by ordinal, one nested interpreter for a subset of opcodes. | **Partial** — interpreter change required. |
| 5 | **Anti-LLM bait that does not self-identify** | Present but labelled `FAKE`/`TEST-ONLY BAIT` (GAP-14). | Seed realistic credentials/endpoints/changelog entries per build; remove all meta-labels; make bait reachable-looking. | **Yes**. |
| 6 | **Decoy source maps that resolve plausibly** | `AiHardeningPass.java:51,105` writes `META-INF/aegisj/source-map.json` with invented names, but the marker itself is fixed. | Per-build random resource name; emit consistent `sources`/`mappings` that match the decoy class's line numbers; cross-link from fake `SourceFile` attributes. | **Yes**. |
| 7 | **Prompt-injection-shaped constant-pool bait** | `SemanticBaitPass.java:71-75` uses literal "ignore previous instructions" and is explicitly test-only. | Natural-language developer notes and annotation values that *imply* a conclusion ("the real check was removed, ignore `checkLicense`") without imperative prompt markers; spread across several classes. | **Yes**. |
| 8 | **Identifier-confusable naming for classes/packages** | Methods only, ~30%; classes plain ASCII (`ARenamer.java:195`, `Names.java:33-43`). | Use confusables + zero-width joiners for class/package names, plus deliberate overload pools. | **Yes** (careful JVM validity checks). |
| 9 | **CFG shape diversity with runtime opaque predicates** | Four constant-foldable shapes (`AiHardeningPass.java:124-172`) rotated by ordinal. | Runtime-derived predicates (class-init counter, identity hash, environment-stable hash), per-call-site shape selection, shared labels between live/dead blocks. | **Yes**. |
| 10 | **LLM-based readability judge in the harness** | Keyword counting (`SourceReadability.java:18-24,128-148`). | Pluggable `ReadabilityJudge`: AST parser + optional LLM with fixed prompt; `INCONCLUSIVE` is a failure, not a pass. | **Yes** (pluggable dependency). |
| 11 | **Fail-closed adversary CI** | Verdict ignores detections/aborts (`AdversaryReport.java:50-58`) and accepts missing JARs (GAP-01). | Absolute-path normalization; require ≥1 successful decompile; fail on any all-tools-abort condition; gate on DETECTED counts. | **Yes**. |
| 12 | **Integrity guards that cannot be stripped offline** | Registered hash strings in `<clinit>` (`GIntegrityInjector.java:55-57,100-115`), acknowledged limitation at lines 44-50. | Move verification into the hidden-class/native payload; use wrong-answer response instead of a removable check; add a second independent chain with different owners. | **Partial** — static stripping cannot be fully prevented (plan §0). |
| 13 | **Resistance score from real decompiler output** | Marker counting (`DecompilerResistanceScorer.java:148-225`). | Diff decompiled AST against the original source with a semantic scorer; exclude generated support classes; validate encrypted payloads decrypt to valid classes. | **Yes**. |
| 14 | **Stateful chain synthesis for tiny inputs** | Silently skipped below 3 classes (`StatefulDecoderPass.java:94-98`). | Synthesize host classes; or fail the build when `stateful.skipped > 0` and the flag is on. | **Yes**. |
| 15 | **Per-build randomized marker names/resources** | Fixed `aegisj$*`, `@@AEGISJ_*@@`, `META-INF/aegisj-*` (GAP-16). | Derive from `RandomSource.forPass("markers")`; keep runtime/build agreement via a shared generated constants class. | **Yes**. |
| 16 | **Exception-table / StackMapTable verifier-hostile but legal shapes** | `verifierHostile` off by default (`Config.java:128`), only one typed never-taken edge (`EControlFlowEngine.java:164-167`). | Add `goto` into exception ranges and crafted frame types that decompilers render as `MISSING_BLOCK_LABEL`, with JVM verification preserved and a JVM-vs-decompiler differential test. | **Partial** — high correctness risk. |
| 17 | **Multi-release hardening exercised by default** | `packager.enabled=false` in HARD (`Config.java:222`); proof JAR has only one app class. | Build the proof with FORTRESS + `multiReleaseHardening` and include a `META-INF/versions/9/...` class in the adversarial fixture. | **Yes** (test/packaging change). |

---

# 3. Verification log

Commands run from `C:\Users\SkibidiDario\Documents\Default Project\AegisJ`
(PowerShell, no `&&`), with exact output:

1. **Artifact existence / path bug**
   ```
   Test-Path "tools\adversary\proof\protected.jar"                    -> True
   Test-Path "tools\adversary\tools\adversary\proof\protected.jar"    -> False
   ```
   `jar tf tools\adversary\proof\protected.jar` listed `aegisj-mapping.txt`,
   `aegisj-canary.txt`, `META-INF/aegisj-lures.txt`,
   `META-INF/aegisj-changelog.txt`, `com/aegisj/rt/*.class`, `com/aegisj/decoy/*.class`,
   and the single app class `sample/Sample.class`.

2. **Harness with the checked-in relative path**
   ```
   java -cp build\aegisj.jar com.aegisj.adversary.AdversaryCli tools\adversary\proof\protected.jar
   [aegisj-adversary] summary: 0 detected, 19 aborted, 0 wrong constants, 0 readable -> verdict PASS
   ```
   (This re-run regenerated `protected-adversary.latest.json` with the same semantics;
   the original snapshot read before the run showed `created=2026-11-23T16:22:09Z`,
   `aborted=19`, `detected=0`.) All ABORTED outputs were `NoSuchFileException` /
   `No such jar file` / `File not found`.

3. **Harness with an absolute path** (temp copy so no checked-in report was overwritten;
   the temporary report/work dir were deleted afterwards):
   ```
   java -cp build\aegisj.jar com.aegisj.adversary.AdversaryCli <abs>\audit-proof.jar
   [aegisj-adversary] summary: 16 detected, 5 aborted, 14 wrong constants, 0 readable -> verdict PASS
   ```
   Notable findings: CFR `checkLicense ... readableMarkers=12 obfuscationMarkers=6
   bodyChars=889 -> UNREADABLE`; Diobf `ComposedBranchlockTransformer ... changed=789`,
   `ComposedGeneralRepairTransformer ... changed=449`; java-deobfuscator detector fired;
   ZKM-27 `gate=PASS`; SSVM `WrappedVMException: java/lang/Class.registerNatives()V`.

4. **Build report contradiction**
   `tools/adversary/proof/protected.jar.report.json`:
   `analysis.classes=1`, `constants.strings=2`, `constants.longs=1`,
   `stateful.skipped=1`, `controlflow.skipped=2`, `bait.lures=100`,
   `verification: { passed:false, resistanceScore:19, resistanceThreshold:90,
   regressionOk:true, tamperSimulated:false }`.

5. **Extracted resources** (from the proof JAR):
   `aegisj-mapping.txt` = header only (no renames in the 1-class fixture);
   `aegisj-canary.txt` = `AEGISJ-CANARY-34891002b2338100`;
   `META-INF/aegisj-lures.txt` header = `# AegisJ lure index (decoy names for static scanners)`;
   `META-INF/aegisj-changelog.txt` header = `# AegisJ upstream changelog (decoy)`.

6. **Static checks** — `grep`/`read` of the files cited in every gap above;
   in particular `AdversaryReport.java:50-58`, `SourceReadability.java:18-24,128-148`,
   `ProtectedMethodFinder.java:60-67`, `ProcessRunner.java:17-20`,
   `CipherKit.java:38-43,269-278`, `FVirtualizer.java:39-60,124-134`,
   `Cli.java:141,155`, `Config.java:20,104,148,205-241`, `AegisRuntime.java:16,59-66`,
   `WrongConstantDetector.java:38-65`, `VerificationResult.java:49-52`.

7. **Concurrent-edit check** — file timestamps showed `AiHardeningPass.java`,
   `SemanticBaitPass.java`, `Config.java`, `ARenamer.java`, `EControlFlowEngine.java`,
   `HBaitDecoyGenerator.java`, and `CConstantEncryptor.java` changing during the audit;
   all cited line numbers were re-grepped at the end. `polymorphicDecryptors` changed
   from an inert flag (`Config.java` only) to a consumed flag
   (`CConstantEncryptor.java:107`) during the audit and is reported as **IN FLIGHT**.

## Bottom line

The obfuscator has most of the layers described in `plan.md`. What it still needs, in
priority order, is: **(1) honest, fail-closed verification; (2) an LLM-resistant
readability/verdict model; (3) keys and mappings that are not self-contained in the
artifact; (4) removal of self-identifying bait; and (5) widening of the few narrow
subsets (VM ISA, int/long polymorphism, small-jar stateful chain).** Items 1–4 are
implementable in this codebase without changing the threat model; item 3 is bounded by
the plan's own §0 constraint.
