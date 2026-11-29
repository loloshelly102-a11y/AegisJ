# AegisJ

AegisJ is a Java 21 JAR obfuscator that layers renaming, constant encryption,
reflection/hide-access rewriting, control-flow obfuscation, method virtualization,
integrity/anti-tamper checks and bait/decoy generation behind a single ordered,
deterministic pass pipeline. It is a **defensive research implementation** of the
design in [`plan.md`](plan.md) — see [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md)
for what it cannot do.

> Use AegisJ only on software you own or are authorized to modify. See
> [`SECURITY.md`](SECURITY.md) and the note in [`LICENSE`](LICENSE).

---

## Quick start

### Build

No Maven installation is required; the offline script compiles directly with `javac`
against the jars already cached in `%USERPROFILE%\.m2\repository`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
# -> build/classes/... and build/aegisj.jar (runnable, Main-Class com.aegisj.AegisJ)
```

With Maven available, the equivalent is:

```powershell
mvn -q -DskipTests package   # shaded jar under target/
```

### Run

The CLI exposes the same keys as the YAML configuration; `java -jar build/aegisj.jar --help`
prints the exact flags for your build. Typical invocations:

```powershell
# 1. Minimal: let the built-in HARD profile drive everything
java -jar build/aegisj.jar --input app.jar --output app.obf.jar

# 2. Reproducible build from a config file (recommended)
java -jar build/aegisj.jar --input app.jar --output app.obf.jar --config aegisj.yml

# 3. Override profile and seed; virtualize one method (owner#name)
java -jar build/aegisj.jar -i app.jar -o app.obf.jar --config aegisj.yml `
    --profile FORTRESS --seed 12345 --virtualize com/acme/Lic#check

# 4. Programmatic use (also what the self-test does)
Config cfg = Config.load(Path.of("aegisj.yml"));
cfg.profile = Profile.FORTRESS;
cfg.seed = 12345L;
cfg.verify.runExternalTools = false;
AegisJ.obfuscate(Path.of("app.jar"), Path.of("app.obf.jar"), cfg);
```

`--input/-i` and `--output/-o` are required even when `--config` is supplied. Other
flags: `--profile`, `--seed`, `--mapping`, `--emit-canary`, `--virtualize owner#name`,
`--no-verify`, `--verbose`, `--help`. Exit codes: 0 success, 2 usage error,
3 processing error.

`Profile.BALANCED` and `Profile.HARD` produce a normal JAR. `Profile.FORTRESS`
enables the VM, archive packing, verifier-hostile flow tricks and 3000 decoys —
expect a large slowdown and carefully test the result before shipping.

### Outputs

| Artifact | Default location | Purpose |
|---|---|---|
| Obfuscated JAR | `cfg.output` | The protected artifact. |
| `mapping.txt` | `cfg.mappingFile` | Original → renamed class/member mapping; keep it private. |
| `aegisj-canary.txt` | `cfg.canaryFile` | Per-build watermark for traceability. |
| Verification report | `<output>.report.json` | JSON-ish report with metrics, pass timings and the decompiler-resistance/tamper results. |

---

## Architecture

The pass order is fixed in `com.aegisj.core.PassManager` and mirrors plan.md §2.2/§2.5.
Ingest and analysis precede the nine transformation modules; verification runs last.

```mermaid
flowchart TD
    IN["JAR / WAR input<br/>com.aegisj.ingest.Workspace"] --> AN["Analysis<br/>call graph · reachability · reflection entrypoints"]
    AN --> B["B — Trimmer<br/>reachability, keep/add decoys"]
    B --> A["A — Renamer<br/>overloads, homoglyphs, mapping.txt"]
    A --> C["C — Constant Encryptor<br/>FAST / STRONG / MAXIMUM, int/long, caller checks"]
    C --> D["D — Reflection / Hide-Access<br/>MethodHandles, indy, StackWalker caller checks"]
    D --> E["E — Control-Flow Engine<br/>opaque predicates, flattening, MBA, bogus CFG"]
    E --> F["F — Virtualizer<br/>selected methods → custom ISA"]
    F --> G["G — Integrity / Anti-Tamper<br/>SHA-256 registry, agent/debug guards, watchdog"]
    G --> H["H — Bait / Decoy<br/>decoys, honeypots, canary, poisoned fallbacks"]
    H --> I["I — Packager<br/>encrypted classes, custom loader, sign"]
    I --> V["Verify<br/>JVM -verify · regression · decompiler score · perf budget"]
    V --> OUT["Protected JAR + mapping + canary + report"]

    RT["com.aegisj.rt<br/>AegisRuntime · CipherKit · AegisVM<br/>AegisIntegrity · AegisClassLoader · AegisBootstrap"]
    C -. injects helpers .-> RT
    D -. injects helpers .-> RT
    E -. injects helpers .-> RT
    F -. injects interpreter .-> RT
    G -. injects registry calls .-> RT
    I -. packages .-> RT
```

Rationale (plan.md §2.5): rename before encrypt so decryptor signatures are themselves
renamed; encrypt before CFO so the decryptor logic is flow-obfuscated; inject integrity
late so its hashes cover the final bytes; add decoys before packaging so they are
encrypted with everything else; verify last.

Core plumbing lives in `com.aegisj.core`: `Config`, `Profile`, `Pass`, `PassContext`,
`PassManager`, `RandomSource` (per-pass/per-member deterministic streams), `Names`
(short, homoglyph, dictionary and `lambda$`-style names), `Metrics` and `AegisException`.
`com.aegisj.patches.PatchCatalog` encodes the vendor-specific adversarial mitigations
from plan.md Part 3; see [`docs/ADVERSARIAL_PATCHES.md`](docs/ADVERSARIAL_PATCHES.md).

---

## Profiles

`Config.applyProfile()` layers profile defaults on top of user YAML (user values are
read first, then profile tuning is applied). The three profiles from plan.md §2.4:

| Knob | BALANCED | HARD (default) | FORTRESS |
|---|---|---|---|
| Constant tier | `FAST` (rolling XOR) | `STRONG` (AES-GCM, per-literal keys) | `MAXIMUM` (environment-derived key) |
| `constants.callerCheck` | off | on | on |
| `reflection.twoHopIndy` | off | on | on |
| `controlFlow.exceptionObfuscation` | off | off | on |
| `controlFlow.verifierHostile` | off | off | on |
| `controlFlow.mutableCallSiteMorphing` | off | off | on |
| `controlFlow.branchFlattening` | off | on | on |
| Virtualizer (module F) | off | off | on |
| Packager (module I) | off | off | on |
| `bait.lureCount` | 20 | 100 | 3000 |
| `integrity.responsePolicy` | `CORRUPT_STATE` | `CORRUPT_STATE` | `SILENT_WRONG` |
| `constants.keyFromEnvironment` | off | off | on |

All profiles enable the renamer, trimmer, constant encryptor, reflection rewriter,
control-flow engine, integrity injector and bait generator; `verify.enabled` defaults
to `true` but `verify.runExternalTools` defaults to `false` so the self-test stays
offline.

---

## Configuration guide

`Config.load(Path)` parses YAML with SnakeYAML. Unknown keys are ignored, so a config
written for a newer version still loads. A minimal annotated example (every key shown
here is read by `Config.apply`):

```yaml
profile: HARD            # BALANCED | HARD | FORTRESS
seed: 12345              # deterministic build tag; reuse for incremental builds
input: app.jar
output: app.obf.jar
mappingFile: mapping.txt
canaryFile: aegisj-canary.txt
emitMapping: true
verbose: true
excludedClasses:         # reflection / serialization / framework boundaries
  - com.acme.api.
excludedMembers:
  - com.acme.Main publicApi
entryPoints:
  - com.acme.Main

renamer:
  enabled: true
  overloads: true
  homoglyphs: true
  dictionary: false
  flattenPackages: false
  stripDebug: true
  scrambleLineNumbers: true
  stackTraceTranslator: true

trimmer:
  enabled: true
  keepDecoys: true
  poisonUnusedDeletion: false   # plant a reflective, analyzer-invalid method

constants:
  enabled: true
  tier: STRONG                  # FAST | STRONG | MAXIMUM
  encryptStrings: true
  encryptInts: true
  encryptLongs: true
  callerCheck: true
  keyFromEnvironment: false
  integerLongMbaBlending: true
  decoyConstants: true          # shift deobfuscator key extraction
  writeFieldsTwice: true        # defeats InlineStaticField-style passes
  runtimeAlgorithmStrings: true # no LDC "AES/GCM/NoPadding"
  nonzeroDerivedIv: true
  callerDerivedKey: true
  constantDynamic: false
  encryptedStatics: true
  decryptorNames: []

reflection:
  enabled: true
  hideAccess: true
  methodHandles: true
  invokedynamic: true
  callerCheckStackWalker: true
  twoHopIndy: true
  dummyBsmArgs: true
  bsmArity: 5
  customBsmDescriptor: true
  specialCallerMismatch: true

controlFlow:
  enabled: true
  opaquePredicates: true
  bogusFlow: true
  flattening: true
  mba: true
  exceptionObfuscation: false
  verifierHostile: false
  ifAcmpeqPredicates: true
  branchFlattening: true
  mutableCallSiteMorphing: false
  jsrRetDivergence: false
  maxSpeedOverheadPercent: 10

virtualizer:
  enabled: false
  methods:                      # internal owner + method name ('#' or '.' both accepted)
    - com/acme/Lic#check
  randomizedIsaPerBuild: true
  encryptedOperands: true
  superinstructions: true
  nativeInterpreter: false      # no native stub is shipped
  hiddenClassPayload: false
  statefulDecode: true

integrity:
  enabled: true
  perClassChecksums: true
  jarSignatureChecks: true
  jarSealing: false
  agentDebugDetection: true
  rawByteChecksums: true
  multiHashRegistry: true
  watchdogSampling: true
  nullCallerGuard: true
  responsePolicy: SILENT_WRONG  # SILENT_WRONG | CORRUPT_STATE | DELAYED | CRASH

bait:
  enabled: true
  decoyClasses: true
  honeypots: true
  fakeDecryptors: true
  beacon: false
  canary: true
  fakeChangelog: true
  serviceDecoys: true
  poisonedFallback: true
  lureCount: 100

packager:
  enabled: false
  archiveEncryption: true
  cipher: AES/GCM/NoPadding
  customClassLoader: true
  hiddenClass: false
  nativeBootstrap: false
  multiReleaseHardening: true

verify:
  enabled: true
  decompilerResistanceThreshold: 90
  runExternalTools: false       # set true only in a lab with jadx/CFR/... installed
  simulateTamper: true
  regressionCommands: []
```

`excludedClasses` matches by equality or prefix on JVM internal names;
`excludedMembers` matches `owner.name` or a bare name. Reflection-literal members
should be listed there — renaming a member does not rewrite string literals, and
plan.md §3.3 #33 calls this out explicitly.

---

## What is implemented, and what is research-grade

**Implemented in this repository**

- Java 21 bytecode pipeline over ASM 9.7.1 Tree API with deterministic, per-pass and
  per-member randomization (`RandomSource`, Murmur-style mix of `seed + pass + owner`).
- Full YAML config model with `BALANCED`/`HARD`/`FORTRESS` profiles and exclusions.
- Runtime (`com.aegisj.rt`) with no ASM/JDK-instrumentation dependency so its bytes can be
  injected verbatim: `CipherKit` (rolling XOR tier and AES-GCM tier with **nonzero,
  key-derived IV** and **runtime-assembled algorithm string**), `AegisRuntime`
  (caller checks via `StackWalker`, agent/debug detection, null-caller poison values),
  `AegisIntegrity` (SHA-256 registry, 1-in-32 watchdog, four response policies, canary),
  `AegisVM` (stack VM with encrypted operands and XOR-randomized opcodes),
  `AegisClassLoader` (encrypted-at-rest class resources) and `AegisBootstrap`.
- A hand-written call-graph/reachability analysis and hand-injected helper bytecode
  replace the Soot and Byte Buddy dependencies named in plan.md §2.1. There is **no
  Soot, no Byte Buddy and no native JNI stub** in this codebase.
- A pure-Java verification harness with a decompiler-resistance heuristic, tamper
  simulation and an opt-in plan for external adversary tools.
- Adversarial mitigations from plan.md Part 3 encoded as configuration switches and
  documented in [`docs/ADVERSARIAL_PATCHES.md`](docs/ADVERSARIAL_PATCHES.md).

**Research-grade / deliberately out of scope**

- The VM supports a **subset** of JVM semantics (integer/long arithmetic, compares,
  string/constant decryption, branches); only methods expressible in that ISA can be
  virtualized. It is not a general JVM. Slowdowns of 10×–1000× are expected.
- No native root of trust: every key ultimately lives in Java bytecode. A debugger
  can recover runtime secrets.
- Offline removal of integrity calls from `<clinit>` cannot be prevented in a
  self-contained JAR; checks raise cost, they do not create a mathematical guarantee.
- External tools (Diobf/Deobfuscator, ZKM-27 Full Deobfuscator, java-deobfuscator,
  jadx, CFR, FernFlower, JVMTI/attach dumpers, SSVM sandboxes) are **not bundled**.
  Run them externally per [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) and aggregate
  the results yourself.
- Not tested on OpenJ9/GraalVM; Kotlin, Scala, records and modules need per-project
  verification. `invokedynamic` and dynamic proxies require exclusion rules.
- See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the full engineering assessment.

---

## Verification

Run the offline self-test end to end:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
```

`scripts/build.ps1` compiles main sources into `build/classes` and produces
`build/aegisj.jar`; `scripts/verify.ps1` then compiles and runs
`com.aegisj.TestMain`, which builds a tiny Java fixture JAR, obfuscates it with
`BALANCED` and `FORTRESS`, and asserts:

- the output JAR exists and embeds `com/aegisj/rt/**` classes;
- the decompiler-resistance score is non-negative;
- the fixture's secret string no longer appears as an `LDC` string in any class;
- the canary resource and `mapping.txt` are present;
- the FORTRESS run (with the license-check method virtualized) completes and writes
  a report.

The final line is `PASS` or `FAIL`; the process exits nonzero on failure. For the
full adversary battery described in plan.md §2.8/§3.4, enable
`verify.runExternalTools` in a lab and run the external tools manually.

---

## License

MIT — see [`LICENSE`](LICENSE). Copyright (c) 2026 AegisJ contributors.
The license includes an acceptable-use note: this is a defensive research tool for
software you own; do not use it to distribute malware or to evade analysis of
software you do not have the right to modify.
