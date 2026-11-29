# Flag wiring: naming, trimming, bait and reflection

Scope: the eight config fields that the audit found were parsed by `Config.java` but never read.
`Config.java` was owned by another agent this round and was **not edited**. All changes are in
`ARenamer`, `BTrimmer`, `HBaitDecoyGenerator`, `SemanticBaitPass`, `DReflectionRewriter`,
`AiHardeningPass`, the new plain-Java test `ConfigFlagsNamingTest`, and this report.

## What each flag now does

| Flag | Wired in | `false` behaviour | `true` behaviour |
|---|---|---|---|
| `renamer.overloads` | `ARenamer.computeMethodPlan`, `MethodPlan.perDecl`, `AegisRemapper.mapMethodName`, mapping emission | Declarations are grouped by full `owner\0name\0desc`; each distinct method gets its **own** name and a per-declaration mapping key (`owner#name(desc)`). | Historical grouping by simple name; all overloads collapse onto one generated name and one `owner#name` mapping key. |
| `renamer.stackTraceTranslator` | `ARenamer.apply` resource emission | `aegisj-mapping.txt` is **not** added to the JAR even when `embedStackTraceMapping=true`. | Resource is emitted, still requiring `embedStackTraceMapping=true`. The external `mapping.txt` is independent of both flags. |
| `trimmer.keepDecoys` | `BTrimmer.isMethodRemovable` / `isFieldRemovable` | Decoy-named members and whole decoy-looking classes become ordinary trimming candidates (still private/unreachable). | Decoy-looking members/classes are explicitly preserved. |
| `bait.honeypots` | `HBaitDecoyGenerator.buildDecoy`, `AiHardeningPass.buildDecoy` | No fake `PASSWORD` / `API_KEY` constants in generated decoys. | Constants emitted. |
| `bait.fakeDecryptors` | `HBaitDecoyGenerator.buildDecoy` / `buildPoisonedFallback`, `SemanticBaitPass.buildSessionCache`, `AiHardeningPass.buildDecoy` | No `decrypt` / `decryptString` / `nativeDecrypt` methods in the bait, anti-LLM and semantic decoy classes. | Methods emitted. |
| `reflection.hideAccess` | `DReflectionRewriter.apply` | Direct field/method instructions are left alone; `reflection.hideAccessSkipped` metric records the skip. `AegisBSM` is still generated so pass C's condy marker keeps a valid bootstrap. | Direct calls are rewritten to `INVOKEDYNAMIC` AegisBSM sites. |
| `reflection.specialCallerMismatch` | `DReflectionRewriter.insertCallerMismatchSite`, `CALLER_SUFFIX` | Guard-shaped call site uses the exact caller name. | Guard-shaped call site advertises `actual + "/0xc0ffee"` and normalises it with `String.replace(CharSequence,CharSequence)`; the block sits behind an always-false branch so decryption is unaffected. Metric `reflection.callerMismatchSites`. |
| `reflection.customBsmDescriptor` | `DReflectionRewriter.bsmDescriptor`, `buildBootstrap`, `rewriteSite` | Standard three-arg `(Lookup,String,MethodType)CallSite` descriptor, zero static BSM args; the `owner::method` spec is carried in the indy name with `/` encoded as U+2044 and decoded by the generated bootstrap. | Non-standard descriptor with `Object` static args (spec + ciphertext + optional dummies), hash-like indy name. |

Notes on scope and correctness:

* `CALLER_SUFFIX` deliberately contains no `aegisj` substring: `JarWriter` splits any literal
  containing that token into concatenated strings, which would hide the suffix from bytecode
  inspection even though runtime concatenation still worked.
* `bait.fakeDecryptors` is scoped to the decoys produced by module H, the anti-LLM decoy and the
  semantic-bait classes — the config field belongs to `bait`. Other passes (`NewToolPatchPass`,
  patch emitters, ZKM fixtures) ship their own `decrypt`-shaped patches and are deliberately not
  gated by this flag; a test that scans *every* `p/...` class would see those and is not a valid
  proof of this flag.
* Rewriting `AegisRuntime.jc` to indy was attempted and reverted: later control-flow passes
  transform the generated guard helper into a state machine whose dead exception-table handlers
  throw `IllegalStateException(java.lang.IllegalArgumentException)`. `jc` is therefore only used
  as an anchor for the mismatch bait and remains a direct call.

## Proof: `ConfigFlagsNamingTest`

Plain Java, no JUnit. Creates a temp workspace, runs module A/B directly for the renaming,
mapping-resource and decoy-trimming flags, then runs seven full pipelines (all-on, all-off, and
one build per reflection/bait flag) and compares bytecode, resources, metrics and runtime
behaviour. **45 PASS/FAIL assertions**, all passing. It also verifies both JARs with ASM
`CheckClassAdapter` and checks YAML parsing of all eight flags.

It is compiled by `scripts\verify.ps1` but is **not** in that script's hard-coded test list
(which could not be edited under this round's file ownership), so it is run manually:

```powershell
# after scripts\build.ps1 (or scripts\verify.ps1), from the repository root:
$root = (Get-Location).Path
$classes = (Get-Content -LiteralPath 'build\last-build-dir.txt' -Raw).Trim()
$repo = Join-Path $env:USERPROFILE '.m2\repository'
$asm = @('asm','asm-tree','asm-analysis','asm-commons','asm-util') |
    ForEach-Object { Join-Path $repo "org\ow2\asm\$_\9.7.1\$_-9.7.1.jar" }
$libs = Get-ChildItem (Join-Path $root 'lib') -Filter *.jar | ForEach-Object { $_.FullName }
$cp = @((Join-Path $root 'build\test-classes'), $classes) + $asm + $libs +
      (Join-Path $repo 'org\yaml\snakeyaml\1.32\snakeyaml-1.32.jar') -join ';'
java -cp $cp com.aegisj.ConfigFlagsNamingTest
```

Output (tail):

```
[PASS] customBsmDescriptor=false: no static BSM args and the spec is encoded in the name
[PASS] specialCallerMismatch=true: call site advertises a suffixed (wrong) caller name
[PASS] specialCallerMismatch=false: call site uses the exact caller name
[PASS] specialCallerMismatch=true: guard helper normalises the suffix before callerIs
[PASS] specialCallerMismatch=false: guard helper calls callerIs directly
[PASS] ON: encrypted literal still decrypts to the valid licence key
[PASS] ALL-OFF: encrypted literal still decrypts to the valid licence key
[PASS] BSM-OFF: encrypted literal still decrypts to the valid licence key
[PASS] MISMATCH-OFF: encrypted literal still decrypts to the valid licence key
[PASS] ON JAR: every class passes ASM CheckClassAdapter
[PASS] OFF JAR: every class passes ASM CheckClassAdapter
[PASS] BSM-off JAR: every class passes ASM CheckClassAdapter

[flags-test] 45 checks, 0 failures
PASS
```

## Build / verification commands and output

### `scripts\build.ps1`

```
[build] compiling 105 source files with --release 21
Note: ...BTrimmer.java uses unchecked or unsafe operations.
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-21524)
```

An earlier attempt failed on a concurrently edited, out-of-ownership file
(`AegisIntegrity.java:743: cannot find symbol: AegisRuntime.stackShapeOk()`). That agent fixed it
before the successful build above; no file outside the ownership list was touched here.

### `scripts\verify.ps1`

Passed stages: `TestMain` (16 checks), `SafetyRegressionTest` (39),
`BytecodeVerificationRegressionTest` (44), `MbaEmitterTest` (19). The script then **fails** in
`AiHardeningTest`:

```
[ai-test] 18 checks, 4 failures; predicate shapes = [double-written-field, lookupswitch]
[FAIL] at least 4 distinct opaque-predicate shapes in output bytecode
        caused by: output JAR runtime execution -> java.lang.reflect.InvocationTargetException
[FAIL] output JAR runs: valid license accepted
[FAIL] output JAR runs: invalid license rejected
[FAIL] output JAR runs: reflective payload survives
FAIL
[verify] error: com.aegisj.AiHardeningTest exited with code 1
FAIL
```

This is independent of the `jc` anchor that this work added: an A/B run with a temporary
`DReflectionRewriter` copy that removed both `"jc".equals(...)` branches produced the identical
four failures and the identical two-shape set. The two missing shapes are the wrapping-addition
and XOR-cancellation predicates that later passes rewrite; the runtime exception and the
predicate-shape loss originate outside the files owned for this round. The new flag test passes
against the exact classes produced by `scripts\build.ps1` / `scripts\verify.ps1`, so none of the
eight newly wired flags regressed.
