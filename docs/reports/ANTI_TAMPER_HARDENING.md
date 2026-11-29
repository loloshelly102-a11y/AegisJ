# Anti-tamper hardening round — report

Scope: make the next blind deobfuscation harder after
`challenge/BLIND_DEOBFUSCATION_LOG.md`. Five **new, real, JVM-legal** mechanisms were added.
No configuration fields were added; the existing `Config.Integrity` flags drive everything:

| Existing flag | Drives |
|---|---|
| `agentDebugDetection` | timing anti-emulation, stack-frame shape, native-root mix |
| `nullCallerGuard` | class-loading order attestation (G and I namespaces) |
| `rawByteChecksums` + `multiHashRegistry` | strict three-layer cross-check |
| `watchdogSampling` | existing sampling loop (unchanged; new checks deliberately not gated on it) |
| `responsePolicy` | which of the four responses a failed attestation triggers |

---

## 1. Timing-based anti-emulation

`AegisRuntime.timingWork/timingWork(int,long)/wallClock()` and
`AegisIntegrity.configureTiming/attestTiming/timingFingerprint/timingLooksReal`.

Five runs of a deterministic mix loop are timed with `System.nanoTime`. A context is accepted
only when the clock **advances** during the workload and produces **at least two distinct
durations**. A frozen clock (all zero) or a fixed-step emulator clock (all equal) fails; the
predicate never depends on exact nanosecond values, so it does not false-positive on real JVMs.
`timingFingerprint` folds the workload result with each duration so an emulator cannot skip the
computation without changing the digest. A failed check is routed through `respond("timing")`.

**Proof:** 100 consecutive `timingLooksReal(System::nanoTime)` samples pass; a frozen clock
`() -> 4242L` is rejected and yields a deterministic fingerprint.

## 2. Class-loading order attestation

`AegisIntegrity.configureOrderRoot/registerOrder/requireOrder/verifyOrder/orderStatus`.

Both `GIntegrityInjector` (namespace `G`) and `StatefulDecoderPass` (namespace `I`) plant
`registerOrder(namespace, owner, ordinal, sha256(root|namespace|ordinal|owner))` in every target
`<clinit>`, using the same deterministic root `aegisj-order-<seed hex>`. `requireOrder` checks
that the owner owns its ordinal **and that every lower ordinal is present**, so removing one
`<clinit>` guard leaves a gap that the surviving guards cannot repair. The decoder call sites
plant a `hardenedDecodeGuard(namespace, owner, ordinal)` call that returns poison on any gap.
The check is a no-op when no root is configured, which keeps legacy/offline helper callers
and the existing `StatefulDecoderTest` working unchanged.

**Proof:** all three guards → `verifyOrder(G,3)` and `verifyOrder(I,3)` pass; stripping one
guard → both fail and the stripped owner's decode guard poisons; stripping the *first* guard
is detected as a gap at ordinal zero.

## 3. Stack-frame shape attestation

`AegisRuntime.configureStackShape(Class|String)/callerChain/stackContains` and
`AegisIntegrity.stackShapeOk/callerChainShape/stackStatus`.

Module G plants `configureStackShape(AegisBootstrap.class)` (a remappable `Type` constant, so
structure hiding still works). `stackShapeOk()` uses `StackWalker` and requires the trusted
bootstrap frame below the application caller. An offline caller in a fresh JVM has no such
frame. Unconfigured runtimes are no-ops.

**Proof:** a trusted bootstrap-named frame passes; a direct call with the same configured root
fails; the two caller-chain digests differ. The offline `hardenedDecodeGuard` subprocess fails
and therefore returns poison.

## 4. Strict three-layer cross-check

`AegisIntegrity.attestCrossLayer(Path)/attestCrossLayerFromCodeSource/crossLayerOk`.

Unlike `verifyRawBytes()` (which returns `!enforcementEnabled` when the registry is absent) and
`verifyAll()` (which silently skips missing class resources), the new check requires:

1. the raw-byte digest registry exists and **every listed entry is present and matches**;
2. every class-byte digest has a `#name` companion hash;
3. the whole-JAR digest is installed and matches `StatefulDecoder.verifyJarDigest`.

Missing layers produce explicit reason strings (`no-raw-registry;`, `missing-name-hash:…;`,
`jar-digest-mismatch;`) instead of being skipped. The startup guard calls
`attestCrossLayerFromCodeSource()` to record the status in a real packaged launch; it is
diagnostic-only there to avoid false positives before lazy class initialization, while the
proof harness constructs a complete sealed JAR and attests it strictly.

**Proof:** unmodified sealed JAR → `ok`; repackaging, registry removal, a changed raw-listed
entry and a removed `#name` companion are each detected.

## 5. Native/C root mixed into the decision, with a pure-Java fallback

`AegisIntegrity.nativeRootDigest/attestNativeRoot/nativeRootOk/nativeRootStatus`, built on the
existing `AegisRuntime.nativeAvailable()/nativeBackend()` and `com.aegisj.nativebridge.NativeRoot`.

The attestation digest differs between the native root and the pure-Java fallback. The decision
requires the native root only when the operator opts in with
`-Daegisj.integrity.requireNativeRoot=true`; otherwise the Java fallback keeps stock JVMs
working. This round's environment actually loads `aegisj.dll` (`native:NATIVE`), and the
fallback was verified in a child with `-Daegisj.native.disabled=true` (`java-fallback`).

**Proof:** decision passes, digest is 64 hex characters, both domains differ, fallback child
reports `java-fallback`.

## Aggregate and response policy

`AegisIntegrity.hardenedDecodeGuard(namespace, owner, ordinal)` ANDs timing, stack shape,
native root and order attestation. Failures go through the existing `respond(reason)` switch:
`SILENT_WRONG` (silent poison / `isTampered()`), `CORRUPT_STATE` (`IllegalStateException`),
`DELAYED` (thread throws after 1.5 s), `CRASH` (`Runtime.halt(7)`). All four are exercised;
`CRASH` and `DELAYED` run in child processes so the harness stays safe.

---

## Proof commands and output

Build (fresh, from repo root):

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
...
[build] compiling 105 source files with --release 21
[build] PASS -> build\aegisj.jar (classes: build\classes-<pid>)
```

New plain-Java proof (compiled against the built classes plus cached ASM/lib jars):

```
javac --release 21 -encoding UTF-8 -cp <classes>;<lib+asm jars> -d build\test-classes \
      src\test\java\com\aegisj\AntiTamperHardeningTest.java
java -cp build\test-classes;<classes>;<lib+asm jars> com.aegisj.AntiTamperHardeningTest
...
--- (a) unmodified protected JAR passes every attestation ---
... 100 consecutive timing samples pass with no false positives ... detail: real=100/100
... strict cross-layer attestation passes on the unmodified JAR ... detail: ok
--- (b) stripping one <clinit> guard causes detection ---
... incomplete G/I order chain fails verification
... hardened decode guard poisons the stripped owner
--- (c) fresh-JVM / agent contexts yield poison ---
... GUARD=false, STACK=false, STACK_ONLINE=true, STACK_OFFLINE=false
--- (d) repackaging and missing entries are detected ---
... detail: jar-digest-mismatch; / no-raw-registry; / raw-mismatch:hard/B.class; / missing-name-hash:hard/A;
--- (e) response policies differ (safe subprocess for CRASH) ---
... DELAYED_OK=delayed:child-delayed ; CRASH response halts the JVM with exit code 7

[hardening] 53 checks, 0 failures
PASS
```

`scripts\verify.ps1` was run as required (twice, after fresh `build.ps1` runs).
`TestMain` passes 16/16, including `BALANCED/FORTRESS verifyAll() true on unmodified JAR` and
`FORTRESS packaged JAR runs via java -jar`, confirming the new injected guards do not break
existing behaviour. The new proof was re-run against the final full build and still reported
`[hardening] 53 checks, 0 failures / PASS`.

**External blocker at the time of the final runs:** `verify.ps1` aborted in tests owned by
other agents who were editing the anti-dump code concurrently. First run:

```
[FAIL] anti-dump preserves try/catch label bindings
[safety-regression] anti-dump preserves interface handlers and legal fields ->
java.lang.reflect.InvocationTargetException
[FAIL] anti-dump preserves interface handlers and legal fields
[verify] error: com.aegisj.SafetyRegressionTest exited with code 1
```

Third run (after that agent fixed `SafetyRegressionTest`):

```
[ai-test] 18 checks, 4 failures; predicate shapes = [double-written-field, lookupswitch]
FAIL
[verify] error: com.aegisj.AiHardeningTest exited with code 1
```

Both failures exercise only `EControlFlowEngine`/`AiHardeningPass` anti-dump shapes; none of the
files owned by this hardening round are on those paths (`EControlFlowEngine.java` and
`AiHardeningPass.java` were modified concurrently). `TestMain` itself still passes 16/16 in
these runs. Re-running once the other agent settles is required. The new test is not in
`verify.ps1`'s hard-coded test list (that script is not owned by this round), so its command is
documented above and it was run directly with 53/53 passing against the final full build.

---

## Ideas attempted / limits

- **Native attestation on this JVM:** no block — `native:NATIVE` is active and the fallback was
  proved with `-Daegisj.native.disabled=true`.
- **Guards stripped from `<clinit>`:** solved by ordinal-gap attestation at decode call sites
  rather than at watchdog time; the JVM initializes classes lazily, so a watchdog-time
  completeness check would false-positive before the app class is loaded. Attempting that
  naive design would produce spurious `respond("integrity")` on a clean `java -jar` launch, so
  the check was deliberately moved to the point where the owning class is guaranteed live.
- **Agent sees decrypted bytes (LIMITATIONS §1):** unchanged and acknowledged — any JVM-legal
  protection must hand real bytecode to the JVM. The new stack/timing/order checks make the
  *offline replay* of those bytes fail, but cannot hide bytes from a `premain` transformer.
- **CRASH policy:** cannot be exercised in-process; run in a child and asserted exit code 7.
