# Improvement round — 2026-11-25

This round started after another session had extended AegisJ and left the verify script broken:

```
Error: Could not find or load main class .native.disabled=true
[verify] error: com.aegisj.NativeFlagParityTest exited with code 1
```

## Fixed first
- `scripts/verify.ps1` and `scripts/verify-all-jvms.ps1`: quoted the
  `-Daegisj.native.disabled=true` JVM argument so PowerShell passes it as one token.
  Result: `NativeFlagParityTest` 36/36 PASS and the full suite green (14 suites, ~450 checks).

## Flag audit
A source-wide scan found 14 configuration fields that were parsed but never read by any pass:
`archiveEncryption`, `customBsmDescriptor`, `encryptedOperands`, `fakeDecryptors`, `hideAccess`,
`honeypots`, `keepDecoys`, `keyFromEnvironment`, `nonzeroDerivedIv`, `overloads`,
`runtimeAlgorithmStrings`, `specialCallerMismatch`, `stackTraceTranslator`, `statefulDecode`.
Four parallel workstreams now wire these to real behaviour and add new anti-tamper /
obfuscation implementations. Each stream owns disjoint files and must prove its changes with
new plain-Java tests and a full `scripts\verify.ps1` run.

## All four streams complete

| Stream | Result | Report | New test |
|---|---|---|---|
| Constants / packager flags | 6 flags wired | `docs/reports/FLAG_WIRING_CONSTANTS.md` | `ConfigFlagsTest` 33/33 |
| Renamer / bait / reflection flags | 8 flags wired | `docs/reports/FLAG_WIRING_NAMING_BAIT.md` | `ConfigFlagsNamingTest` 45/45 |
| Anti-tamper hardening | 5 new mechanisms | `docs/reports/ANTI_TAMPER_HARDENING.md` | `AntiTamperHardeningTest` 53/53 |
| Obfuscation improvements | 7 new families | `docs/reports/OBFUSCATION_IMPROVEMENTS.md` | `ObfuscationEnhancementTest` 68/68 |

`AiHardeningPass` / `EControlFlowEngine` regressions found during integration were fixed by
restricting MBA to straight-line methods and excluding string literals near `IF_ACMPEQ` from
splitting — 5 predicate shapes now emitted and the protected JAR runs correctly.

## Final verification (after all streams)

```
scripts\build.ps1                     [build] PASS (105 source files)
scripts\verify.ps1                    14 suites: 16+39+44+19+18+23+14+36+95+11+41+22+55+117
                                      = 550 assertions, 0 failures, PASS
java -jar build\aegisj.jar --emitted  94 emitted / 4 BLOCKED / 0 catalogue-only
challenge\protected-v5.jar (regenerated): runtime correct, no `aegisj` names,
  the original T3 offline-decrypt attack fails with ClassNotFoundException.
```

---

# Improvement round — 2026-11-26 (round-2 blind deobfuscation)

The second blind challenge **succeeded**: `challenge/round2/DEOBFUSCATION_LOG.md` documents a
complete static break — 12 recovered classes, 36/36 payload entries decrypted offline, CFR and
Vineflower output, byte-exact oracle reproduction and a 20/20 CLI case suite. The clean
application JAR was generated outside the workspace and deleted before the attack, so the
attacker had only the protected JAR and a black-box oracle.

## The attack's checklist, and what now answers it

| The attacker exploited | Now |
|---|---|
| 4 of 6 classes kept their names (`main`/`<clinit>` owners were frozen as entry points) | `entryClasses` (name-resolved only) vs. `reachableClasses` (trimmer input) |
| the main class was never renamed | it is renamed; `IPackager.findMainClass` maps it through `ctx.nameMapping` |
| the payload key was recomputable from the artifact | 512-round KDF + deployment secret |
| the boot record was a brute-forceable 1-byte XOR | AES-GCM with a secret-bound key |
| the invokedynamic selector cipher was seed-only | the secret is mixed into every counter block |
| the stateful decoder chain was reproducible | the secret is mixed into `statefulDigest` |
| the fragment codec embedded the literal key `60028` | `CipherKit.fragKey()` derives it at run time |
| the polymorphic site MAC was recomputable | the secret is mixed into `siteMac` |
| the MBA coefficient was always `-2` | it rotates per call site |
| malformed `Signature` attributes sat on application classes | they live on dedicated decoy classes |
| 13 extra public synthetic methods | protector-generated members are package-private |
| the original package `vlt` survived | every package moves to a neutral `x<base36>/` package |
| the build seed was published in the markers | the markers carry a non-invertible build tag |
| the application `long` constants were recoverable | `encryptLong`/`encryptInt` are secret-bound |
| the virtualized program key sat in the clear at bytes 4–7 | it is masked with the deployment secret |

## Round-3 correctness pass (2026-11-27)

The round-2 hardening was followed by a full regression sweep over the whole test corpus. Six
real defects surfaced — four of them in the *protector*, two of them in the *test harness* — and
all six are fixed. The table below names them; the detailed entries are P29–P33 in
[`IMPLEMENTATION.md`](IMPLEMENTATION.md).

| The defect | Now |
|---|---|
| a nest member was renamed into a package its host never entered — illegal under JVMS §5.4.5, the JVM rejected the class with a `ClassFormatError` | the package map pins the packages of the frozen classes to themselves (`ARenamer.computeClassMap`) |
| four passes injected `private static` fields into **interfaces** — illegal under JVMS §4.5, the class failed to load with "interface field must be static, public and final" | one helper, `Injector.staticFieldAccess`, derives the legal flags from the owner kind |
| the aggregate protection-site check compared counts for **equality** and therefore rejected the untouched artifact of every flattened build (`expected=1 actual=4`) | the aggregate is a lower bound (`actual >= expected`): only a *missing* site is tampering |
| the AI-style analyzer's clean-room cipher used the stale `\|aegisj-v1` key domain, so it recovered nothing — even from an unprotected build | the analyzer derives under both the `\|algo-runtime\|` and the `\|algo-folded\|` domain and keeps the acceptable candidate |
| the analyzer's proximity scan picked up the guard bait (`"aegisj-caller"`, the `sample.Sample/0xc0ffee` decoy) instead of the constants of a flattened method | a shape based scan finds the token by its cipher magic and the owner by its internal-name shape, wherever the control-flow pass moved them |
| `GovernorTest`, `HiddenClassTest` and `ConfigFlagsNamingTest` looked up their runtime classes and payload resources by their old names, and `GovernorTest` skipped four checks after an early `return` | the suites recognise the runtime by shape (a distinctive method it declares) and the payload by its content-addressed layout; all 44 `GovernorTest` checks now run |

The effect on the resistance metric is the point of the last two rows: the analyzer now reports
the *truth* about an unprotected build.

| Artifact | `constantsRecovered` | `easyDecryptorShapes` | `readability` | verdict |
|---|---|---|---|---|
| unhardened (BALANCED, no anti-AI switches) | 4 | 1 | 76.67 | `SUCCEEDED` — a scripted analyst breaks it |
| hardened (HARD + anti-AI switches) | 0 | 0 | 29.09 | `FAILED` — the classic shapes are gone |

Before the fix the analyzer reported `FAILED` for **both**, which made the metric useless as
evidence.

## Round-4 correctness pass against a real application (2026-11-27)

The round-3 work was then used on a program that was never written for the protector:
`AshenDepths.jar` (219 513 bytes, 85 entries — 47 classes plus 38 shipped `.java` sources).
The original passes its own self-test:

```text
java -jar AshenDepths.jar --selftest 6000
-----------------------------
SELF-TEST PASSED
total time 3170ms          (exit 0)
```

The application turned out to be the best bug report the project ever had: it exercises
lambdas, method references, a worker thread, a `Map.merge` with a `BiFunction`, deep call
chains and a hot inner loop. Nine real defects surfaced — six in the protector, two in the test
harness and one in the analysis. All nine are fixed; the detailed entries are P34–P46 in
[`IMPLEMENTATION.md`](IMPLEMENTATION.md).

| The defect | Now |
|---|---|
| duplicating a static write cloned the *producer* of a `PUTSTATIC`; for `NEWARRAY` the clone lost the element count the instruction consumes, so the stack underflowed (`NegativeArraySizeException: -1`) | the duplication works on the stack level (`DUP`/`DUP2` before the write, a second `PUTSTATIC` after it) |
| five more field injections could put a `private static` field into an **interface** — illegal under JVMS §4.5 | every field injection goes through `Injector.staticFieldAccess` |
| `EControlFlowEngine.stackEffect` returned `-1` for `NEWARRAY`/`ANEWARRAY`; their net effect is `0` | the helper returns `0` |
| the renamer renamed a method that implements an **externally declared** contract, so the artifact died with `AbstractMethodError: java/lang/Runnable.run()V` at thread start | `analysis/ExternalContracts` resolves the external supertypes and freezes every declaration that implements one of their contracts |
| with `overloads=false` an override chain diverged, and an interface's abstract method was not even part of the chain | `ARenamer.overrideGroups` unions the in-JAR override chains; only `private` and `static` are excluded from the graph |
| the renamer rewrote the **`invokedynamic` call-site name** — for a lambda that name *is* the SAM name, so any unrelated method with the same simple name decided it | `mapInvokeDynamicMethodName` never rewrites the name; the SAM of an in-JAR functional interface is frozen as well |
| a package-private `static` method was injected into an **interface** — illegal under JVMS §4.4.3 | `Injector.methodAccess` derives the legal flags from the owner kind |
| the "dead" exception regions were **not** dead: the exception was constructed (and its stack trace captured) before the always-true branch skipped the `ATHROW` — the artifact never finished its self-test | the predicate is evaluated *before* the construction; the exception stays inside the protected range, but nothing is allocated on the executed path |
| a protected hot loop was about **100× slower** than the original: every constant read paid a fresh AES-GCM cipher and a fresh SHA-256 | the plaintext is memoised (`CipherKit.STRING_CACHE`) |

Two of the findings were in the **harness**, not in the protector:

- `scripts/ashen-probe.ps1` accepted the intermediate line `all 15 floors generate` as proof
  that an artifact worked. The application prints that line about two lines before it fails, so
  every case looked green while the artifact actually died with an `AbstractMethodError`.
- the same script used `Start-Process -PassThru`, whose `ExitCode` is **never** populated in
  this PowerShell (verified: it stays empty even for `java -version`), so the exit code could
  not be checked at all. The runner now uses `System.Diagnostics.Process`.

The sweep is 19 cases (`alloff`, 17 single-flag cases and the `flattening`/`branchFlattening`
pair, which need both switches off to be disabled). Every case builds its own artifact and runs
the real game to `SELF-TEST PASSED`.

## Port round (2026-11-27)

The techniques of two published obfuscators were studied and re-implemented from their
**documented behaviour**: `YumeGod/OpenMyJ2C` (a decompiled JNIC) and
`Fadouse/neko-obfuscator` (GPL-3.0). No code was copied; see the licence position in
[`PORT_ROUND.md`](PORT_ROUND.md).

Twelve items landed, every one proved on an artifact:

| Phase | Items | Test |
|---|---|---|
| A — ABI correctness | P49–P55 | `AbiContractTest` (19 checks), `CodeSizeBudgetTest` (20) |
| B — remove the protector's fingerprints | P56–P58 | `ArtifactFingerprintTest` (9) |
| C — key dispatch and keyed control flow | P59–P60 | `KeyDispatchTest` (14), `KeyedCffTest` (10) |

Two things the round changed in the shipped FORTRESS profile: every eligible method now
carries a hidden `long` that the callee checks (P59), and eligible bodies are rebuilt as a
token dispatcher loop (P60). Both transforms **decline** any shape they cannot prove safe, so
enabling them costs coverage, never correctness — the rule is recorded in
[`LIMITATIONS.md`](LIMITATIONS.md) §8.2.

The remaining items (P61–P69) are recorded as BLOCKED in `PORT_ROUND.md` with the reason for
each. The two large ones — method parameter packing and native translation — are product
decisions as much as engineering ones: the first destroys stack traces and any external ABI,
the second changes the deliverable from a portable JAR to a per-platform binary.

The round also exposed one serious pre-existing defect that the existing suites had not
covered: a **caller-checked constant returned poison in every packaged artifact**. The payload
loader defines the application classes from an in-memory buffer, so their `CodeSource` has no
location; the strict caller check compared locations, failed, and every checked decryptor
returned its poison value. A protected fixture printed `-559038686` instead of `58`. The exact
caller-name binding is now evaluated first and is authoritative (C1 in
[`IMPLEMENTATION.md`](IMPLEMENTATION.md)).

## Deployment model

```text
build   :  java -Daegisj.key=<secret> -jar build\aegisj.jar --config … --input … --output …
deployed:  java -Daegisj.key=<secret> -jar protected.jar
```

`packager.payloadSecret` is `false` by default and **always `true` in FORTRESS**. With the
binding on, the build refuses to publish an artifact and the artifact refuses to start without
the secret. The secret is never written into the artifact, the mapping file or the canary.

## Replay probe

`challenge/round2/analysis-tools/replay_attack.py` was rewritten to model the hardened
derivations exactly (`mix`, `bindEnvironment`, both salt halves, the 512-round KDF, the
secret mixing and the AES-GCM boot record). It replays the two steps of the original attack:
seed recovery through the legacy XOR, and offline payload decryption. The result is archived in
`challenge/round2/REPLAY_RESULT.md`.

