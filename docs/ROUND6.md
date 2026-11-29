# Round 6 — quick wins, structural layers, research

This round starts from the round-3 attack log and the audit in `docs/LIMITATIONS.md`.
Work is ordered by cost-to-attacker per unit of risk, and every item needs an artifact-level
suite before it is called done.

## Tier 1 — quick wins (implemented)

| Item | Implementation | Proof |
| --- | --- | --- |
| Neutral startup failure | Every protector-side setup failure in a packaged artifact prints `Unable to start.` and exits 1. The decision is written into `AegisBootstrap.<clinit>` by `IPackager`; an in-process unit call still throws, so diagnostics remain available (`aegisj.debug=true`). | `PayloadSecretBindingTest` (missing + wrong secret are neutral), `IntegrityEnforcementTest` (bootstrap still throws/proceeds in-process) |
| Metadata scrub | `renamer.scrubMetadata` removes class/field/method `Signature` and `kotlin.Metadata` / Scala signature annotations, and parameter names. FORTRESS pins it on. | `MetadataScrubTest` (9 checks: off keeps, on removes, output identical) |
| Float / double / class constants | `constants.encryptFloats`, `.encryptDoubles`, `.encryptClassLiterals`. Raw bits preserve NaN payloads and `-0.0`; class names are decrypted and resolved against the declaring class's loader by `AegisRuntime.classFor`. | `ConstantCoverageTest` (10 checks: byte-identical output, no float/double/target class `LDC`, names absent from the pool) |
| Performance | `controlFlow.timeWasterLoopOnLoopedMethods` defaults off: a method that already has a backward branch keeps the cheap time-wasters but does not receive the injected two-iteration loop. | `TimeWasterHotLoopTest` (9 checks: exactly one back-edge when off, two when on, identical output) |
| CI | `.github/workflows/ci.yml` (Windows, Temurin 21 full verify; dispatch/schedule matrix on Temurin 25, Semeru 21, Liberica 23) and `release.yml` (tag → build CLI + Studio → SHA-256 → GitHub release). The Maven cache is primed explicitly because `build.ps1` resolves ASM/SnakeYAML from `.m2`. | Workflow source; the first run is the integration proof |

## Tier 2 — structural

| Item | Status | Notes |
| --- | --- | --- |
| Keyed archive integrity | **Implemented** | `integrity.keyedIndex` writes `.i4`: HMAC-SHA256 over canonicalised `.i1/.i2/.i3`, keyed from the deployment secret (`FORTRESS`) or the protection seed. `AegisIntegrity` recomputes it before the plain layers are trusted. FORTRESS pins it on. `KeyedIndexTest` (9 checks) proves the MAC is not the plain SHA-256 and changes with the secret. |
| Runtime self-obfuscation | **Queued** | The injected runtime is still added after the renamer and only debug-stripped (`Injector.ensureRuntime`). The next slice is a seed-derived runtime package plus internal renaming, with a two-stage bootstrap for the loader itself. This is the largest remaining jump against the round-3 T3/T5/T6 path. |
| Native shipping | **Build path implemented; embedding queued** | Zig 0.17.1 cross-compiles the existing C root to `aegisj.dll` (Windows x64) and `libaegisj.so` (Linux x64) via `scripts/build-native-zig.ps1`; both were built and the DLL reports `NATIVE` / `NATIVE-WIN32` under `-Daegisj.native.path`. The next slice embeds the library as a resource, extracts it under a neutral name, and makes FORTRESS strict. |

## Tier 3 — research

These remain large, separate projects. They are not claimed as implemented:

- **SSA local spilling** before flattening, to cover methods whose local slots have more
  than one verifier type (`docs/LIMITATIONS.md` §8.2).
- **Parameter packing** as an opt-in ABI-breaking pass (P63), never on by default.
- **J2C native translation** (P66–P69). Needs a bytecode-to-C emitter, a toolchain matrix and
  a differential parity harness; the licence position forbids copying `OpenMyJ2C`.

## Validation gates

1. `scripts\build.ps1` and the full `scripts\verify.ps1` green.
2. `scripts\verify-all-jvms.ps1` on HotSpot 21/25, OpenJ9 21 and Liberica NIK.
3. A fresh blind attack (round 4) against the new artifact; the acceptance is "the loader
   path is no longer readable and the keyed index cannot be repaired without the secret",
   not a claim of unbreakability.
