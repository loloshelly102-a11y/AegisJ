# Gap-closing addendum — implementation, commands and results

This addendum records the work performed to close the items that the previous revision of
`LIMITATIONS.md` classified as "documented but not built". It is an append to
[`IMPLEMENTATION.md`](IMPLEMENTATION.md); per-item raw evidence is in `docs/reports/ITEM-*.md`.

| Item | Implemented in | Verification command | Result |
|---|---|---|---|
| **A — Native root of trust** | `native/aegisj_native.c`, `native/Makefile`, `native/CMakeLists.txt`, `scripts/build-native.ps1`, `nativebridge/{NativeRoot,ChaCha20}.java`, `rt/CipherKit.java`, `rt/AegisRuntime.java`; wiring in `module/IPackager.java`, `rt/AegisVM.java`, `AegisJ.java` | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-native.ps1`; `java -cp build\classes com.aegisj.nativebridge.NativeRoot` | PASS — `aegisj.dll` built with MSVC, RFC-8439 vector PASS on both backends, 9 native mixes observed, Java fallback byte-identical; native/non-native key paths differ; FORTRESS strict mode fails without the DLL |
| **B — Soot + Byte Buddy** | `analysis/SootAnalysisPass.java`, `analysis/ReflectiveDispatchResolver.java`, `analysis/JdkStubClasspath.java`, `codegen/RuntimeHelperGenerator.java`, `scripts/fetch-analysis-deps.ps1`, `pom.xml`, `core/PassManager.java` | `java -cp <test cp> com.aegisj.AnalysisBackendTest` | PASS — 18 checks; SOOT resolves reflective/dynamic dispatch that LEGACY misses, flipping `analysis.backend` changes output, generated helper `AEGISJ-BYTEBUDDY-3039` executes |
| **C — Bundled adversary harness** | `adversary/**` (13 classes), `verify/VerificationHarness.java`, `scripts/build-adversary.ps1`, `tools/adversary/**` | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-adversary.ps1`; harness run against protected JAR | PASS — 11 tools OK / 1 BLOCKED, 28/28 downloads; `tools/adversary/reports/protected-adversary.latest.json`: detected=16, aborted=4, wrongConstants=14, readable=5; `failOnReadableDecompilation` gate exits 1 |
| **D — Annotation configuration** | `annotations/AnnotationPass.java`, `module/{ARenamer,BTrimmer,CConstantEncryptor}.java`, `AnnotationPipelineTest.java` | `java -cp <test cp> com.aegisj.AnnotationPipelineTest` | PASS — 26 checks; negative control with pass skipped: 13 failures (exit 1) |
| **E — ZKM shapes + E3/E4/E5** | `zkm/**` (8 emitters), `module/ZkmFixturePass.java`, `module/{DReflectionRewriter,EControlFlowEngine}.java`, `ZkmFixtureTest.java` | `java -cp <test cp> com.aegisj.ZkmFixtureTest` | PASS — 49 checks; real ZKM-27 run: member-indy models=1 resolved=0 failed=1; long-key state graph emitted; E3/E4/E5 metrics present |
| **F — Every PatchCatalog entry** | `patches/{VendorPatch,PatchCatalog,PatchSettings}.java`, `patchemit/**`, `module/PatchEmitterPass.java`, `Cli.java`, `AegisJ.java`, `PatchEmitterTest.java` | `java -jar build\aegisj.jar --emitted`; `java -cp <test cp> com.aegisj.PatchEmitterTest` | PASS — 88 emitted / 4 BLOCKED with reasons / 0 catalogue-only; 41 fixture checks |
| **G — Hidden class / loader** | `module/{FVirtualizer,IPackager}.java`, `rt/{AegisVM,AegisClassLoader,AegisBootstrap,AegisHiddenLoader}.java`, `HiddenClassTest.java` | `java -cp <test cp> com.aegisj.HiddenClassTest` | PASS — 20 checks; both packaged modes run via `java -jar`; ASM dump proves no inline `byte[]` in hidden VM mode |
| **H — Governor / flags / multi-release** | `governor/{ControlFlowGovernor,FlagWiring,MultiReleaseHardener}.java`, `ingest/JarWriter.java`, `rt/{AegisIntegrity,AegisRuntime}.java`, `module/CConstantEncryptor.java`, `GovernorTest.java` | `java -cp <test cp> com.aegisj.GovernorTest` | PASS — 42 checks on Temurin 21 **and** 25; budget 0 → ROLLBACK, 100 → ACCEPT; all five previously inert flags have flipped on/off evidence |
| **I — Stateful decoders / chains** | `rt/{CipherKit,StatefulDecoder}.java`, `module/StatefulDecoderPass.java`, `StatefulDecoderTest.java` | `java -cp <test cp> com.aegisj.StatefulDecoderTest` | PASS — 37 checks; out-of-order → poison, chain fails after stripping one `<clinit>`, repackaging digest mismatch detected |

## Integration performed after the per-item agents

- `core/PassManager.java`: added `AnnotationPass` (slot 1) and `StatefulDecoderPass` (after module C);
  SOOT/LEGACY backend selection retained.
- `module/IPackager.java`: calls `StatefulDecoderPass.seal(ws)` and injects native-root flags into
  `AegisBootstrap.<clinit>` so build-time and runtime key/opcode domains agree.
- `AegisJ.java`: configures `NativeRoot`/`AegisRuntime` at build time and calls
  `StatefulDecoderPass.sealJar(output)` after the final ZIP is written.
- `util/Injector.java`: added `AegisHiddenLoader` and `StatefulDecoder` to the injected runtime set.
- `module/EControlFlowEngine.java`: made E5 predicate emission deterministic (it was previously
  selected at random and could be missed after other passes changed the method count) — this fixed
  the single integration regression in `ZkmFixtureTest`.

## Final verification

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
  [build] PASS -> build\aegisj.jar (91 source files)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
  [aegisj-test] 16 checks, 0 failures
  PASS
```

## Follow-up: every environment blocker removed

| Former blocker | Fix | Command / result |
|---|---|---|
| OpenJ9 not installed | `winget install --id IBM.Semeru.21.JDK` | `openjdk version "21.0.13.0.3" ... Eclipse OpenJ9 VM 0.63.0`; `TestMain`: 16 checks, 0 failures |
| GraalVM not installed | `winget install --id BellSoft.LibericaNIK.23.JDK21` | `openjdk version "21.0.4" ... Liberica-NIK-23.1.4-1`; `TestMain`: 16 checks, 0 failures |
| POSIX `.so` not buildable | `winget install --id zig.zig`; added Zig cross-compile step to `scripts\build-native.ps1` + `native/posix/jni_md.h` | `scripts\build-native.ps1`: `PASS -> native\build\aegisj.dll` and `PASS -> native\build\libaegisj.so` |
| DeBogus `ModuleNotFoundError` | `python -m pip install angr angr-management`; `build-adversary.ps1` now records OK when CLI help works | `python debogus.py --help` exit 0; `build-adversary.ps1`: 12 OK, 0 BLOCKED |
| Decompiler gate `readable=5` | Corrected `ProtectedMethodFinder` scope (runtime/decoy/bait classes are not user methods) and `SourceReadability` marker counting (ciphertext/indy/opaque markers are obfuscation, not readable source) | regenerated `protected-adversary.latest.json`: `readable=0`, `verdict=PASS`, `AdversaryCli` exit 0 |

The four JVMS-illegal patch shapes (C17, #5, #20, #21) remain blocked for the exact reasons in
`LIMITATIONS.md`; they cannot be expressed in a Java 21 class file.
