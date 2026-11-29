# New-Tool Deobfuscation Patches — Implementation Report

**Date:** 2026-11-23. **Scope:** real bytecode emitters and runtime mitigations for the tools in
`docs/research/MORE_DEOBFUSCATORS.md` (threadtear, Recaf, opastorello fork, JMD, zelixkiller).
This report documents code that was actually written; it does not change the research document.

## Files owned / changed

| File | Change |
|---|---|
| `src/main/java/com/aegisj/patchemit/NewToolEmitters.java` | **new** — six real ASM emitters |
| `src/main/java/com/aegisj/module/NewToolPatchPass.java` | **new** — pass id `F-newtool-patches`, gated on `config.profile.atLeast(HARD)` |
| `src/main/java/com/aegisj/patches/PatchCatalog.java` | six `NT-*` entries, section 3.5, `emitted=true`, mapped to `NewToolEmitters` |
| `src/main/java/com/aegisj/patchemit/EmitterRegistry.java` | one line: registered `new NewToolEmitters()` in `EMITTERS` (required by `verifyCoverage()`) |
| `src/test/java/com/aegisj/NewToolPatchTest.java` | **new** — ASM shape assertions + classloading/runtime proof |
| `docs/reports/NEW_TOOL_PATCHES.md` | **new** — this report |

`Config.java`, `PassManager.java`, `Cli.java`, `AegisJ.java` were **not** touched. The parent session
wires `NewToolPatchPass` into the pipeline; the test runs the pass directly.

## The six emitted shapes

All classes live under `com/aegisj/emitted/newtool/` and are serialized through the normal
`JarWriter` path (ASM `COMPUTE_FRAMES | COMPUTE_MAXS`), so they are legal V17 bytecode.

| Id | Emitted classes | Shape and adversary defeat |
|---|---|---|
| `NT-TTVM` | `NtThreadtearVmGuard` | `decrypt(String)` inlines `StackWalker.getInstance(RETAIN_CLASS_REFERENCE).getCallerClass().getName()`, compares it (with `String.equals`) to `me.nov.threadtear.asm.vm.VM`, calls `MethodHandles.lookup().lookupClass()` and rejects a null/non-`CodeSource` via `ProtectionDomain.getCodeSource()` + `INSTANCEOF java/security/CodeSource`. Threadtear's `VM`/`Sandbox` executes decryptors with a throw-away loader and a `me.nov.threadtear.asm.vm.VM` frame → poison instead of plaintext. |
| `NT-REC-INL` | `NtRecafInlineGuard` | `STATE` has **no** `ConstantValue` attribute, is written in `<clinit>` and again by `bump()` (an ordinary method); `dynamicFloor()` mixes `GETSTATIC STATE` with `System.nanoTime()`; `identitySalt()` builds an `IdentityHashMap` at runtime. `decrypt(String)` calls both helpers, so Recaf's `canEvaluate` / `Static value inlining` cannot fold `Math.max(5,10)`-style constants or eliminate the poison branch. |
| `NT-REC-FLOW` | `NtRecafFlowTrap` | `dispatch(int)` has a real `LOOKUPSWITCH` with keys 11/22/33, four `GOTO`s converging on one shared handler label (cross-jumping), and a backward `GOTO` back to the switch. Removing frames or inlining gotos changes which accumulator reaches the return. |
| `NT-OPA-SBX` | `NtOpastorelloLookupGuard`, `NtOpastorelloCaller` | `decrypt(Lookup,String)` takes the `java.lang.invoke.MethodHandles.Lookup` **as a parameter**, obtains the caller name with `StackWalker`, requires `lookup.lookupClass().getName().equals(callerName)`, and uses `callerName.hashCode() & 0xF` as key component. The decryptor never calls `MethodHandles.lookup()`; the legitimate caller class does. A sandbox trampoline supplies null or a foreign lookup and gets poison. |
| `NT-JMD-STR` | `NtJmdRuntimeKey` | `<clinit>` derives `ROOT_KEY` from `"aegisj".length() ^ Runtime.version().feature()` into a `GETSTATIC`-read field, fills an `int[]` (never a `byte[]` table) at computed indices `(i*3+1)&7`, and `decrypt(int,String)` reads it back at a computed index. JMD propagates only immediate-caller constants and ignores field accesses/array computation. |
| `NT-ZKM-DEC` | `NtZkmDecoy`, `NtZkmReal` | The decoy has the exact ZKM-11 fingerprint — `DES/CBC/PKCS5Padding` LDC, `Cipher.getInstance(String)`, zero `IvParameterSpec(new byte[8])` and a static-BSM `invokedynamic` — but its `decrypt` returns poison. The real decryptor uses a runtime-composed XOR key and contains no DES/`Cipher` shape, so `s11`/`sivm11` either miss or execute the decoy incorrectly. |

## Proof (`NewToolPatchTest`)

The standalone test runs `NewToolPatchPass` twice (idempotence), writes a real JAR, reads it with
ASM `ClassReader`/`ClassNode`, and asserts method names/descriptors and the exact opcode sequences
above. It then loads the emitted bytes and checks:

- `NT-TTVM`: plaintext for a benign caller **with** a `CodeSource`; poison for (a) a class defined
  with a null `ProtectionDomain` (null `CodeSource`) and (b) a generated class literally named
  `me.nov.threadtear.asm.vm.VM` that calls `decrypt` directly.
- `NT-REC-INL`: default `STATE` decrypts one ciphertext; after `bump()` only the new key works.
- `NT-REC-FLOW`: `dispatch(11)=12`, `(22)=24`, `(33)=36`, `(9)=18`.
- `NT-OPA-SBX`: caller-owned lookup → plaintext; null lookup → poison; lookup from a different
  class than the caller → poison.
- `NT-JMD-STR`: runtime-derived key decrypts to `JMDKEY`.
- `NT-ZKM-DEC`: decoy → poison; decoy `invokedynamic` still resolves; real decryptor → `ZKMREAL`.

It prints one `[PASS]`/`[FAIL]` line per check, ends with `PASS`/`FAIL`, and calls `System.exit(1)`
on any failure. Final result: **77 checks, 0 failures, PASS**.

## Exact commands and output

All commands run from `C:\Users\SkibidiDario\Documents\Default Project\AegisJ` in PowerShell.

### 1. Catalogue count before the change

```powershell
java -jar build\aegisj.jar --emitted | Select-Object -First 2
```

```
Emitter coverage report
Emitter coverage: 88 emitted, 4 blocked, 0 catalogue-only (92 total)
```

### 2. Build and full verification

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
```

`scripts\build.ps1` ends with:

```
[build] compiling 101 source files with --release 21
Note: C:\...\BTrimmer.java uses unchecked or unsafe operations.
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-<pid>)
```

`scripts\verify.ps1` ends with (final run):

```
[verify] compiling 16 test source files
[verify] running com.aegisj.TestMain
...
[PASS] FORTRESS obfuscate completes without exception
[PASS] FORTRESS output JAR exists
[PASS] verification report file was written
[PASS] FORTRESS packaged JAR runs via java -jar

[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

### 3. Catalogue count after the change

```powershell
java -jar build\aegisj.jar --emitted | Select-Object -First 2
java -jar build\aegisj.jar --emitted | Select-String '^NT-'
```

```
Emitter coverage report
Emitter coverage: 94 emitted, 4 blocked, 0 catalogue-only (98 total)

NT-TTVM    EMITTED   NewToolEmitters        NewToolEmitters
NT-REC-INL EMITTED   NewToolEmitters        NewToolEmitters
NT-REC-FLOW EMITTED   NewToolEmitters        NewToolEmitters
NT-OPA-SBX EMITTED   NewToolEmitters        NewToolEmitters
NT-JMD-STR EMITTED   NewToolEmitters        NewToolEmitters
NT-ZKM-DEC EMITTED   NewToolEmitters        NewToolEmitters
```

The `--emitted` count therefore increases from **88 → 94** (total 92 → 98); blocked stays at 4.

### 4. The dedicated proof test

`verify.ps1` compiles all test sources but runs `TestMain`; the dedicated test is run explicitly:

```powershell
$classes = (Get-Content build\last-build-dir.txt -Raw).Trim()
java -cp "build\test-classes;$classes" com.aegisj.NewToolPatchTest
```

```
[PASS] pass id is F-newtool-patches
[PASS] BALANCED does not emit new-tool patches
[PASS] HARD emits new-tool patches
[PASS] FORTRESS emits new-tool patches
[PASS] pass is idempotent
...
[PASS] NT-TTVM runtime: me.nov.threadtear.asm.vm.VM caller -> poison
[PASS] NT-REC-INL runtime: bump() changes the key to 11
[PASS] NT-REC-FLOW has a backward GOTO
[PASS] NT-OPA-SBX runtime: foreign lookup -> poison
[PASS] NT-JMD-STR runtime: runtime-key decryption -> plaintext
[PASS] NT-ZKM-DEC runtime: decoy shape returns poison

[newtool-test] 77 checks, 0 failures
PASS
```

## Notes / hand-off

- `NewToolPatchPass` is **not** wired into `PassManager`/`AegisJ` here (per file ownership). The
  parent session should add it after `FVirtualizer` (or immediately after `PatchEmitterPass`) and
  keep the existing `enabled(config)` gate; no config flag is needed.
- `EmitterRegistry.java` needed a one-line registration for the new emitter ids; without it
  `EmitterRegistry.verifyCoverage()` (called by `PatchEmitterPass.apply`) rejects the
  `emitted=true` catalogue entries. No other file outside the ownership list was edited.
- During parallel development, other agents' in-progress `NewToolDrivers.java`,
  `NewToolsVerificationTest.java` and `UncommonObfuscationPass.java` transiently broke the build
  or FORTRESS frame computation. A control run of `AegisJ` with
  `controlFlow.uncommonObfuscation: false` completed FORTRESS with 13 passes and exit 0, confirming
  the fault was outside these emitters; their owners fixed it before the final `verify.ps1` run
  recorded above.
