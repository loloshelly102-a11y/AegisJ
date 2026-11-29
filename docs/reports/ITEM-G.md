# ITEM G — Hidden-class / loader redesign

Status: **implemented, end-to-end verified (20/20 checks)**. Nothing in this item is BLOCKED.

Scope: `packager.hiddenClass` and `virtualizer.hiddenClassPayload` are now real runtime paths
backed by `Lookup.defineHiddenClass`, not note/decoy resources. E3/E4/E5 (all-indy,
MutableCallSite morphing, arithmetic-circuit state) were deliberately **not** touched — they
belong to the D/E agents.

---

## 1. Files changed

| File | Change |
|---|---|
| `src/main/java/com/aegisj/module/IPackager.java` | Replaced the `aegisj-hidden-class*.md/txt` decoys with a real AES-GCM encrypted entry-point payload under `aegisj-hidden/`, manifest flags `AegisJ-HiddenClass`/`AegisJ-HiddenMain`, an injected `aegisj$hiddenDefine(byte[])` helper on the main class, and a caller-check short-circuit for hidden mode. Added `ensureHiddenLoader(Workspace)` used by both packs, plus a defensive injection of nested runtime classes (`CipherKit$InlinedChaCha`) so a packaged JAR stays self-contained. |
| `src/main/java/com/aegisj/module/FVirtualizer.java` | With `hiddenClassPayload=true`, generates a per-method hidden *holder class* (`com/aegisj/rt/VmHolder_…`) whose `data()` returns the VM program, encrypts its bytes with AES-GCM under `aegisj-vm/…holder.bin`, and rewrites the virtualized method to call `AegisHiddenLoader.vmProgramFromHolder(path, seed)`. `false` keeps the original inline `byte[]` path unchanged. |
| `src/main/java/com/aegisj/rt/AegisClassLoader.java` | Added `decryptToken(byte[]/String, seed, owner)` shared by the loader, hidden-class and VM-holder paths. `findClass` now uses it. |
| `src/main/java/com/aegisj/rt/AegisHiddenLoader.java` | **New.** `invokeHiddenMain(...)` decrypts the hidden main payload, defines it with `defineHiddenClass(bytes, true, NESTMATE)`, caches it and invokes `main` reflectively. `vmProgramFromHolder(...)` decrypts the holder resource, defines it as a hidden class, calls `data()`. Sets `aegisj.hiddenClass=true` and exposes `hiddenClassUsed()`; prints a one-line diagnostic. |
| `src/main/java/com/aegisj/rt/AegisBootstrap.java` | Reads the manifest flag and dispatches through `AegisHiddenLoader` by reflection when hidden mode is on; the original `AegisClassLoader` path is untouched otherwise. |
| `src/test/java/com/aegisj/HiddenClassTest.java` | **New.** 20 artifact-level checks: builds 4 jars, compares resource names, runs both packaged jars with `java -jar`, checks the hidden-class diagnostic, loads VM jars in-process for correctness, and dumps both virtualized methods with ASM. |
| `docs/reports/ITEM-G.md` | **New.** This report. |

No other files were edited. In particular `Config`, `AegisRuntime`, `AegisIntegrity`,
`Injector`, `AegisJ`, `TestMain`, `TestFixtures`, `build.ps1` and `verify.ps1` are untouched.

---

## 2. Design notes / Java 21 constraints

* On Java 21, `Lookup.defineHiddenClass(byte[], boolean, ClassOption...)` returns a
  **`MethodHandles.Lookup` on the new class**, not a `Class<?>`. The hidden `Class` is obtained
  with `.lookupClass()`. (Verified with `javac --release 21` on Temurin 25; the JDK 21 Javadoc
  confirms the signature.)
* `defineHiddenClass` requires the class bytes to name a class **in the same runtime package as
  the lookup class**, and requires a **full-privilege** lookup. `AegisHiddenLoader` lives in
  `com/aegisj/rt`, so it cannot directly define `sample.Sample`. `MethodHandles.privateLookupIn`
  was tried first and failed at runtime with
  `IllegalAccessException: sample.Sample/com.aegisj.rt.AegisHiddenLoader does not have full privilege access`
  because teleporting across classloader-created unnamed modules drops MODULE access. The final
  design injects `aegisj$hiddenDefine(byte[])` into the real main class; its
  `MethodHandles.lookup()` has full privilege in the correct package, and the hidden copy is a
  **NESTMATE of the real main class**, which is required because module D's indy-routed private
  helpers (`aegisj$hop$…`) are accessed from the hidden class.
* A hidden class's `Class.getName()` is `sample.Sample/0x…`; caller-name checks in
  `AegisRuntime.sc/ic/jc` therefore return poison strings (`\0aegisj\0`). In hidden mode
  `IPackager` short-circuits `AegisRuntime.callerIs` when the `aegisj.hiddenClass` system
  property is set (set by the bootstrap before `main` runs). Decryption keys are unchanged.
* VM programs are stored inside a generated holder class, not as raw `.bin` bytes. The holder
  bytes are AES-GCM encrypted at rest with owner `vm-holder`; the holder is defined via a
  full-privilege `MethodHandles.lookup()` in `AegisHiddenLoader` (same package `com/aegisj/rt`).
  The virtualized method itself has no `NEWARRAY T_BYTE`/`BASTORE`.

---

## 3. Commands and results

### 3.1 Artifact test (plain-Java harness)

```
powershell -ExecutionPolicy Bypass -File build\itemg-test\run.ps1
```

Output (last lines, full log: `build/itemg-test/hiddenclass-test.log`):

```
[PASS] hiddenClass changes output JAR contents
[PASS] hiddenClass adds aegisj-hidden/sample/Sample.class
[PASS] hiddenClass removes the old decoy note
[PASS] non-hidden path keeps aegisj-payload classes
[item-g] detail: exit=0 out=hello AEGISJ_SECRET_LITERAL_7f3a91 reflective-payload
[PASS] non-hidden packaged JAR runs via java -jar
[PASS] non-hidden packaged JAR prints the fixture output
[PASS] non-hidden packaged JAR does NOT report hiddenClass=true
[item-g] detail: exit=0 out=[aegisj] hiddenClass=true (defineHiddenClass invoked: hidden main sample.Sample)
|hello AEGISJ_SECRET_LITERAL_7f3a91 reflective-payload
[PASS] hidden packaged JAR runs via java -jar
[PASS] hidden packaged JAR prints the fixture output
[PASS] defineHiddenClass was actually invoked (hiddenClass=true)
[PASS] AegisHiddenLoader is present in the hidden JAR
[PASS] hiddenClassPayload changes output JAR contents
[PASS] hiddenClassPayload stores an encrypted holder resource
[PASS] hiddenClassPayload leaves no plain .bin payload
[item-g] vm-plain.jar: compute(3,4)=53
[PASS] inline VM path still computes the correct result
[aegisj] hiddenClass=true (defineHiddenClass invoked: VM holder aegisj-vm/sample/VmSample.compute.holder.bin)
[item-g] vm-hidden.jar: compute(3,4)=53
[PASS] hidden VM holder path computes the correct result
[PASS] inline VM method contains an inline byte[] (NEWARRAY T_BYTE / BASTORE)
[PASS] hidden VM method has NO inline byte[] (no NEWARRAY T_BYTE / BASTORE)
[PASS] hidden VM method calls AegisHiddenLoader.vmProgramFromHolder
[PASS] inline VM method does not call the hidden loader

[item-g] 20 checks, 0 failures
PASS
```

Both packaged jars were launched as separate OS processes with `java -jar <jar>` and produced
exit code 0. Only the hidden jar printed `hiddenClass=true`, proving the `defineHiddenClass`
path actually executed at runtime (the message is emitted from `AegisHiddenLoader.markUsed`
immediately after the successful define call). `AegisHiddenLoader.hiddenClassUsed()` and the
`aegisj.hiddenClass` system property provide the same diagnostic in-process.

### 3.2 Resource-name differences (flipping the flags)

| flag | off | on |
|---|---|---|
| `packager.hiddenClass` | no `aegisj-hidden/` entries; decoy notes absent | adds `aegisj-hidden/sample/Sample.class` (AES-GCM token); manifest gains `AegisJ-HiddenClass`, `AegisJ-HiddenMain` |
| `virtualizer.hiddenClassPayload` | inline byte[] in `compute`, no `aegisj-vm/` entries | adds `aegisj-vm/sample/VmSample.compute.holder.bin` (AES-GCM token), method calls `AegisHiddenLoader.vmProgramFromHolder` |

`aegisj-payload/sample/Sample.class` is present in both packager jars, so the pre-existing
non-hidden path is preserved.

### 3.3 ASM dump — `virtualizer.hiddenClassPayload=true`

```
METHOD compute(II)I
  LDC aegisj-vm/sample/VmSample.compute.holder.bin
  LDC 12345
  INVOKESTATIC com/aegisj/rt/AegisHiddenLoader.vmProgramFromHolder(Ljava/lang/String;J)[B
  ICONST_2
  ANEWARRAY
  DUP
  ICONST_0
  ILOAD
  INVOKESTATIC java/lang/Integer.valueOf(I)Ljava/lang/Integer;
  AASTORE
  DUP
  ICONST_1
  ILOAD
  INVOKESTATIC java/lang/Integer.valueOf(I)Ljava/lang/Integer;
  AASTORE
  INVOKESTATIC com/aegisj/rt/AegisVM.run([B[Ljava/lang/Object;)Ljava/lang/Object;
  DUP
  IFNULL
  CHECKCAST
  INVOKEVIRTUAL java/lang/Integer.intValue()I
  IRETURN
  POP
  ICONST_0
  IRETURN
```

No `NEWARRAY[8]` and no `BASTORE` — the program is not inline. The only `ANEWARRAY` is the
`Object[]` argument box, which is unrelated to the VM program.

For comparison, the `false` method begins with `BIPUSH / NEWARRAY[8] / DUP / ICONST_0 / BIPUSH /
BASTORE …` repeated for every program byte before the same `AegisVM.run` call. Full dumps for
both variants are saved at `build/itemg-test/asm-dumps.txt`.

---

## 4. Build/verify scripts — authoritative run

Because several agents are rebuilding the same workspace concurrently (shared
`build/classes`, `build/deps-stage` and `lib/`), verification was performed on a byte-for-byte
copy of the current source tree at
`C:\Users\SkibidiDario\AppData\Local\Temp\opencode\itemg-verify`:

```
cd C:\Users\SkibidiDario\AppData\Local\Temp\opencode\itemg-verify
powershell -ExecutionPolicy Bypass -File scripts\build.ps1     # [build] PASS -> build\aegisj.jar
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1    # exit 0, 16 checks, 0 failures, PASS
```

`javac --release 21` compiles all 86 main sources; `TestMain` passes all 16 checks including
the FORTRESS `java -jar` packaged run. Separately, against the same freshly built jar:

```
javac --release 21 -cp build\classes -d build\hcg-test src\test\java\com\aegisj\TestFixtures.java src\test\java\com\aegisj\HiddenClassTest.java
java -cp build\hcg-test;build\classes com.aegisj.HiddenClassTest    # exit 0, 20 checks, 0 failures, PASS
```

The concurrent builds in the shared workspace intermittently fail inside `jar`/`deps-stage`
with `Cannot clear …\build\deps-stage after 50 attempts` or `FileNotFoundException` for a
dependency class being replaced mid-extract; those are workspace races, not ITEM G defects.
Neither `build.ps1` nor `verify.ps1` was modified.

---

## 5. Known limitations (not BLOCKED)

* The hidden entry point is a copy of the obfuscated main class defined as a hidden NESTMATE;
  its class name therefore carries `/0x…`. Caller-derived decryptor checks are short-circuited
  in hidden mode to avoid poison values (documented above).
* The VM holder class still contains the program as a `byte[]` in its own `data()` method — the
  requirement is that no inline `byte[]` remains **in the virtualized method**, which holds.
  The holder exists only as an encrypted resource and is never a normal class file in the JAR.
* `AegisHiddenLoader` is injected explicitly by IPackager/FVirtualizer because
  `Injector.RUNTIME_CLASSES` is a fixed list owned by another module; no file outside my
  ownership was changed.
