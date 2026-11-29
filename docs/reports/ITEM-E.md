# ITEM E — real ZKM-shape fixtures and emitters

## Files created / edited

New emitters (all under owned path `src/main/java/com/aegisj/zkm/**`):

- `ZkmAsm.java` — ASM-tree helpers, deterministic 64-entry permutations, nonzero key-derived IV,
  frame-computing serializer that never loads emitted classes.
- `MemberIndyEmitter.java` — `zkm/fx/MemberIndyFixture`: static `(JJ)I` decoder with a genuine
  TABLESWITCH (`min=0`, `max=62`, 63 labels), no-`bsmArgs` standard BSM owned by the same class,
  `[Ljava/lang/Object;` / `[Ljava/lang/String;` resolver tables with 64 AASTORE pairs, and a
  resolver with 8 `MethodHandles` lookup factories and the exact 4-field-selector vocabulary.
- `DesEmitter.java` — `zkm/fx/DesFixture`: real `DES/CBC/PKCS5Padding` and `DES/CBC/NoPadding`
  decryptors; algorithm assembled with `StringBuilder` and passed to `Cipher.getInstance(String,
  Provider)`; IV = first 8 bytes of `SHA-256(long key)` with zeros replaced by `0x5A`, computed in
  bytecode; third static String field (`SILENT_WRONG`) written three times so the PKCS5 token-flow
  fallback (`ZkmPkcs5ScalarResultDeobfuscator.findResultSinkByTokenFlow`) rejects silently.
- `LongKeyEmitter.java` — `x/y/LongKeyState`, `x/y/c`, `x/y/d`, `zkm/fx/LongKeyFactoryFixture`:
  `a0,a1,b0,c0,d0,d1,d2,b` vocabulary, three 64-entry `int[]` permutations (population, graph,
  post-graph), `(JJLjava/lang/Object;)Lx/y/LongKeyState;` factory with null-caller poison guard,
  `getStackTrace()` and `getCodeSource()` checks, and a key site with `ACONST_NULL` owner.
- `E3Emitter.java`, `E4Emitter.java`, `E5Emitter.java` — `zkm/fx/E3IndyFixture` (custom 4-arg BSM
  indy), `zkm/fx/E4CallSiteFixture` (real `MutableCallSite` + `SwitchPoint.guardWithTest` +
  `invalidateAll` + `setTarget` + `syncAll` and `invokeExact` through the live site),
  `zkm/fx/E5CircuitFixture` (10 nested arithmetic/Boolean ops in an always-zero opaque predicate).
- `FixtureBootstrapEmitter.java` — `zkm/fx/ZkmFixtureBootstrap.touch()` runs every fixture and is
  called by `invokestatic` from the application `main`, so the shapes are genuinely reachable.

New pass: `src/main/java/com/aegisj/module/ZkmFixturePass.java`, id `F-zkm-fixtures`, gated on
`config.controlFlow.emitZkmShapes`. It adds the nine real classes to
`ctx.workspace.generatedClasses` (a Workspace field that `JarWriter` emits as cleartext `.class`
entries even when module I encrypts the rest of the archive) and wires `main`.

Edited (allowed): `EControlFlowEngine.java` chains the fixture pass (the fixed `PassManager` has no
free slot and was not in ownership), adds the E5 circuit predicate variant and replaces the old
dead `MutableCallSite` marker with a real call-site probe; `DReflectionRewriter.java` records the
E3 (all helpers via indy with the custom `AegisBSM`) metric.

New test: `src/test/java/com/aegisj/ZkmFixtureTest.java`.

## Commands and results

Isolation compile (my sources plus their dependencies) — clean:

```
javac --release 21 -encoding UTF-8 -cp <cached asm/snakeyaml/commons-io jars> -d <temp> <sources>
```

Full proof test (run from the temp harness that stubs concurrent agents' incomplete
Soot/ByteBuddy/patch-emitter modules):

```
java -cp <test-classes>;<classes>;<asm jars> com.aegisj.ZkmFixtureTest
EXIT=0
[zkm-test] 49 checks, 0 failures
PASS
```

Every ASM shape assertion printed `[PASS]`, including TABLESWITCH 0/62/63, runtime-assembled DES
algorithm strings, SHA-256/0x5A IV, three-string-field fallback poison, x/y/c + x/y/d method
vocabulary and 64-entry arrays, MutableCallSite/SwitchPoint calls, custom-BSM indy sites, the
10-op arithmetic circuit, and reachability from `main`.

Runtime execution of the emitted classes (URLClassLoader over the produced shape JAR):

```
touch OK
zkm.fx.MemberIndyFixture.probe=0
zkm.fx.E3IndyFixture.probe=42
zkm.fx.E4CallSiteFixture.probe=9
zkm.fx.E5CircuitFixture.probe=true
zkm.fx.LongKeyFactoryFixture.bootstrap=723685415333072913
```

## Vendored ZKM-27 adversary (compiled and run outside the project)

The 52 sources were copied/compiled from `tools/adversary/zkm27` into a temp directory
(`<work>/zkm27-classes`) and run on the cleartext FORTRESS shape JAR. Long-key passes were given
`-Dopenvape.runtime.pkg= -Dopenvape.runtime.state=x/y/c
-Dopenvape.runtime.stateInterface=x/y/LongKeyState -Dopenvape.runtime.graph=x/y/d`.

```
[PASS] vendored ZKM-27 deobfuscator compiles in temp dir outside project
[ADVERSARY ZkmMemberIndyDeobfuscator] exit=0 sites=1 classes=1 models=1 resolved=0 failed=1
[ADVERSARY ZkmLongKeyEvaluator]       exit=0 key_sites=1 evaluated=1 failed=0 states=25
[ADVERSARY ZkmStringDecryptor]        exit=0 indy_sites=0 decrypted=0 tables=0/0
[ADVERSARY ZkmDesHelperDeobfuscator]  exit=0 helpers=0 sites=0 directized=0 changed_classes=0
[ADVERSARY ZkmBootstrapSupportCleaner] exit=0 families=0 eligible=0 verified=0
[ADVERSARY ZkmFullDeobfuscator]       exit=0 stages=12 changed=1 failures=0 gate=PASS
  (stage 03 string-indy gate=FAIL, 06 long-key keys=0, 07 DES pkcs5 gate=FAIL,
   final residue: long_key_bootstraps=1, member_indy=0, parse_errors=0)
```

Interpretation: the member-indy pass **detects and models** the site (`models=1`) but its decoder
**fails** (`resolved=0 failed=1`) — a real shape that triggers the template and defeats the
value recovery. The long-key evaluator **succeeds** on the deliberately faithful state graph
(`evaluated=1 failed=0`); this fixture exercises the vocabulary rather than defeating it. String,
integer, DES-helper and bootstrap-cleaner passes find **no sites** on the emitted code (the DES
code is invisible because the algorithm is runtime-assembled and the IV is nonzero). The full
pipeline reports gate=PASS because recovered site counts are zero, but its internal 03/07 stages
report FAIL and the residue still carries one long-key bootstrap.

## BLOCKED sub-checks (not my files)

`scripts\build.ps1` and `scripts\verify.ps1` cannot currently pass in this workspace because other
agents' in-progress files are missing third-party dependencies. Exact command and first errors:

```
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
...
[build] compiling 86 source files with --release 21
src\main\java\com\aegisj\adversary\AdversaryRunner.java:101: error: cannot find symbol
        report.add(runRadon(work, tools));
                   ^
  symbol:   method runRadon(Path,ToolDiscovery)
  location: class AdversaryRunner
1 error
javac failed with exit code 1
```

Earlier snapshots of the same script failed on other agents' then-missing dependencies
(`package soot does not exist`, `package net.bytebuddy does not exist`) and on a transient
`jar failed with exit code 1` while `build/classes` was being rewritten concurrently.

`verify.ps1` additionally fails at `TestMain` runtime in the harness because the concurrent
`com.aegisj.rt.CipherKit` edit references a not-yet-present `com/aegisj/rt/CipherKit$InlinedChaCha`
(`NoClassDefFoundError`). These are outside my owned files; I did not edit them. My own sources
compile cleanly in isolation and `ZkmFixtureTest` passes end-to-end in the stubbed harness.
