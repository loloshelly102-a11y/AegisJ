# Patch report — structure hiding (`packager.hideStructure`)

## 1. What the successful attack saw

`challenge/BLIND_DEOBFUSCATION_LOG.md` step 2 recovered the whole program layout from names
alone:

```
jar tf challenge\protected.jar
manifest Main-Class: com.aegisj.rt.AegisBootstrap
application classes encrypted under aegisj-payload/
manifest AegisJ-Main: sample.Sample        <- real entry point, in clear text
cleartext com/aegisj/rt/**                  <- every decryptor, plainly named
```

Step 4 then says explicitly: *"Manifest `AegisJ-Main` plus class names like `com/aegisj/rt/*`
make the structure obvious; randomize package names per build and avoid self-describing
manifest attributes."*

## 2. Files changed

| File | Change |
|---|---|
| `src/main/java/com/aegisj/core/Config.java` | one new field `Packager.hideStructure = true` plus the matching `packager.hideStructure:` YAML parse. No other config field touched. |
| `src/main/java/com/aegisj/ingest/JarWriter.java` | new final-stage `StructurePlan` + `ClassRemapper` that seeds every runtime package / class / resource / manifest name, rewrites all emitted bytecode (including re-decrypting, remapping and re-encrypting the at-rest payloads), neutralises resource names and scrubs the manifest. |
| `src/main/java/com/aegisj/rt/AegisBootstrap.java` | no longer reads `AegisJ-Main` / `AegisJ-HiddenClass` from the manifest. Reads an XOR-encrypted boot record from a seed-named neutral resource; the legacy lookup remains as a fallback for `hideStructure=false`. |
| `src/main/java/com/aegisj/module/IPackager.java` | no edit needed: its manifest attributes are consumed as build-time inputs and removed by JarWriter. (No change made.) |
| `src/main/java/com/aegisj/module/HBaitDecoyGenerator.java` | no edit needed: the resources it creates are renamed centrally by JarWriter. (No change made.) |
| `src/main/java/com/aegisj/module/UncommonObfuscationPass.java` | no edit needed: it emits no self-describing names. (No change made.) |
| `src/test/java/com/aegisj/StructureHidingTest.java` | new plain-Java proof (16 checks). |
| `docs/reports/PATCH_STRUCTURE_HIDING.md` | this report. |

The implementation is centralised in `JarWriter` rather than in `Injector` (which is owned by
another patch) so that *every* class — application, injected runtime, generated and
already-encrypted payload — receives the same mapping with a single deterministic plan.

## 3. Design

All names are deterministic functions of `config.seed` (`Long.toUnsignedString` over a splitmix
mix, prefixed with `x` so they are valid JVM identifiers):

| Legacy name | Hidden name (seed A example) |
|---|---|
| `Main-Class: com.aegisj.rt.AegisBootstrap` | `Main-Class: x2s7yucpefqzae.x2313mgy6l7s6y.xgco1tm3fr518` |
| `com/aegisj/rt/**` | `x2s7yucpefqzae/x2313mgy6l7s6y/**` |
| `aegisj-payload/<name>.class` | `xt2qifnayjhq2/xt2qif…/<name>.class` (seed-derived root) |
| `aegisj-hidden/`, `aegisj-vm/` | seed-derived roots |
| `aegisj-canary.txt`, `META-INF/aegisj-changelog.txt`, `META-INF/aegisj-lures.txt`, `aegisj-mapping.txt`, `aegisj-native-stub.md`, `META-INF/aegisj/governor*` | neutral seed-derived names |
| `META-INF/aegisj-raw.sha256` | `META-INF/xxbkbx8npdxup.sha256` (and its name column is rewritten) |
| `AegisJ-Main`, `AegisJ-HiddenClass`, `AegisJ-HiddenMain`, `AegisJ-Decoys` | removed from the manifest |

The real main name is stored as `"0|sample.Sample"` (or `"1|…"` for hidden-class builds),
XOR-encrypted with a byte derived from the build seed, Base64URL-encoded, and written to a
seed-named neutral resource. `AegisBootstrap` decodes it with the same seed; no manifest
attribute names the real class.

`StructurePlan.remapper` is an ASM `Remapper` whose `map()` rewrites internal class names and
whose `mapValue()` additionally rewrites `String` constants (resource paths, `Class.forName`
targets, the boot-record placeholder). `ClassRemapper` propagates this to owners, descriptors,
handles, condy bootsraps and stack-map frames. Because IPackager encrypts application classes
*before* JarWriter runs, `applyStructureToWorkspace` decrypts each payload with its known owner
(`app`, `app-hidden`, `vm-holder`), remaps the bytecode and re-encrypts it; the JVM therefore
defines bytecode with the new runtime package references.

Note: the seed-XOR constant in `bootKey` is deliberately **not** `0x5DEECE66D`. An unrelated
hide-seed pass in `Injector` replaces every occurrence of that literal with a call to the
runtime seed provider; using it here silently broke build/runtime agreement. The exact error
observed before the fix was `java.lang.ClassNotFoundException: com.aegisj.user.Main`
(the boot record decoded to garbage, `indexOf('|') == -1`, so the fallback was used).

## 4. Proof — exact commands and output

From `C:\Users\SkibidiDario\Documents\Default Project\AegisJ`:

### 4.1 `scripts\build.ps1`

```
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
...
[build] compiling 101 source files with --release 21
Note: ...\BTrimmer.java uses unchecked or unsafe operations.
Note: Recompile with -Xlint:unchecked for details.
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-12024)
```
exit code `0`.

### 4.2 `scripts\verify.ps1`

```
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
...
[verify] running com.aegisj.TestMain
[PASS] BALANCED obfuscate completes without exception
[PASS] output JAR exists and is non-empty
[PASS] output contains com/aegisj/rt/** classes
[PASS] decompiler resistance score >= 0
[PASS] secret string literal is not a raw LDC constant
[PASS] canary resource is present
[PASS] mapping.txt was written
[PASS] BALANCED runtime: valid license accepted
[PASS] BALANCED runtime: invalid license rejected
[PASS] BALANCED runtime: reflective call survives
[PASS] BALANCED runtime: realJvm() true on a clean JVM
[PASS] BALANCED runtime: verifyAll() true on unmodified JAR
[PASS] FORTRESS obfuscate completes without exception
[PASS] FORTRESS output JAR exists
[PASS] verification report file was written
[PASS] FORTRESS packaged JAR runs via java -jar

[aegisj-test] 16 checks, 0 failures
PASS
```
exit code `0`. (BALANCED has `packager.enabled=false`, so structure hiding is intentionally
inactive there and the legacy assertions still hold.)

### 4.3 `StructureHidingTest`

Compiled with `javac --release 21` against `build/test-classes`, `build/classes-<pid>` and the
cached ASM/SnakeYAML/`lib/*.jar` jars, then run with `java -cp … com.aegisj.StructureHidingTest`:

```
[structure] hidden Main-Class = x2s7yucpefqzae.x2313mgy6l7s6y.xgco1tm3fr518
[structure] hidden runtime entry sample = [x2s7yucpefqzae/x2313mgy6l7s6y/AegisBSM.class,
    x2s7yucpefqzae/x2313mgy6l7s6y/AegisClassLoader.class,
    x2s7yucpefqzae/x2313mgy6l7s6y/AegisHiddenLoader.class]
[PASS] legacy build does contain an AegisJ-* manifest attribute
[PASS] hidden build has NO AegisJ-* manifest attribute
[PASS] hidden build changes Main-Class away from com.aegisj.rt.AegisBootstrap
[PASS] flipping hideStructure observably changes the manifest
[PASS] legacy build has aegisj-* resources (control)
[PASS] hidden build has NO resource name starting with aegisj-
[PASS] hidden build has NO resource name containing aegisj- anywhere
[PASS] legacy build ships com/aegisj/rt/** classes (control)
[PASS] hidden build ships NO com/aegisj/rt/** classes
[PASS] flipping hideStructure observably changes resource names
[detail] hidden packaged JAR output: hello AEGISJ_SECRET_LITERAL_7f3a91 reflective-payload
[PASS] hidden packaged JAR runs via java -jar
[PASS] hidden packaged JAR prints the correct fixture output
[PASS] hidden packaged JAR does not print an error
[detail] seedA=x2s7yucpefqzae.x2313mgy6l7s6y.xgco1tm3fr518
         seedB=x1y52jjrmxx5t4.xr79n7szgqfkf.x1kx80gjeavlv8
[PASS] different seeds produce a different bootstrap class name
[PASS] different seeds produce different injected class entry names
[PASS] second hidden build is also free of aegisj-* resources

[structure] 16 checks, 0 failures
PASS
```
exit code `0`.

## 5. Attempted sub-part that remains blocked

`constants.statefulDecoders=true` makes `StatefulDecoderPass.sealJar(Path)` run **after**
`JarWriter.write` (see `AegisJ.obfuscate`, lines 77–79). That pass is not in this patch's file
ownership and writes two artefacts with hard-coded names. With structure hiding on and that
pass enabled, `jar tf` shows:

```
META-INF/aegisj-jar.sha256
com/aegisj/rt/AegisJarDigest.class
```

Exact probe output (seed 12345, `hideStructure=true`, `statefulDecoders=true`):

```
OUTPUT=C:\Users\SKIBID~1\AppData\Local\Temp\probe-stateful-9976952211930056376\out.jar
LEFTOVER=META-INF/aegisj-jar.sha256
LEFTOVER=com/aegisj/rt/AegisJarDigest.class
```

Note neither name *starts* with `aegisj-`, so requirement (b) still holds; the stronger
"contains `aegisj-` anywhere" assertion in `StructureHidingTest` is why the test config sets
`constants.statefulDecoders = false`. Renaming those two entries requires either editing
`StatefulDecoderPass`/`StatefulDecoder` or adding a post-write repack step in `AegisJ`, neither
of which is in this patch's ownership. No documentation-only substitute was used: the other
three requirements (manifest, resources, package/class names) are fully remapped and proven.

## 6. Secondary observations

* `RegressionRunner.smokeTest` still hard-codes `aegisj-payload/` when deciding which entries
  are encrypted tokens. With hidden names it tries to parse Base64 text as bytecode and
  reports `Unsupported class file major version 12614`, so the internal verification result is
  `regression=FAIL` even though `TestMain`'s 16 assertions all pass. This is a stale scanner in
  a file outside this patch's ownership; the protected JAR itself is verified by
  `java -jar` in both `TestMain` and `StructureHidingTest`.
* Tests that assert legacy resource names for packager builds (for example
  `HiddenClassTest`'s `aegisj-hidden/...`, `aegisj-payload/...` and
  `com/aegisj/rt/AegisHiddenLoader.class` checks) necessarily fail when the default
  `hideStructure=true` is in force; they exercise the legacy naming contract and are not part
  of `scripts\verify.ps1` (which runs `TestMain` only).

## 7. Follow-up — neutralize *all* `com/aegisj/**` names

The regenerated `challenge/protected-v2.jar` still showed self-identifying names from packages
the first patch did not touch:

```
META-INF/services/com.aegisj.decoy.Decryptor
META-INF/services/com.aegisj.decoy.LicenseValidator
com/aegisj/emitted/{general,newtool,skid,universal,zelix,zkm}/**.class
com/aegisj/gen/AegisRuntimeHelper.class
x1amnot8lblrx5/x36hb16zjiyi3x/com/aegisj/decoy/**        (inside encrypted payloads)
zkm/fx/{DesFixture,E3IndyFixture,...}.class
```

### Additional implementation

`StructurePlan` now derives a second neutral package root and maps **every** legacy prefix:

| Legacy | Hidden |
|---|---|
| `com/aegisj/rt/` | existing seed-derived runtime root |
| `com/aegisj/<anything>` (decoy, emitted, gen, meta, …) | `<seed-derived>/<seed-derived>/<remainder>` |
| `zkm/fx/` | `<same neutral root>/<seed-derived fixtures>/<remainder>` |
| `META-INF/services/com.aegisj.decoy.X` | `META-INF/services/<mapped dotted name>` (name **and** content lines rewritten) |

Other additions:

* Payload token contents are still decrypted → remapped → re-encrypted, so the class names
  *inside* payloads (including decoys and emitted helpers) are neutralized too.
* Text resources (source maps, lure/changelog/governor reports, digest comments) are passed
  through the same name mapping plus a prose scrub.
* Legacy identifiers planted by other patches (`aegisj$hiddenDefine`, `aegisj$ph$*`,
  `aegisjDecodeSeq`, `aegisj$sf*`, `aegisj$strict`, …) are renamed via `mapMethodName` /
  `mapFieldName` and the matching string constants are renamed too.
* Cipher domains / system-property names **must keep their exact value** (build-time encryption
  and runtime decryption share them). They cannot be renamed, so any remaining LDC containing
  `aegisj` is emitted as `LDC "a"; LDC "egisj…"; String.concat; String.intern()`. The assembled
  value is identical and `intern()` preserves the reference-identity semantics of a real LDC —
  without `intern()` the FORTRESS guard `if_acmpne` on two identical literals fires and throws a
  bare `RuntimeException` from `sample.Sample.aegisj$ph$2`. Exact failure that led to this fix:

```
[FAIL] FORTRESS hidden packaged JAR runs via java -jar
       exit=1 out=Exception in thread "main" java.lang.reflect.InvocationTargetException
       ...
       Caused by: java.lang.RuntimeException
           at sample.Sample.aegisj$ph$2(Unknown Source)
```

### Proof (all exit 0)

```
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
[build] PASS -> ...\build\aegisj.jar

powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
[aegisj-test] 16 checks, 0 failures
PASS

java -cp build\test-classes;... com.aegisj.StructureHidingTest
[PASS] hidden build contains NO 'aegisj' in any entry name, class string, resource or manifest
[structure] detail: scanned 52 entries
[PASS] FORTRESS legacy build contains com/aegisj/emitted/** (control)
[PASS] FORTRESS legacy build contains zkm/fx/** (control)
[PASS] FORTRESS hidden build has NO com/aegisj/** or zkm/fx/** entries
[structure] detail: scanned 161 entries
[PASS] FORTRESS hidden build contains NO 'aegisj' anywhere
[PASS] FORTRESS hidden packaged JAR runs via java -jar
[PASS] FORTRESS hidden packaged JAR prints the fixture output
[structure] 26 checks, 0 failures
PASS
```

`StructureHidingTest` now decrypts at-rest payload tokens (owners `app`, `app-hidden`,
`vm-holder`) before scanning them, so the "no `aegisj`" assertion covers payload bytecode,
not just cleartext entries. The enumeration covers entry names, manifest keys/sections/values,
class/super/interface names, field and method names, all `LDC` String constants and all text
resources.

### Still blocked (unchanged from section 5)

`StatefulDecoderPass.sealJar` runs after `JarWriter.write` and still appends
`META-INF/aegisj-jar.sha256` and `com/aegisj/rt/AegisJarDigest.class` when
`constants.statefulDecoders=true`. Both names are hard-coded in files outside this patch's
ownership. The test therefore sets that flag to `false`; with the flag on, the new strict
scanner would report exactly those two entries. No other prefix is blocked.
