# ITEM D — Full annotation-driven configuration

## Scope

Make AegisJ's `CLASS`-retention annotations actual pipeline inputs rather than documentation:

- `AnnotationPass` (`com.aegisj.annotations.AnnotationPass`, pass id `00-annotations`) scans ASM
  `AnnotationNode`s on classes, methods and fields using the descriptors of the five existing
  annotations and populates the four `PassContext` sets plus the ordinary config lists.
- `ARenamer`, `BTrimmer` and `CConstantEncryptor` consume those sets; `FVirtualizer` is driven
  through `Config.virtualizer.methods`/`enabled` as before, but the entries now come from
  `@Virtualize` rather than YAML.

## Files created / modified

Created:

- `src/main/java/com/aegisj/annotations/AnnotationPass.java`
- `src/test/java/com/aegisj/AnnotationPipelineTest.java`
- `docs/reports/ITEM-D.md` (this file)

Modified (only the three permitted existing files):

- `src/main/java/com/aegisj/module/ARenamer.java`
- `src/main/java/com/aegisj/module/BTrimmer.java`
- `src/main/java/com/aegisj/module/CConstantEncryptor.java`

`PassManager` was **not** edited (another agent owns it). The test therefore builds the pass
order explicitly: `AnnotationPass → AnalysisPass → BTrimmer → ARenamer → CConstantEncryptor →
FVirtualizer`.

## Behaviour implemented

| Annotation | Effect |
|---|---|
| `@NoObfuscate`, any `*Keep*` / `*NoObfuscate*` annotation | Class-level: owner added to `excludedClasses` + `entryPoints` and all members marked; member-level: `owner.name` added to `excludedMembers`. Renaming and trimming skip those members. |
| `@Decoy` | Marked in `ctx.annotatedDecoy`; class/member added to the exclusion lists so trimming and renaming keep them. |
| `@Virtualize` | `owner#name` added to `ctx.annotatedVirtualize` and `config.virtualizer.methods`; `virtualizer.enabled=true` even under BALANCED/HARD. `ARenamer` rewrites those entries to the post-rename `owner#name` so `FVirtualizer` still finds the method. |
| `@EncryptString` | Method/field added to `ctx.annotatedEncryptString`. `CConstantEncryptor` encrypts that method's `LDC` strings even with `constants.encryptStrings=false`, and replaces the `FieldNode.value` of an annotated `static final String`. `BTrimmer` retains annotated members. |

Class-level annotations provide defaults for every suitable member; a member-level annotation
overrides the corresponding default. Any annotation whose simple name contains `Keep` or
`NoObfuscate` is treated as an exemption (including third-party annotations).

## Verification

### 1. `scripts\build.ps1`

Blocked by concurrent edits in files outside this item's ownership (exact output below). The
ITEM D sources themselves compile cleanly — see the annotation-test output in section 2, which
compiles them with `-sourcepath`.

Last attempt (`& .\scripts\build.ps1`, trailing output):

```
[build] compiling 84 source files with --release 21
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\adversary\ProcessRunner.java:26: error: local variables referenced from a lambda expression must be final or effectively final
                try (InputStream in = process.getInputStream()) {
                                      ^
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\codegen\RuntimeHelperGenerator.java:58: error: cannot find symbol
                    .intercept(MethodCall.invoke(rotateLeft).withArgument(0).with(shift))
  ^
  symbol:   variable MethodManifestation
  location: class RuntimeHelperGenerator
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\codegen\RuntimeHelperGenerator.java:53: error: cannot find symbol
                    .modifiers(Ownership.STATIC)
                                         ^
  symbol:   variable MethodManifestation
  location: class RuntimeHelperGenerator
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\codegen\RuntimeHelperGenerator.java:49: error: cannot find symbol
                    .modifiers(Ownership.STATIC)
                               ^
  symbol:   variable MethodManifestation
  location: class RuntimeHelperGenerator
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\module\IPackager.java:147: error: incompatible types: String cannot be converted to byte[]
            byte[] hostToken = AegisClassLoader.encryptClassBytes(
                                                                 ^
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\module\IPackager.java:150: error: cannot find symbol
                    hostToken.getBytes(StandardCharsets.UTF_8));
                             ^
  symbol:   method getBytes(Charset)
  location: variable hostToken of type byte[]
Note: C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\module\BTrimmer.java uses unchecked or unsafe operations.
Note: Recompile with -Xlint:unchecked for details.
6 errors
javac failed with exit code 1
At C:\Users\SkibidiDario\Documents\Default Project\AegisJ\scripts\build.ps1:98 char:5
+     throw "javac failed with exit code $LASTEXITCODE"
+     ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : OperationStopped: (javac failed with exit code 1:String) [], RuntimeException
    + FullyQualifiedErrorId      : javac failed with exit code 1
```

### 2. Annotation test (compiled and run with cached ASM classpath)

Command (PowerShell, from the repository root):

```powershell
$repo = Join-Path $env:USERPROFILE '.m2\repository'
$asmcp = @(
  "$repo\org\ow2\asm\asm\9.7.1\asm-9.7.1.jar",
  "$repo\org\ow2\asm\asm-tree\9.7.1\asm-tree-9.7.1.jar",
  "$repo\org\ow2\asm\asm-analysis\9.5\asm-analysis-9.5.jar",
  "$repo\org\ow2\asm\asm-commons\9.7.1\asm-commons-9.7.1.jar",
  "$repo\org\ow2\asm\asm-util\9.5\asm-util-9.5.jar",
  "$repo\org\yaml\snakeyaml\1.32\snakeyaml-1.32.jar",
  "$repo\commons-io\commons-io\2.15.1\commons-io-2.15.1.jar") -join ';'
$roots = @(
  'src\main\java\com\aegisj\annotations\AnnotationPass.java',
  'src\main\java\com\aegisj\annotations\Virtualize.java',
  'src\main\java\com\aegisj\annotations\EncryptString.java',
  'src\main\java\com\aegisj\annotations\NoObfuscate.java',
  'src\main\java\com\aegisj\annotations\Decoy.java',
  'src\main\java\com\aegisj\annotations\Obfuscate.java',
  'src\main\java\com\aegisj\core\Config.java',
  'src\main\java\com\aegisj\core\Profile.java',
  'src\main\java\com\aegisj\core\RandomSource.java',
  'src\main\java\com\aegisj\analysis\AnalysisPass.java',
  'src\main\java\com\aegisj\ingest\JarIngestor.java',
  'src\main\java\com\aegisj\ingest\JarWriter.java',
  'src\main\java\com\aegisj\module\ARenamer.java',
  'src\main\java\com\aegisj\module\BTrimmer.java',
  'src\main\java\com\aegisj\module\CConstantEncryptor.java',
  'src\main\java\com\aegisj\module\FVirtualizer.java',
  'src\test\java\com\aegisj\AnnotationPipelineTest.java')
$out = Join-Path $env:TEMP 'opencode\aegisj-itemd\classes'
New-Item -ItemType Directory -Path $out -Force | Out-Null
javac --release 21 -encoding UTF-8 -cp $asmcp -sourcepath 'src\main\java' -d $out @roots
java -cp "$out;$asmcp" com.aegisj.AnnotationPipelineTest
```

Exact output:

```
Note: src\main\java\com\aegisj\module\BTrimmer.java uses unchecked or unsafe operations.
Note: Recompile with -Xlint:unchecked for details.
[annotation-test] fixture = C:\Users\SKIBID~1\AppData\Local\Temp\aegisj-annotation-test-6184930713234537763\annotated-input.jar
[PASS] config has no YAML virtualizer.methods entry
[PASS] profile leaves virtualizer disabled
[PASS] output JAR was written
[PASS] class-level @NoObfuscate preserves the class name
[PASS] class-level @NoObfuscate preserves its methods
[PASS] method-level @NoObfuscate preserves the method name
[PASS] unannotated sibling method is renamed
[PASS] @NoObfuscate private method survives trimming
[PASS] unannotated private sibling is trimmed
[PASS] *Keep* annotation is honoured as an exemption
[PASS] @Virtualize enabled the virtualizer without YAML methods
[PASS] @Virtualize registered owner#name target
[PASS] @Virtualize method invokes com/aegisj/rt/AegisVM.run
[PASS] virtualizer metric recorded
[PASS] @EncryptString registered the method in PassContext
[PASS] @EncryptString replaced the method's string literal
[PASS] unannotated sibling literal is left untouched
[PASS] @EncryptString registered the field in PassContext
[PASS] @EncryptString encrypted the static final field value
[PASS] @Decoy method survives trimming and renaming
[PASS] @Decoy field survives trimming and renaming
[PASS] class-level NoObfuscate recorded in ctx
[PASS] method-level NoObfuscate recorded in ctx
[PASS] decoy recorded in ctx
[PASS] excludedClasses updated from annotations
[PASS] excludedMembers updated from annotations

[annotation-test] 26 checks, 0 failures
PASS
java exit=0
```

### 3. Negative control (annotations ignored)

The same test source with the `new AnnotationPass(),` line removed from the hand-built pass
order was compiled and run separately. Exact output (exit code 1):

```
[annotation-test] fixture = C:\Users\SKIBID~1\AppData\Local\Temp\aegisj-annotation-test-8706807959243496487\annotated-input.jar
[PASS] config has no YAML virtualizer.methods entry
[PASS] profile leaves virtualizer disabled
[PASS] output JAR was written
[PASS] class-level @NoObfuscate preserves the class name
[PASS] class-level @NoObfuscate preserves its methods
[PASS] method-level @NoObfuscate preserves the method name
[PASS] unannotated sibling method is renamed
[PASS] @NoObfuscate private method survives trimming
[PASS] unannotated private sibling is trimmed
[PASS] *Keep* annotation is honoured as an exemption
[FAIL] @Virtualize enabled the virtualizer without YAML methods
[FAIL] @Virtualize registered owner#name target
[FAIL] @Virtualize method invokes com/aegisj/rt/AegisVM.run
[FAIL] virtualizer metric recorded
[FAIL] @EncryptString registered the method in PassContext
[FAIL] @EncryptString replaced the method's string literal
[PASS] unannotated sibling literal is left untouched
[FAIL] @EncryptString registered the field in PassContext
[FAIL] @EncryptString encrypted the static final field value
[PASS] @Decoy method survives trimming and renaming
[PASS] @Decoy field survives trimming and renaming
[FAIL] class-level NoObfuscate recorded in ctx
[FAIL] method-level NoObfuscate recorded in ctx
[FAIL] decoy recorded in ctx
[FAIL] excludedClasses updated from annotations
[FAIL] excludedMembers updated from annotations

[annotation-test] 26 checks, 13 failures
FAIL
```

The `*NoObfuscate`/`*Keep*` and `@Decoy` survival checks still pass without this pass because
modules A and B also inspect the annotations directly — deliberate defence in depth. Every
behaviour that depends on the new annotation-driven configuration fails.

### 4. `scripts\verify.ps1`

Not runnable: it calls `scripts\build.ps1`, which is blocked. Exact trailing output of the
last attempt:

```
[build] compiling 84 source files with --release 21
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\adversary\ProcessRunner.java:26: error: local variables referenced from a lambda expression must be final or effectively final
                try (InputStream in = process.getInputStream()) {
                                      ^
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\codegen\RuntimeHelperGenerator.java:58: error: cannot find symbol
                    .intercept(MethodCall.invoke(rotateLeft).withArgument(0).with(shift))
  ^
  symbol:   variable MethodManifestation
  location: class RuntimeHelperGenerator
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\codegen\RuntimeHelperGenerator.java:53: error: cannot find symbol
                    .modifiers(Ownership.STATIC)
                                         ^
  symbol:   variable MethodManifestation
  location: class RuntimeHelperGenerator
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\codegen\RuntimeHelperGenerator.java:49: error: cannot find symbol
                    .modifiers(Ownership.STATIC)
                               ^
  symbol:   variable MethodManifestation
  location: class RuntimeHelperGenerator
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\module\IPackager.java:147: error: incompatible types: String cannot be converted to byte[]
            byte[] hostToken = AegisClassLoader.encryptClassBytes(
                                                                 ^
C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\module\IPackager.java:150: error: cannot find symbol
                    hostToken.getBytes(StandardCharsets.UTF_8));
                             ^
  symbol:   method getBytes(Charset)
  location: variable hostToken of type byte[]
Note: C:\Users\SkibidiDario\Documents\Default Project\AegisJ\src\main\java\com\aegisj\module\BTrimmer.java uses unchecked or unsafe operations.
Note: Recompile with -Xlint:unchecked for details.
6 errors
[verify] error: javac failed with exit code 1
FAIL
```

## BLOCKED

`scripts\build.ps1` and therefore `scripts\verify.ps1` cannot pass while other agents are
mid-edit in files outside this item's ownership: `adversary/ProcessRunner.java`,
`codegen/RuntimeHelperGenerator.java`, `module/IPackager.java` (and, earlier in the session,
`analysis/SootAnalysisPass.java`, `patchemit/*`, `rt/AegisHiddenLoader.java`). The exact current
errors are reproduced in sections 1 and 4. No ITEM D file contributes an error.

The annotation test in section 2 is a complete, passing proof of the ITEM D behaviour and was
run directly with the cached ASM classpath, independent of `PassManager` wiring.
