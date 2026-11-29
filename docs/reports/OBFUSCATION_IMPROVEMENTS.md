# AegisJ — obfuscation-strength improvements (2026-11-25)

Subagent deliverable. Scope: JVM-legal, verifiable anti-decompiler / anti-AI shapes.
Research basis: `docs/research/UNIQUE_OBFUSCATION.md`, `docs/research/AI_DEOBFUSCATION.md`,
`challenge/BLIND_DEOBFUSCATION_LOG.md` (especially conclusions 1, 2, 3 and 5).

## Files owned / changed

| File | Change |
|---|---|
| `src/main/java/com/aegisj/module/ObfuscationEnhancementPass.java` | **new** — pass id `F-obfuscation-enhancements`, gate `profile >= HARD` plus existing flags |
| `src/main/java/com/aegisj/module/EControlFlowEngine.java` | chain the new pass at the end of `apply()` (same pattern as `AiHardeningPass`) |
| `src/main/java/com/aegisj/module/AiHardeningPass.java` | read-only inspection; no change needed |
| `src/main/java/com/aegisj/module/UncommonObfuscationPass.java` | read-only inspection; no change needed |
| `src/test/java/com/aegisj/ObfuscationEnhancementTest.java` | **new** — plain-Java PASS/FAIL proof |
| `docs/reports/OBFUSCATION_IMPROVEMENTS.md` | **new** — this report |

`Config.java` was **not** edited. The pass reuses existing flags:
`controlFlow.opaquePredicates`, `bogusFlow`, `mba`, `exceptionObfuscation`, `antiLlmPatterns`,
`uncommonObfuscation`, `constants.encryptStrings`, `virtualizer.randomizedIsaPerBuild`.

## What was implemented (7 improvements)

### 1. Four new opaque-predicate families (per-build variation)
`ObfuscationEnhancementPass.emitPredicate` emits four provably-constant, never-taken branches:

- **Collatz recurrence** — branchless step `n = (n>>>1) + (n&1) * ((3n+1) - (n>>>1))`, repeated a
  per-build number of times; final compare `n == n ^ 1` (`IF_ICMPEQ`, always false).
- **Fibonacci identity** — iterative `F(k+1) == F(k) + F(k-1)` (`IF_ICMPNE`, always false).
- **Fermat** — square-and-multiply `a^(p-1) mod p == 1` for per-build prime `p` and base `a`
  (`IF_ICMPNE`, always false).
- **String hash** — `s.hashCode() == s.hashCode() ^ 1` (`IF_ICMPEQ`, always false) on a
  seed-derived token.

Family selection rotates deterministically from a seed-derived offset, so a build always
exhibits all four shapes and a different seed changes the constants/order. This directly
addresses the blind-log conclusion that `x != x` predicates are "instantly removable"
and the AI report's finding that simple opaque predicates are ~90% solvable.

### 2. Nested MBA superoptimizer (3 levels, `+ - ^ *`)
`Expr.expand(MBA_LEVELS=3)` applies exact identities recursively:

- `a+b = (a - ~b) - 1` (uses only SUB/NOT; `(a|b)-(a&b)` is `a^b`, **not** `a+b`)
- `a-b = (a^b) - ((~a & b) << 1)`
- `a^b = (a|b) - (a&b)`
- `a*b = (a^m)^m * (b^n)^n` (each operand identity-wrapped and re-expanded)

Operands are spilled to scratch locals and the tree is emitted with carry (`<<1`) and
complement (`^ -1`) identities, so the output contains no single `(a^b)+2*(a&b)` template
and the arithmetic is nested at least three levels deep. It is restricted to straight-line
methods and run before this pass injects any guard, so earlier passes' opaque predicates
keep their exact stack shapes.

### 3. Exception-based control flow
`emitExceptionFlow` appends three dead throw regions with catch types
`RuntimeException`, `Error`, `Exception`, each with a handler that stores the live
`Throwable` in a local, reloads it and rethrows. A nested outer region
(`Throwable`) catches those rethrows and throws an `IllegalStateException(Throwable)`.
Ranges are **nested/disjoint**, not partially overlapping: ASM's `MethodWriter.computeAllFrames`
throws an NPE on partially-overlapping ranges with distinct handlers, so the emitted shape
is kept inside what `COMPUTE_FRAMES` / `java -Xverify:all` accept while still producing
cross-protecting handler edges that break decompiler structurers. The regions are emitted at
method entry (not in trailing unreachable code, where ASM would collapse their labels), and
the feature is gated on `exceptionObfuscation || uncommonObfuscation`. Interfaces are skipped
so their exact handler/field shapes remain untouched.

### 4. Bogus flow that is not syntactically dead
A private, **non-final** static int is written twice in `<clinit>`. The unreachable landing
pad reads it with `GETSTATIC` and evaluates `v | ~v == -1`, which is constant for every
runtime `v` but cannot be folded by a naive dead-code remover that only recognizes repeated
literals. The unreachable kill block still allocates and throws a real exception.

### 5. String constant diversity
For HARD/FORTRESS, eligible long strings (`>= 24` chars, structural names skipped) are split
into 2–3 ciphertext fragments. Each fragment is decoded by a generated decryptor class
(`gen<hash>/FragCodec.dec(String,int)`, XOR with a per-build/salt/index key) and the pieces
are recombined with `StringBuilder` at runtime. CFR therefore cannot display a single
ciphertext blob for the literal. Literals feeding `IF_ACMPEQ`/`IF_ACMPNE` identity predicates
are excluded, because decoding twice would destroy reference identity.

### 6. Per-build VM keys — attempted widening, fallback implemented
**Attempted:** widen the VM opcode XOR key beyond 7 bits.
**Blocked:** `AegisVM.LOAD_ARG` XORs a *sign-extended* operand byte, so keys must be in
`[0,127]`; `FVirtualizer.java:125-133` states this explicitly, and the runtime files are
owned by another agent and may not be edited here. Exact constraint:
`int key = ... nextInt(128) : ((int) protectionSeed) & 0x7F;`.
**Fallback implemented:** FORTRESS emits two additive decoy VM programs
(`gen<hash>/VmProgram0..1`), each with an independent **32-bit** key, an encrypted `PROGRAM`
byte array and a working `decode()` method. They are never referenced, so a reverser who
recovers one program/key cannot assume it is the live one.

### 7. Decoy control-flow mirrors
For up to two boolean-returning methods per class, a never-called method is emitted with the
same descriptor and an instruction-for-instruction copy of the original body (including
cloned labels and try/catch ranges). Every `IRETURN` is preceded by `ICONST_1; IXOR`, so the
mirror computes the **opposite** answer while retaining the real method's CFG shape — an M3
misdirection trap for an LLM that picks the wrong "license check".

## Verification

`ObfuscationEnhancementTest` is a plain-Java harness (no JUnit). It asserts ASM shapes for
each of the seven improvements, verifies every emitted class with `CheckClassAdapter.verify`,
checks functional equivalence of `+ - ^ *`, boolean and long-string methods over boundary and
random inputs, checks determinism / per-build variation, and flips each flag and the profile.
It also runs the full `AegisJ.obfuscate` pipeline at HARD and BALANCED to prove the pass is
chained from module E and gated correctly.

Commands and output (final run, 2026-11-25):

```
PS> scripts\build.ps1
[build] compiling 105 source files with --release 21
[build] PASS -> ...\build\aegisj.jar

PS> scripts\verify.ps1
... (all repo tests, including [newtool-test] 117 checks, 0 failures) ...
PASS

PS> java -Xverify:all -cp <build\classes + lib\*.jar + cached ASM/SnakeYAML jars> `
       com.aegisj.ObfuscationEnhancementTest
[enh-test] 68 checks, 0 failures
PASS

PS> java -cp <same classpath> com.aegisj.AiHardeningTest
[PASS] at least 4 distinct opaque-predicate shapes in output bytecode
[ai-test] 18 checks, 0 failures; predicate shapes = [algebraic, double-written-field,
          lookupswitch, identical-interned, arithmetic-circuit]
PASS
```

The exact classpath used (PowerShell, from the project root):

```powershell
$root = (Get-Location).Path
$repo = Join-Path $env:USERPROFILE '.m2\repository'
$parts = @((Join-Path $root 'build\test-classes'), (Join-Path $root 'build\classes'))
$parts += @(Get-ChildItem -LiteralPath (Join-Path $root 'lib') -Filter *.jar -File |
            ForEach-Object { $_.FullName })
foreach ($a in @('asm','asm-tree','asm-analysis','asm-commons','asm-util')) {
  $p = Join-Path $repo "org\ow2\asm\$a\9.7.1\$a-9.7.1.jar"
  if (-not (Test-Path $p)) { $p = Join-Path $repo "org\ow2\asm\$a\9.5\$a-9.5.jar" }
  $parts += $p
}
$parts += (Join-Path $repo 'org\yaml\snakeyaml\1.32\snakeyaml-1.32.jar')
java -Xverify:all -cp ($parts -join ';') com.aegisj.ObfuscationEnhancementTest
```

Note: `scripts/verify.ps1` has a hard-coded test list owned by another agent, so the new test
is **not** in that list. It was compiled together with `src/test/java/**/*.java` by `verify.ps1`
and run explicitly with `java -Xverify:all` as shown above; no existing test was weakened.

### Errors encountered while engineering the shapes (and their fixes)

1. **ASM silently dropped all try/catch rows** when the dead regions were appended after the
   original `return`: `COMPUTE_FRAMES` replaces trailing unreachable code with `NOP...ATHROW`,
   collapsing the region labels so `start_pc == end_pc`. Diagnostic output:
   `BEFORE tcb=4` / `AFTER tcb=0`. Fix: insert the regions at **method entry**.
2. **`java.lang.VerifyError: JVMVRFY012`, `Current frame's stack size doesn't match stackmap`**
   at the `goto` that skipped the chained handlers: the skip target label shared a pc with the
   outer handler label, which carries a `Throwable`-on-stack frame. Fix: a separate `resume`
   label after an explicit `goto`, so the skip target is a real empty-stack instruction.
3. **`AnalyzerException: Error at instruction ...: Incompatible stack heights`**: the dead
   regions fell through into their handlers with an empty stack. Fix: `GOTO resume` before the
   handler block.
4. **`IF_ICMPNE` on equal magic constants** made the staged `ATHROW` reachable once the regions
   moved to reachable code (`IllegalArgumentException` thrown from `add()`). Fix: `IF_ICMPEQ`.
5. **Wrong MBA identity** for `+` (initially `(a|b)-(a&b)`, which is XOR): `add(a,a)` returned 0.
   Fix: `(a - ~b) - 1`, then recursively expand the SUB nodes.
6. A transient, unrelated build failure from another agent's in-progress edit:
   `AegisIntegrity.java:743: cannot find symbol: method stackShapeOk() in AegisRuntime`. It was
   resolved by that agent before the final build; no owned file was changed for it.
7. `SafetyRegressionTest` (interface fixture) failed two checks:
   `[FAIL] anti-dump preserves try/catch label bindings` and
   `[FAIL] anti-dump preserves interface handlers and legal fields` (the latter via
   `InvocationTargetException`). Cause: exception flow was piggybacking on
   `antiLlmPatterns`, adding four handler rows to the interface's single-row method.
   Fix: gate exception flow on `exceptionObfuscation || uncommonObfuscation` only, and skip
   interfaces entirely for the new shapes. After the fix that test reports
   `39 checks, 0 failures`.
8. `AiHardeningTest` reported `[FAIL] at least 4 distinct opaque-predicate shapes in output
   bytecode — found=[double-written-field, lookupswitch]` plus three runtime failures. Two
   independent causes were isolated with a bytecode-level reproduction:
   - The MBA superoptimizer was rewriting the always-false guards injected earlier by module E
     and `AiHardeningPass`; a guard branch became reachable and threw E's plain
     `RuntimeException` from `licenseAccepted`. Fix: MBA now runs **before** my own guards and
     only on straight-line methods (no jumps, no try/catch), so all injected predicates keep
     their exact operand shapes. Per-class budget of 12 methods also leaves untouched methods
     carrying the original predicate shapes.
   - String splitting decoded an `IF_ACMPNE` identity predicate's two literals into distinct
     `String` objects, so `s1 != s2` became true and the "dead" block executed. Fix:
     `nearIdentityComparison()` skips any literal within 3 instructions of `IF_ACMPEQ` /
     `IF_ACMPNE`. After both fixes: `18 checks, 0 failures; predicate shapes = [algebraic,
     double-written-field, lookupswitch, identical-interned, arithmetic-circuit]`.

## Honest limits

- These are cost-raisers, not unbreakable protection: an attacker with execution access can
  dump runtime values (`BLIND_DEOBFUSCATION_LOG.md` T1/T3).
- The String-fragment decryptor key is a build-time constant; it defeats CFR blob display but
  is still offline-reversible. A runtime-only key component remains a separate work stream.
- Exception ranges are nested rather than partially overlapping to stay inside ASM's frame
  computation; this limits (but does not eliminate) the decompiler-structuring damage.
