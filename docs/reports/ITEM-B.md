# ITEM B — Real whole-program analysis + Byte Buddy runtime codegen

## 1. Result

Both deliverables are implemented and exercised end-to-end:

* **Soot backend (default).** `com.aegisj.analysis.SootAnalysisPass` materializes the
  `Workspace` classes to a temporary directory, runs Soot 4.6.0's whole-program CHA
  call graph, translates every Soot edge into AegisJ's method-key format, and feeds
  the result into the existing reachability propagation. On top of Soot,
  `ReflectiveDispatchResolver` performs a real ASM dataflow/string-taint analysis
  (StringBuilder + indy concatenation, `Class.forName`, `getMethod`,
  `Method.invoke`, `MethodHandles.Lookup`) and publishes the resolved targets as
  call-graph edges, reachability roots and reflection strings.
* **LEGACY backend (still selectable).** The original hand-written `AnalysisPass`
  is unchanged in behaviour and is selected with `analysis.backend: LEGACY`.
* **Byte Buddy codegen.** `com.aegisj.codegen.RuntimeHelperGenerator` *generates*
  `com.aegisj.gen.AegisRuntimeHelper` with Byte Buddy 1.18.17 at build time. It is a
  self-contained Java 21 class (no Byte Buddy runtime dependency) injected into the
  output JAR via `Workspace.generatedClasses` / `JarWriter`, and the test loads it
  from the protected JAR and invokes all three generated methods.

Soot 4.6.0 (rather than 4.7.x) is deliberate: 4.7.x requires ASM 9.9 to parse JDK 25
class files, and ASM 9.9 breaks unrelated AegisJ emitters (`Attribute(String)` and
`EmitSupport.insn` signatures). Soot 4.6.0 runs on the project's ASM 9.7.1;
`JdkStubClasspath` generates hierarchy-only stubs for Soot's basic classes so Soot
never parses the JDK 25 module image. The application classes themselves are read
directly from the workspace.

## 2. File list

| File | Change |
|---|---|
| `pom.xml` | added `soot:4.6.0`, `byte-buddy:1.18.17`; kept ASM 9.7.1; shade plugin untouched |
| `scripts/fetch-analysis-deps.ps1` | **new**; prints every Maven URL + HTTP result, downloads 26 jars into `lib/` (Soot + all runtime transitives + Byte Buddy) |
| `lib/*.jar` | **new**; runtime analysis/codegen jars (owned directory) |
| `scripts/build.ps1` | `lib/*.jar` + cached ASM on classpath, javac note handling, per-process staging dir and retry logic for parallel builds |
| `scripts/verify.ps1` | `lib/*.jar` + cached ASM on test classpath, same javac/remove retry hardening |
| `src/main/java/com/aegisj/analysis/SootAnalysisPass.java` | **new**; Soot CHA backend, pass id `00-analysis`, `enabled()` on `backend == SOOT` |
| `src/main/java/com/aegisj/analysis/ReflectiveDispatchResolver.java` | **new**; interprocedural ASM string-taint reflection/MethodHandle resolver |
| `src/main/java/com/aegisj/analysis/JdkStubClasspath.java` | **new**; JDK hierarchy stubs for Soot on JDK 25 |
| `src/main/java/com/aegisj/analysis/CallGraph.java` | added `propagateExisting()` / `propagateAgain()` for pre-built (Soot) edges |
| `src/main/java/com/aegisj/analysis/AnalysisPass.java` | added `analysis.backend.legacy` metric only; behaviour unchanged |
| `src/main/java/com/aegisj/codegen/RuntimeHelperGenerator.java` | **new**; Byte Buddy helper generation + workspace injection |
| `src/main/java/com/aegisj/core/PassManager.java` | selects LEGACY/SOOT at analysis slot 0; no other order change; installs generated helper |
| `src/test/java/com/aegisj/AnalysisBackendTest.java` | **new**; plain-Java proof (18 checks) for all four requirements |
| `docs/reports/ITEM-B.md` | this report |

## 3. Exact commands and outputs

### 3.1 Dependency fetch

```
PS> .\scripts\fetch-analysis-deps.ps1
[fetch] GET https://repo1.maven.org/maven2/org/soot-oss/soot/4.6.0/soot-4.6.0.jar
[fetch] OK   soot-4.6.0.jar (6994966 bytes)
[fetch] GET https://repo1.maven.org/maven2/de/upb/cs/swt/axml/2.1.3/axml-2.1.3.jar
[fetch] OK   axml-2.1.3.jar (49963 bytes)
[fetch] GET https://repo1.maven.org/maven2/de/upb/cs/swt/heros/1.2.3/heros-1.2.3.jar
[fetch] OK   heros-1.2.3.jar (190642 bytes)
[fetch] GET https://repo1.maven.org/maven2/commons-io/commons-io/2.17.0/commons-io-2.17.0.jar
[fetch] OK   commons-io-2.17.0.jar (515978 bytes)
... (26 artifacts; every URL and OK/SKIP/FAIL printed) ...
[fetch] GET https://repo1.maven.org/maven2/net/bytebuddy/byte-buddy/1.18.17/byte-buddy-1.18.17.jar
[fetch] OK   byte-buddy-1.18.17.jar (4663772 bytes)
[fetch] PASS -> C:\Users\SkibidiDario\Documents\Default Project\AegisJ\lib
```
All artifacts returned HTTP 200; no dependency was BLOCKED. A first attempt with
Soot 4.7.1 + ASM 9.9.1 succeeded at fetching but was rejected at compile time by
pre-existing emitters; the exact error was recorded during development:
`Attribute(String) has protected access in Attribute` and
`method insn in class EmitSupport cannot be applied to given types`. The final
design uses Soot 4.6.0 on the project's ASM 9.7.1.

### 3.2 Build

```
PS> .\scripts\build.ps1
[build] compiling 91 source files with --release 21
[build] PASS -> C:\Users\SkibidiDario\Documents\Default Project\AegisJ\build\aegisj.jar
```
(The source count grows while other items are implemented in parallel; the check is
the final `[build] PASS`.)

### 3.3 ITEM B proof test

```
PS> javac --release 21 -cp build\classes -d build\item-b-test-classes src\test\java\com\aegisj\AnalysisBackendTest.java
PS> java -cp build\item-b-test-classes;build\classes com.aegisj.AnalysisBackendTest

[item-b] fixture = ...\aegisj-item-b-1529925830261468821\fixture.jar
[item-b] LEGACY reachable=15 edges=7 reflective=false cha=false
[item-b] SOOT   reachable=11 edges=8 reflective=true cha=true
[PASS] LEGACY misses the assembled-name reflective target
[PASS] LEGACY misses the dynamic-dispatch target
[PASS] SOOT resolves the assembled-name reflective target
[PASS] SOOT resolves the dynamic dispatch via CHA
[PASS] SOOT resolved the assembled class name
[PASS] reachability sets differ between backends
[aegisj] ... -> ...\soot.jar in 1728 ms (9 passes)
[PASS] default config uses SOOT backend
[PASS] SOOT run recorded its backend metric
[PASS] output JAR contains the generated helper class
[PASS] helper is Java 21 bytecode (major 65)
[PASS] helper class is generated, not hand-written
[PASS] build recorded Byte Buddy codegen
[PASS] generated helper returns its build marker: AEGISJ-BYTEBUDDY-3039
[PASS] generated caller guard accepts a caller
[PASS] generated caller guard rejects a null caller
[PASS] generated transform helper executes: 469762048
[aegisj] ... -> ...\legacy.jar in 102 ms (9 passes)
[PASS] LEGACY run recorded its backend metric
[item-b] report SOOT reachable=11 LEGACY reachable=15
[PASS] flipping config.analysis.backend changes the output

[item-b] 18 checks, 0 failures
PASS
```

Interpretation:

1. The fixture assembles both the class name (`"fix" + "ture.DynamicDis" +
   `"patch$Alpha"`) and the method name (`"se" + "cret"`) at runtime, then invokes
   `Class.forName(...).getDeclaredConstructor().newInstance()` and
   `Method.invoke(...)`. LEGACY does **not** mark `Alpha.secret` reachable; SOOT does.
2. A second target is reached only through `invokeinterface` on a concrete
   `new Beta()` receiver. Soot's CHA resolves it; LEGACY does not.
3. `com/aegisj/gen/AegisRuntimeHelper.class` is present in the SOOT output JAR, has
   major version 65 (Java 21), is generated (no corresponding `.java` in the source
   tree) and its `signature()`, `guard(String)` and `transform(int)` methods were
   invoked successfully from a `URLClassLoader` rooted at that JAR.
4. Flipping `config.analysis.backend` produces different reachability counts
   (SOOT 11 vs LEGACY 15) and different metric keys
   (`analysis.backend.soot` vs `analysis.backend.legacy`).

### 3.4 Existing checks

`scripts\verify.ps1` still compiles every test source and runs the untouched
`com.aegisj.TestMain`. `TestMain` and `TestFixtures` were **not** edited. Final run:

```
PS> .\scripts\verify.ps1
[build] compiling 91 source files with --release 21
[build] PASS -> ...\build\aegisj.jar (classes: ...\build\classes-7820)
[verify] compiling 9 test source files
[verify] running com.aegisj.TestMain
...
[aegisj-test] 16 checks, 0 failures
PASS
PASS
```

## 4. Notes / limitations

* The JDK stub classpath means Soot's JDK-side call graph is intentionally
  conservative (phantom JDK members); whole-program resolution is applied to the
  application classes, which is where trimming/renaming decisions are made.
* The generated helper is injected as a cleartext class. When `packager.enabled` is
  true, the packager encrypts `workspace.classes` only, so the helper stays
  loadable by the stock JVM — intentional, since it contains no application secret.
* Parallel subagents were rebuilding the shared `build/` directory while this
  report was produced; `build.ps1`/`verify.ps1` were hardened with per-process
  staging directories and retry loops so a single build still completes cleanly.
