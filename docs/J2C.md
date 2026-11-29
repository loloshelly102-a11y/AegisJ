# J2C design note (JNIC-informed, no code copied)

Status: **first slice implemented** (`j2c.enabled`, static int methods only); the full
bytecode-to-C project described below remains out of scope.

## Implemented first slice

`module/J2cPass` + `j2c/J2cLoader` translate selected static int methods to C, compile the
library with Zig (`zig cc`), embed it under `j2c/`, extract it at class initialization and
register the methods through `RegisterNatives`. The supported opcode set is constants,
int locals, `iinc`, int arithmetic/bitwise ops, int comparisons, `goto`, `nop` and
`ireturn`; every other instruction is rejected at selection time. Int arithmetic uses
`uint32_t` wrapping, shift counts are masked with `& 31`, division by zero throws
`ArithmeticException`, and `MIN_VALUE / -1` is handled. Constructors, exception handlers,
calls, fields, arrays, switches and monitors are not in the first slice. The artifact is a
JAR plus one native library for the build platform and never a profile default.
`J2cNativeTest` (12 checks) builds both variants, checks the `ACC_NATIVE` method, the loader
initializer, the embedded library, and compares a loop of edge inputs against the JVM,
including FORTRESS+hiding. No JNIC source was copied.

## Reference and licence position

The local reference at `C:\Users\SkibidiDario\Downloads\JNIC\JNIC` is labelled
`Copyright Ac 2026 JNIC-Rebuild` under a generic MIT text. Its `JnicMain` still identifies
itself as `JNIC Java Obfuscator 3.7.0` and `(c) +Vincent Tang 2020-2023`, and its lineage
includes the decompiled OpenMyJ2C / JNIC product. The provenance is therefore not clean
enough to transliterate source into AegisJ.

Rule for this project: **read the architecture, re-implement every stage from the public
JVM/JNI specifications, and keep this notice.** No JNIC file is copied, translated or
mechanically ported. AegisJ's J2C, if built, is a clean-room implementation with its own
tests.

## Architecture observed in the reference

1. **Inspection / selection**
   `JnicMain` reads a config, counts candidate methods and drives a `Rewriter`. Selection is
   per method; unsupported opcodes must be rejected before translation, never silently
   mistranslated.

2. **Verifier-like type analysis**
   `type/StackTypeInterpreter` is an ASM `Interpreter` over a small `StackValueType` lattice
   (int/float/long/double/reference/null). `translate/StackFlow` turns the frames into a
   per-instruction stack and local state. `MethodAnalysis` / `MethodMatcher` decide what can
   be handled.

3. **C emission**
   `translate/NativeMethodTranslator` emits one C function per method. It keeps `jvalue`
   operand slots, a label per bytecode branch, `handlerTarget`/`handlerWidth` for exception
   ranges, and uses `templates/Transpiler` for JNI signatures and registration entries.
   `handler/JvmOpcodeHandlers` contains the per-opcode emitters. Unsupported opcodes are a
   translation error at selection time.

4. **Class nativization**
   `translate/ClassNativizer` removes the Java body, marks the method `native`, and emits a
   generated loader `<clinit>` that calls `RegisterNatives` with a `{name, descriptor,
   function}` table. The original method keeps its name and descriptor (the JNI symbol and
   the registration table depend on them). A generated `$jnicLoader` method performs the
   registration; a separate class initializer is used for the native side.

5. **Loader resources**
   `translate/LoaderResources` embeds a small Java loader and an LZMA decoder
   (`loader/*`, `BitTreeDecoder`, `RangeDecoder`, `LzDecoder`) and compresses the native
   payload. The loader extracts/loads the library. This is the piece that makes the artifact
   a JAR plus a per-platform binary rather than a portable JAR.

## Clean-room AegisJ plan

AegisJ would implement the same *shape* with different code:

- **Selection**: opt-in list of `owner#name` entries (reuse the virtualizer selection
  surface), restricted to static methods with a supported opcode set. Constructors,
  `invokedynamic`, monitors and exception handlers are rejected in the first version.
- **Analysis**: an ASM `Analyzer` with a typed interpreter, plus an explicit check that every
  instruction is in the supported set and every branch target is a label. No translation of
  an unverified method.
- **Emitter**: one C function per method over `jvalue` slots, with explicit local arrays and
  a `goto` per label. Arithmetic, locals, branches, field access, static/virtual/interface
  calls, arrays, casts and `instanceof` first; exceptions and monitors later.
- **Registration**: a generated `<clinit>` calls `RegisterNatives` with the exact table;
  the class keeps the original method name/descriptor so JNI symbol resolution is stable.
- **Packaging**: per-platform libraries built by `scripts/build-native-zig.ps1`-style Zig
  targets, embedded under a seed-derived resource name and extracted to a private temp file
  at startup. A missing library fails closed when J2C is on.
- **Parity harness**: for every translated method, run the interpreted and translated
  artifacts over the same inputs and require byte-identical output. A translated build that
  cannot load its library must abort, not fall back.
- **Non-portability**: the artifact is JAR + native library; it is not the default and cannot
  be published as a plain portable JAR.

## Acceptance gates before any J2C code lands

1. A C toolchain matrix (MSVC or Zig) and a real native library load on Windows and Linux.
2. The translated build and the interpreted build agree on the full fixture corpus.
3. A missing library fails closed with a neutral error.
4. The ordinary (non-J2C) pipeline stays green and unchanged.

Until those are met, J2C remains a separate project and `docs/LIMITATIONS.md` keeps saying so.
