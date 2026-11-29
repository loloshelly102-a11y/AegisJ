# Port round 2 — OpenParamorphism and OpenStringer

Status: **P70, P71 and P72 implemented and proved** — see the status table at the end.
Only documented ideas were ported; every line is AegisJ's own.

## Licence finding (read this first)

Both local repositories are A USABLE SOURCE:

| Repository | What it really is | Evidence |
|---|---|---|
| `OpenParamorphism-main` | MIT licence | `LICENSE` file read 2026-11-28 |
| `OpenStringer-main` | MIT licence | `LICENSE` file read 2026-11-28 |

Both are permissive, so the techniques may be re-implemented and ported. Every line in
AegisJ is its own: names, structure, tests and safety guards follow this project, not the
reference source.

## What is worth porting

### P70 — External access indirection

**Observed behaviour.** The reference rewriter walks every instruction and, for a
**public member of a class outside the archive**, replaces the access with a call to a
generated static wrapper:

- `GETSTATIC`/`PUTSTATIC`/`GETFIELD`/`PUTFIELD` on an external owner → `INVOKESTATIC`
  wrapper whose descriptor takes the receiver (for instance access) plus the value, and
  returns the value for a read;
- `INVOKEVIRTUAL`/`INVOKESTATIC`/`INVOKEINTERFACE` on an external owner → `INVOKESTATIC`
  wrapper with the receiver prepended for instance calls;
- skipped: `<init>`, `INVOKESPECIAL`, any owner inside the archive, any non-public owner or
  member, and anything already resolved to a field/method the rewriter cannot see;
- wrappers are **deduplicated** by `(kind, owner, name, descriptor)` and emitted into a small
  number of generated classes whose names are derived from the build seed;
- the reference "packs" those classes as compressed/encrypted resources loaded by a custom
  loader instead of shipping them as ordinary `.class` entries.

**Why it matters here.** AegisJ indirections only *reflective* calls. Every direct
`System.out.println`, `StringBuilder.append`, `HashMap.get`, `Math.max` is still a readable
edge, which is exactly what a decompiler prints and what a call-graph tool follows. Wrapping
external calls:

1. hides the JDK/library API surface of the program (a strong hint about its purpose);
2. multiplies the call graph with generated nodes that all resolve to the same thin bodies;
3. composes with the hidden `long` of `KeyDispatchPass` — a wrapper can require the caller's
   key as an extra argument;
4. removes the cleartext `owner`/`name` from the constant pool of the *user* class (they move
   into a generated class that structure hiding renames).

**Design for AegisJ.**

- New pass `module/AccessIndirectionPass`, id `Q-access-indirection`, placed after
  `MethodExtractionPass` and before `KeyDispatchPass` so the generated wrappers are ordinary
  methods that key dispatch can extend.
- Eligibility: owner not in the workspace; owner and member `public`; opcode not
  `INVOKESPECIAL` and name not starting with `<`; not a member of `java/lang/Object` that the
  verifier requires (`<init>`); skip `invokedynamic` handles (a `Handle` can point at the same
  member and would bypass the wrapper).
- Wrapper pool: `Map<String, MethodNode>` keyed by `(kind, owner, name, desc)`; one or more
  carrier classes named from `RandomSource` (reuse the `MethodExtractionPass` carrier naming
  scheme so structure hiding treats them identically).
- Body: load the receiver and arguments, emit the original instruction, return.
- Site rewrite: `INVOKESTATIC` to the wrapper. Keep `maxStack`/`maxLocals` consistent and
  respect `CodeSizeEstimator.withinBudget` on the caller.
- Config: `indirection.enabled`, `indirection.maxSites`, `indirection.carriers`,
  `indirection.includeFields`, `indirection.includeMethods`; FORTRESS on.
- Exclusions that must be honoured: `excludedClasses`/`excludedMembers`,
  `analysis.serializableClasses` (a wrapper changes a serialization-visible call? no, but a
  lambda handle does), `analysis.serviceProviders`, `ExternalContracts` (an override must keep
  its `INVOKEVIRTUAL` shape), `MethodHandle` targets, and any call inside `<init>`/`<clinit>`
  before the superclass call.

**Acceptance.** Fixture that calls `HashMap`, `StringBuilder`, `Math` and a custom library
class; output identical; the artifact contains a generated carrier; the original owner/name no
longer appears in the *caller's* constant pool; `CheckClassAdapter` clean; a run on HotSpot and
OpenJ9; flag-off build leaves the calls untouched.

### P71 — String-field extraction and `ConstantValue` elimination

**Observed behaviour.** A class-level visitor removes `static final String` fields that are
marked as protected (all of them, or only annotated ones), records their `ConstantValue`, and
re-creates them in `<clinit>` (static) or `<init>` (instance) through the string decoder. The
field itself stays (same name/descriptor), but its `ConstantValue` attribute is gone, so the
string is no longer a one-line read of the class file.

**Why it matters here.** `CConstantEncryptor` rewrites `LDC` strings and `EncryptedStatic`
writes, but a `static final String FOO = "…"` still carries `ConstantValue` unless a later pass
rewrites it. A field mover guarantees no `ConstantValue` string survives regardless of which
pass produced it, and it also covers fields added by other passes.

**Design for AegisJ.**

- New pass `module/ConstantFieldStripper`, id `R-constant-fields`, after
  `CConstantEncryptor` (it must see the encrypted form) and before `GIntegrityInjector`.
- For every `FieldNode` with a non-null `value` that is a `String` (and optionally
  `Integer`/`Long`):
  - remove `value`;
  - ensure a `<clinit>` exists and prepend/append `PUTSTATIC` with the decoded value (for
    static fields) or insert the assignment at the end of every constructor (instance
    fields);
  - for instance fields, fall back to the field initialiser in the constructor; a class with
    no constructor gets one.
- Reuse `CipherKit.encryptString`/`AegisRuntime.sc` exactly like `CConstantEncryptor` does, so
  the value is encrypted at rest.
- Config: `constants.stripFieldValues` (default true in HARD/FORTRESS), `constants.stripFieldValuesKinds`.
- Skip: fields of `java/io/Serializable` classes that are `serialVersionUID` (a long constant,
  not a String), enum constants, `@AegisInjected` members, and interface fields (must be
  `public static final` with a `ConstantValue`? no — an interface field needs an initialiser in
  `<clinit>`, which is legal, but the JVMS requires `ConstantValue` only for the compile-time
  constant; a `<clinit>` assignment is legal).

**Acceptance.** Fixture with `static final String`, `static final int`, and an instance
`String`; output identical; no `ConstantValue` string remains in the artifact (scan the class
file); the artifact runs on both JVMs.

### P72 — Per-package protection profiles (planner)

**Observed behaviour.** Stringer builds a registry before transforming: per package it records
whether the package uses resource bundles, `getResource`/`getResourceAsStream`, method
references, JavaFX, string-encryption annotations, signatures, etc., and then chooses the
protection set per package/class.

**Why it matters here.** AegisJ's exclusions are global lists. A real application has packages
that must stay intact (Spring controllers, serialization DTOs) and packages that are free to be
destroyed. A profile map makes the aggressive passes usable on large programs without the
current all-or-nothing risk.

**Design.** `protection.profiles` in YAML: `package → { rename, constants, controlFlow,
virtualizer, traps, extraction, indirection, integrity }`, resolved by longest-prefix match,
merged over the global config. No new transform; it is a policy layer, so it is cheap and it
unlocks the aggressive passes on real applications.

## Out of scope

- Paramorphism's Kotlin `@Metadata` scrubbing and intrinsics concealment: only relevant to
  Kotlin inputs; AegisJ's renamer already strips generic signatures. Revisit if a Kotlin
  target appears.
- The "packed class loader" trick (wrappers as compressed blobs): AegisJ already has
  `AegisClassLoader` + content-addressed payloads; the carriers can simply go through the
  existing payload encryption when `packager.enabled` is on.
- Stringer's per-class encryption and indy method protector: already covered by the payload
  packager and `DReflectionRewriter`/`KeyDispatchPass`.

## Status

| id | item | status | implementation | proof |
|---|---|---|---|---|
| **P70** | External access indirection | **DONE** | `module/AccessIndirectionPass` (`Q-access-indirection`), `Config.Indirection`, pipeline slot after `M-method-extraction` | `AccessIndirectionTest` — caller has no direct `Map.get/put`, `Math.max`, library call or field read; a carrier holds them; output identical; flag-off keeps the direct edges |
| **P71** | String-field extraction and `ConstantValue` elimination | **DONE** | `module/ConstantFieldStripper` (`R-constant-fields`), `constants.stripFieldValues`, `.stripFieldValuesKinds`; pipeline slot after `C-constants` | `ConstantFieldStripperTest` — no field keeps a `ConstantValue`, plaintext strings are absent from the class file, `<clinit>` decrypts, output identical, flag-off keeps the attributes |
| **P72** | Per-package protection profiles | **DONE** | `core/ProtectionPolicy`, `Config.ProtectionProfiles`, consulted by the renamer, constants, control-flow, virtualizer, traps, extraction, indirection and integrity passes | `ProtectionProfileTest` — 21 checks: longest-prefix merge, facet inheritance, frozen package keeps names and plaintext, a renamed package can still opt out of constants, output identical |

### Deviations from the sketch, and why

- **Carrier pools are per package, not global.** A wrapper is package-private (the same
  choice extraction makes) so it does not enlarge a class's public surface. A wrapper in
  another package could not reach a package-private external member; one pool per package
  keeps the access legal. Wrapper names are opaque (`m<base36>`), not derived from the
  member name, so the caller's constant pool does not regain the original spelling through
  the wrapper name.
- **No caller key is added by P70 itself.** The wrappers are ordinary methods, so
  `KeyDispatchPass` may extend them; coupling the two in one pass would have made the
  indirection unsafe when key dispatch is off.
- **P71 assigns instance fields immediately after `super()`/`this()`**, not at the end of the
  constructor: the field has to hold its value before any user code in the constructor can
  read it. A constructor with no superclass call (which cannot occur in a loadable class)
  disables the rewrite for that class rather than producing a different program.
- **P71 handles `CConstantEncryptor`'s annotated-field path explicitly.** That path leaves an
  encrypted token in `ConstantValue`; the stripper decrypts it with the field-specific key
  and re-encrypts it with the standard owner key, so the runtime never decrypts twice.
- **P72 resolves each facet independently.** A specific entry that does not name a facet
  falls back to the next matching entry, then to the global switch. Treating the longest
  entry as a complete replacement would have made every profile repeat every facet.
- **P72 matches the input name, not the post-rename name.** Every pass behind the renamer
  sees the neutral class name, which no longer contains the package the profile was written
  against. `PassContext.allowsProtection` resolves the current name back to the input name
  through the renamer's map before consulting the policy, so a renamed package can still opt
  out of constants (or any other facet).
- **Interfaces, enums, records and annotation types are skipped by P71.** Their field
  initialisation is part of a published ABI (interface constants), reports the enum
  constant name, or is generated by the record canonical constructor; the risk is not worth
  the small gain.
- **P70 skips stack-introspective classes, caller-sensitive platform APIs and
  `MethodHandle` targets.** Each of the three would observe or bypass the wrapper, so the
  original instruction is kept. The remaining cost is coverage, never correctness.

