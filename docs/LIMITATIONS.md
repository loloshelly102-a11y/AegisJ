# Limitations — in plain language

This page lists only what is **still impossible or illegal**, plus the few design decisions
that were evaluated and deliberately rejected. Everything else was built and proved; see
[`GAP_CLOSING_REPORT.md`](GAP_CLOSING_REPORT.md) and [`IMPLEMENTATION.md`](IMPLEMENTATION.md).
Design source: [`plan.md`](../plan.md) (the plan lives in the repository root).

---

## 1. The JVM only runs real bytecode — so nothing here is mathematically unbreakable

Think of it like a locked box that must open for the person who owns it: whoever runs the app
must eventually give the JVM normal, verified instructions. An expert can always watch those
instructions run, write them down, and rebuild the logic in another language.

What AegisJ does is make that job expensive and error-prone:

- order-dependent decoders return *wrong* answers if you replay them out of sequence;
- integrity checks are chained across classes, so deleting one guard leaves the chain broken;
- the whole JAR is digested, so repackaging changes the answer;
- a FORTRESS artifact is bound to an out-of-band deployment secret, so the decryption keys are
  not computable from the artifact at all.

That defeats a cheap "strip the guards once, run the deobfuscator" attack, and it defeats the
*purely static* attack that broke the first two challenge rounds. It cannot stop a determined
analyst who traces the whole program and rewrites everything. That is the plan's own §0
constraint, not a missing feature.

## 2. A general-purpose runtime dumper still wins

The residual limit above has a sharp form. A tool that attaches to the running JVM, waits for
the application classes to be defined and dumps their bytes gets the *decrypted* class files,
because the JVM has to hold them in that form to execute them. No amount of static
obfuscation changes that. AegisJ raises the cost of that attack — the payload gate refuses to
decrypt under an instrumentation agent or a debug transport (`AegisRuntime.instrumentedJvm()`),
and the integrity watchdog notices repackaging — but a sufficiently general dumper that
redefines the class-loading path itself is outside the reach of a JAR-only tool.

This is the same limit every commercial Java obfuscator has, and it is the reason AegisJ does
not claim "unbreakable".

## 3. Without a deployment secret, a self-contained JAR stays statically decryptable

A JAR is a self-contained file. If every key in it can be derived from material that is also in
it, then an analyst can derive those keys too — that is exactly how the round-2 blind attack
recovered 36/36 payload entries offline.

AegisJ therefore distinguishes two artifact classes:

| Artifact | Secret | What an analyst gets from the file alone |
|---|---|---|
| `packager.payloadSecret: false` (default; BALANCED, HARD) | none | The payload is encrypted, but the key is derivable from the artifact. It is a *cost*, not a wall. |
| `packager.payloadSecret: true` (**always** on in FORTRESS) | required | Nothing: the build refuses to publish the artifact without a secret, and the runtime refuses to decrypt without it. |

The secret is read from the `aegisj.key` system property, with `AEGISJ_KEY` as the fallback
(the property wins). It is never written into the artifact, the mapping file or the canary.
A deployment that does not want to manage a secret must accept the weaker artifact — that is a
product decision, not an implementation gap.

## 4. Four specific patch shapes are illegal in a modern class file

`aegisj --emitted` reports **94 emitters working, 4 blocked**. The four ask for bytecode that a
Java 21 class file simply cannot contain:

| Patch | Why it cannot be emitted |
|---|---|
| C17 | Class/method names cannot contain `<` or `>`, so a literal `<html>` name is impossible. The marker is split and encoded instead. |
| #5 | A method that fails bytecode verification would make the whole protected JAR fail to start. Not acceptable. |
| #20 and #21 | `jsr`/`ret` (subroutine jumps) were banned from class files long before Java 21 (JVMS §4.9.1). There is no legal way to emit them. |

These are rules of the file format, not work we skipped.

## 5. Two uncommon-method shapes are impossible with the current toolchain

- **duplicate ZIP/CEN entries** — `java.util.zip.ZipException: duplicate entry: dup.txt`.
  Hand-built duplicate-central-directory JARs are *unspecified* for `JarFile` and `java -jar`
  (JDK-8355940): the JVM may accept them, reject them or crash. Emitting one would make the
  artifact's behaviour undefined, so it is not emitted.
- **non-nested, partially overlapping exception ranges** — ASM `COMPUTE_FRAMES` throws
  `NullPointerException: Cannot read field "outgoingEdges" because "handlerRangeBlock" is null`
  at `MethodWriter.computeAllFrames:1574`. JNIC's `StackTypeInterpreter` rejects the same shape.
  The legal *strictly nested* variant is implemented and tested instead
  (`DecompilerTrapPass`, `FinallyDepthBombTransforms`).

## 6. A native secret protects bytecode by moving the problem, not deleting it

The Windows `aegisj.dll` is real and tested, and `scripts\build-native.ps1` cross-compiles the
same C source to `libaegisj.so` with Zig. But a native secret can still be read by a native
reverse engineer. Truly unbreakable protection would need special hardware or a custom JVM,
which is a product decision outside this repository.

---

## 7. Evaluated and rejected

These were considered during the round-2 hardening and **not** implemented. Each is recorded
here with the reason, so the decision is reviewable rather than silently dropped.

### 7.1 Erasing record metadata (`Record` attribute, `componentNames`, `Record` component annotations)

**Rejected.** A `record` is not just a class with a final field set: `java.lang.Record` declares
the canonical constructor, `equals`, `hashCode` and `toString`, and the `Record` attribute is
what makes `Class.isRecord()` true and what the `java.lang.Record` machinery reads. Erasing the
attribute would change the observable behaviour of the protected program (`isRecord()` would
answer `false`, reflection over the components would find none), and the *name* of the record
component would still be recoverable from the constructor descriptor and the field list.
Renaming the record class itself is already done by the renamer, which is the part that actually
leaks the application's vocabulary. The metadata is therefore left intact on purpose: keeping it
correct is worth more than the marginal confusion it costs an analyst, who has to read the
class anyway.

### 7.2 Poisoning `InnerClasses` entries with a null outer class (a "ghost" entry)

**Rejected.** A `null` `outer_class` in an `InnerClasses` entry is legal in the file format, and
it does confuse some decompilers. But it also breaks real tooling: `Class.getEnclosingClass()`
and `getDeclaringClass()` throw `InternalError` on a malformed entry, and several decompilers
(and the JDK's own `InnerClasses` attribute parser) crash on it. The result is a protected JAR
that a *legitimate* consumer cannot always load, in exchange for confusing an analyst for a few
minutes. `StructureLayoutPass` therefore **rejects** ghost entries outright and rebuilds the
attribute cleanly instead.

### 7.3 Transpiling the protected code to a native image

**Rejected.** Transpiling to a native binary (GraalVM `native-image`, an ahead-of-time C
compiler) would remove the class files entirely and defeat every static analysis in this
document. It was not implemented because:

1. it changes the deliverable from "a JAR" to "a platform binary", which breaks the tool's
   contract and its `java -jar` deployment model;
2. it cannot express the runtime protections this project relies on — the invokedynamic call
   sites, the hidden-class loader, the reflective dispatch and the runtime-loaded encrypted
   payload have no direct native equivalent;
3. it makes the artifact non-portable across the JDKs the project supports (Temurin, OpenJ9,
   GraalVM), and the whole point of the byte-level work is that the artifact stays a JAR.

The in-JVM equivalents of the important ideas (environment binding, payload gating, integrity
digests, secret-bound key derivation) are all implemented in Java, which keeps the artifact
portable and the failure modes understandable.

### 7.4 Patching the HotSpot method entry (neko's technique)

**Rejected.** neko-obfuscator rewrites the machine code of a method entry so that the
interpreter/JIT enters protector code first. The technique depends on the exact HotSpot
build, the exact `Method`/`ConstMethod` layout and the GC's treatment of the code cache:
it breaks on a different JDK build, on ZGC and on Shenandoah, and it cannot be expressed
in a class file at all. A JAR-only protector cannot use it.

### 7.5 Portable native translation (J2C) needs a toolchain per platform

**First slice only.** The `OpenMyJ2C` approach compiles each method to C and ships a native
library inside the JAR. AegisJ now has an opt-in first slice (`j2c.enabled`) for static int
methods: constants, locals, int arithmetic, comparisons and branches are emitted to C,
compiled with Zig, embedded and bound with `RegisterNatives`. Unsupported instructions are
rejected at selection. The complete emitter (exceptions, monitors, `invokedynamic`, the
verifier's type discipline), the cross-platform build matrix and the parity harness remain a
project of their own, and the artifact is a JAR plus one native library for the build
platform. The ordinary pipeline therefore stays portable; J2C is never a profile default.

## 8. Residual weaknesses of the implemented defences

These are not missing features; they are the honest cost of the shapes that were chosen.

### 8.1 The reflective member filter uses a name marker

The filter recognises the protector's members by the per-build suffix the structure remapper
appends to every planted name (`<neutral>$<seed-derived marker>`). The artifact therefore
carries **no runtime annotation** that names the protector, and two builds share no marker.
The residual weakness is that a deobfuscator which has recovered the protection seed can
compute the marker and list the planted members. Hiding the members from the JVM itself
would require a native agent, which is the same boundary as §2. Without a deployment secret
the seed is in the artifact, so this is a cost, not a wall — exactly like §3.

Runtime string scrubbing (`runtimeStringScrub`) is the same shape: it removes the plaintext
KDF labels, resource names and failure messages from the injected runtime, but the decoder
and its seed-derived key are in the artifact. It defeats grep/strings and a casual reader,
not an analyst who reads `RuntimeStrings.d`. The two-stage loader is the next real
improvement; this layer is cost, not cryptography.

### 8.2 Flattening declines methods the verifier cannot merge

`ControlFlowFlattener` rebuilds a method as a dispatcher loop. A handler block is kept
**outside** the dispatcher (the exception table reaches it directly, and the table's labels
are remapped with the code), so a method with a `try`/`catch` is flattened like any other.
What it still declines is a method whose **local slots have more than one verifier type**:
the merge point of the loop unifies the local types of every predecessor, so a slot reused
as an `int` in one block and a reference in another becomes `TOP` and the read is rejected.
Handling that case correctly requires splitting the slot by verifier type (a local form of
SSA). The opt-in `ssa.enabled` pass now does exactly that from ASM frames and leaves the
method untouched when a type cannot be mapped; `SsaSlotSplittingTest` proves that
`KeyedCffPass` then accepts the method. It is conservative and off by default, so a build
that does not enable it keeps the old coverage limit. Methods the splitter cannot map are
still left byte-for-byte intact, so the limit costs coverage, never correctness.

### 8.3 The payload API gate is spoofable

`AegisClassLoader.decryptToken` / `payloadResourceName` now reject a caller outside the
protector's runtime package and the build tool (`CipherKit.internalCaller`). A caller that
deliberately places a class in the protector's own package can still pass the gate, and a
caller that re-implements the KDF does not need the API at all. The gate removes the
"40-line driver" shortcut that round 3 used; it is not a cryptographic boundary.

### 8.4 Distinct failure messages are a black-box oracle
The protected application prints a different message for each failure stage. Round 3 used
that to recover the token separator (only one candidate reaches the checksum stage) and the
hidden build deadline (bisection on the clock), without reading a single ciphertext. That is
a property of the *application*, not of the protector: an obfuscator cannot hide the
observable behaviour of the program it protects. A build that wants to deny it must normalise
its own error output.

### 8.5 The round-5 archive layers need a file-backed code source

The six round-5 layers (`docs/HARDENING_ROUND_5.md`, `TamperSealPass`) are computed over the
**written** archive, which is what makes them independent of the pipeline and effective for
an unpackaged artifact. Their verification needs the running classes to come from a file:
`AegisIntegrity.attestByteLayers` reads `CodeSource.getLocation()`, and when that is not a
regular file it reports `not-a-jar` and returns success rather than a false positive.

In a *packaged* FORTRESS build the application classes are defined from decrypted buffers,
so `CodeSource` may be null. That is not a hole in practice: the payload entry is an
**AES-GCM token**, so any edit to it fails authentication before the class is defined, which
is a stronger check than a digest. The two mechanisms are complementary, not redundant: the
archive indices protect the unpackaged shape (BALANCED/HARD and `-jar` deployments), and the
AEAD protects the packaged one.

The residual weakness is the combination: an attacker who unpacks a *packaged* artifact,
rewrites it and repackages it as an unpackaged JAR leaves the indices absent. The whole-JAR
digest and the canary still fire; the per-entry indices cannot, because the archive they
describe no longer exists.

### 8.6 A canary and a shape index prove consistency, not provenance

The canary tripwire compares the value a generated method returns with a constant the build
put in the same artifact. An attacker who edits both - the method body and the comparison
constant - removes that layer. The same is true of the structural shape index: it proves that
the artifact is the one the build produced, not that the build is trustworthy, and a
*semantically equivalent* recompilation with the same member set and code lengths would pass
it. Neither layer is a signature; they are cost.

What makes the canary worth its bytes is that the edit is not local: the comparison constant
lives in a different method from the canary body, and the archive byte/shape indices cover
both. `TamperLayerTest` deliberately *repairs* those indices after deleting the canary to
show that each layer stands on its own; in an unrepaired edit every layer fires.

The keyed index (`integrity.keyedIndex`, FORTRESS on) changes the last sentence for a
secret-bound build: the three plain indices are covered by an HMAC-SHA256 whose key is
derived from the deployment secret, so repairing them without the secret still fails. HARD
derives the key from the protection seed, which is a cost rather than a wall because the
seed is in the artifact. The canary itself remains a consistency check, not a signature.

### 8.7 The time-wasters spend size and speed

`TimeWasterPass` adds a two-iteration loop, a switch, several dead stores and a runtime
predicate to every eligible method. That is a real cost in a hot method, and it is not
covered by `controlFlow.maxSpeedOverheadPercent` (which the control-flow engine consults).
A build that measures a regression should lower `controlFlow.timeWasters` first: the shapes
are per-method and independent, so the flag can be turned off without losing any other layer.

### 8.8 External access indirection cannot move every edge

`AccessIndirectionPass` replaces a public external member access with a static wrapper in a
carrier class. Four shapes stay direct, because moving them would change the program:

- **constructors** (`new X()`) and `INVOKESPECIAL`: an uninitialised receiver cannot be passed
  to a static method;
- **caller-sensitive platform APIs**: `MethodHandles.lookup`, `System.load`,
  `Class.forName`, the `Module` mutators, reflective access checks and every stack-reading
  method whose answer depends on the immediate caller;
- **protected or nest-private members of a supertype/nestmate**: the carrier is neither a
  subclass nor a nestmate of the caller;
- **members referenced by a `MethodHandle`**, because the handle bypasses the wrapper.

Classes that read their own stack (and their direct callers) are skipped as a whole, because
one extra frame changes what the read observes. For an owner the build cannot load (a
third-party library absent from the tool's classpath) the access is trusted only after the
supertype/nest check; the carrier lives in the caller's package, so package-private access is
preserved. The pass therefore costs coverage on library-heavy programs, never correctness.
The wrapper body still names the original owner and member: the caller's constant pool is
clean, but a reader of the generated carrier sees the edge. Compressing or encrypting the
carriers is the payload packager's job, not this pass's.

