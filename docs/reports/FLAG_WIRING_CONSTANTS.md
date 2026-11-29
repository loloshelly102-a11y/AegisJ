# Flag wiring: constants / packager / virtualizer

This report covers the six config fields that were parsed but never read:

- `constants.keyFromEnvironment`
- `packager.archiveEncryption`
- `constants.nonzeroDerivedIv`
- `constants.runtimeAlgorithmStrings`
- `virtualizer.encryptedOperands`
- `virtualizer.statefulDecode`

All six now change build output or runtime behaviour. The proof harness is
`src/test/java/com/aegisj/ConfigFlagsTest.java` (plain Java, no JUnit).

## What each flag now does

| Flag | ON | OFF | Observable effect |
|---|---|---|---|
| `constants.keyFromEnvironment` | `CipherKit.bindEnvironment(seed)` mixes `System.getProperty("aegisj.key")` (fallback env var `AEGISJ_KEY`) into the crypto root | unbound seed | A JAR built with value `A` emits a different constant token and cannot be decrypted with value `B`; matching value decrypts exactly |
| `packager.archiveEncryption` | payloads are AES-GCM tokens (`nonce || ciphertext+tag`) | payloads are plain Base64URL class bytes (`CAFEBABE` after decode) | payload bytes in `aegisj-payload/**`; the unencrypted JAR still runs via `java -jar` |
| `constants.nonzeroDerivedIv` | 12-byte nonzero key/plaintext-derived GCM IV | 12 zero bytes | ciphertext bytes and IV bytes differ; both modes self-decrypt |
| `constants.runtimeAlgorithmStrings` | `algorithmName()` assembles `"AES/GCM/NoPadding"` with `StringBuilder` and uses a `"|algo-runtime"` key domain | folded literal and `"|algo-folded"` key domain | injected `CipherKit` bytecode and ciphertext bytes differ; both self-decrypt |
| `virtualizer.encryptedOperands` | `AegisVM.Builder` XOR-masks operands and pushes string tokens through `PUSH_STR` | plain literals via `PUSH_STR_PLAIN` | `program[3]` flag bit, emitted program bytes, and decode path differ; both produce the same result |
| `virtualizer.statefulDecode` | FVirtualizer emits synthetic `aegisjVmSeq(int)`; VM decode uses a per-key call ordinal (`STATE_SYNC`) | no probe, stateless opcode mask | ordinals 0/1/2 return 100/101/102 in order; an out-of-order call returns the VM poison and does not advance the ordinal |

Build-time and injected-runtime consistency is maintained by one call,
`CipherKit.configureBuildModes(envBinding, nonzeroDerivedIv, runtimeAlgorithmStrings,
archiveEncryption)`. `AegisJ.obfuscate` calls it on the build JVM and `IPackager` appends the
identical call to the injected `CipherKit.<clinit>` (idempotent, like the native-feature call).
`AegisClassLoader` reads the same switch for archive encryption and the same environment binding
for payload keys.

## Exact commands and output

### 1. Build

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
```

Final line:

```
[build] PASS -> C:\Users\SkibidiDario\Documents\Default Project\AegisJ\build\aegisj.jar (classes: C:\Users\SkibidiDario\Documents\Default Project\AegisJ\build\classes-21044)
```

(Other parallel agents rebuild the shared tree, so the per-process class directory name varies
between runs; `build\last-build-dir.txt` records the one used for each run.)

### 2. Compile and run the flag harness

Classpath used below: `build\test-classes`, the class directory recorded in
`build\last-build-dir.txt`, every `lib\*.jar`, and the cached ASM 9.7.1 jars.

```
javac --release 21 -encoding UTF-8 -cp <classpath> -d build\test-classes src\test\java\com\aegisj\ConfigFlagsTest.java
java -cp <classpath> com.aegisj.ConfigFlagsTest
```

Output (33 checks, 0 failures):

```
--- keyFromEnvironment ---
[PASS] keyFromEnvironment changes the emitted constant token
[PASS] matching environment decrypts the alpha JAR constant
[PASS] a different environment cannot decrypt the alpha JAR constant
[PASS] the beta JAR decrypts under the beta environment
[PASS] an unbound build stays functional without environment material

--- nonzeroDerivedIv ---
[PASS] nonzeroDerivedIv=false emits an all-zero GCM IV
[PASS] nonzeroDerivedIv=true emits a nonzero key-derived IV
[PASS] flipping nonzeroDerivedIv changes the ciphertext bytes
[PASS] zero-IV token still decrypts when the flag is off
[PASS] derived-IV token still decrypts in its own mode
[PASS] the IV is authenticated, not a decorative field

--- runtimeAlgorithmStrings ---
[PASS] flipping runtimeAlgorithmStrings changes injected CipherKit bytecode
[PASS] flipping runtimeAlgorithmStrings changes ciphertext bytes
[PASS] runtime assembly mode decrypts its own token
[PASS] folded literal mode decrypts its own token

--- archiveEncryption ---
[PASS] archiveEncryption=true writes an AES-GCM payload token
[PASS] archiveEncryption=false writes plain class bytes in the payload
[PASS] flipping archiveEncryption changes the payload bytes
[PASS] customClassLoader removes the cleartext class in both modes
[PASS] encrypted payload decrypts in the matching mode
[PASS] plain payload is read verbatim by the loader
[PASS] archiveEncryption=false JAR still runs via java -jar

--- encryptedOperands ---
[PASS] encrypted VM program carries the operand-encryption flag
[PASS] plain VM program clears the operand-encryption flag
[PASS] flipping encryptedOperands changes the emitted program bytes
[PASS] both operand modes execute with the same result
[PASS] plain string operands are literals, encrypted tokens still decrypt

--- statefulDecode ---
[PASS] statefulDecode=true emits the call-order VM probe method
[PASS] statefulDecode=false emits no probe and stays stateless
[PASS] in-order VM decode calls return 100/101/102
[PASS] out-of-order VM decode returns the poison value
[PASS] a rejected out-of-order call does not advance the ordinal
[PASS] stateless VM still runs the lifted method correctly

[flags] 33 checks, 0 failures
PASS
```

### 3. Full verification suite

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify.ps1
```

`verify.ps1` builds, compiles all tests and runs them in separate JVMs. All flag-related tests
and all other suites passed in this round, including (from the final run):

```
[PASS] anti-dump preserves try/catch label bindings
[PASS] anti-dump preserves interface handlers and legal fields
[safety-regression] 39 checks, 0 failures

com.aegisj.TestMain                        16 checks, 0 failures  PASS
com.aegisj.BytecodeVerificationRegressionTest 44 checks, 0 failures  PASS
com.aegisj.MbaEmitterTest                  19 checks, 0 failures  PASS
com.aegisj.DecoderSiteTest                 23 checks, 0 failures  PASS
com.aegisj.PolymorphicDecoderTest          14 checks, 0 failures  PASS
com.aegisj.NativeFlagParityTest            36 checks, 0 failures  PASS
com.aegisj.StatefulDecoderTest             95 checks, 0 failures  PASS
com.aegisj.module.StatefulDecoderPassSealJarTest 11 checks, 0 failures  PASS
com.aegisj.IntegrityEnforcementTest        41 checks, 0 failures  PASS
com.aegisj.BaitReachabilityTest            22 checks, 0 failures  PASS
com.aegisj.SemanticBaitTest                55 checks, 0 failures  PASS
com.aegisj.NewToolPatchTest               117 checks, 0 failures  PASS
```

One failure remains and is **outside the file ownership of this round**, so it is reported, not
modified:

```
detail: found=[double-written-field, lookupswitch]
[FAIL] at least 4 distinct opaque-predicate shapes in output bytecode
caused by: output JAR runtime execution -> java.lang.reflect.InvocationTargetException
[FAIL] output JAR runs: valid license accepted
[FAIL] output JAR runs: invalid license rejected
[FAIL] output JAR runs: reflective payload survives
[ai-test] 18 checks, 4 failures; predicate shapes = [double-written-field, lookupswitch]
FAIL
[verify] error: com.aegisj.AiHardeningTest exited with code 1
FAIL
```

`AiHardeningPass.java` (last modified before this round's edits) emits only two predicate shapes
and its injected bytecode makes the fixture license path throw; the owning agent for that pass
must resolve it. No flagged file in this round is involved in those checks.

Status: the flag-wiring sub-task is complete and proven by 33/33 checks; `scripts\build.ps1`
passes. `scripts\verify.ps1` is **BLOCKED** on `com.aegisj.AiHardeningTest`, which requires edits
to `module/AiHardeningPass.java` (not in this round's ownership).
