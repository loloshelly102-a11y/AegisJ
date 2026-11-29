package com.aegisj.core;

import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Complete configuration model for AegisJ (plan.md section 2.4).
 *
 * <p>This is a plain POJO with a deterministic default set tuned by {@link Profile}.
 * YAML is parsed defensively: unknown keys are ignored so forward-compatible config files
 * keep working. Every knob referenced by the implementation plan has a field here.</p>
 */
public final class Config {
    public Profile profile = Profile.HARD;
    /** Non-secret deterministic build identifier used for naming and reproducible transforms. */
    public long seed = 0x5DEECE66DL;
    /** Independent cryptographic root; initialized by AegisJ unless pinned by a caller. */
    public Long protectionSeed;
    public Path input;
    public Path output;
    public Path mappingFile = Path.of("mapping.txt");
    public Path canaryFile = Path.of("aegisj-canary.txt");
    public boolean emitMapping = true;
    public boolean verbose = true;
    /** Replace readable injected-runtime strings with seed-keyed tokens. */
    public boolean runtimeStringScrub = true;

    /** Entries that must never be renamed (reflection, serialization, framework boundaries). */
    public List<String> excludedClasses = new ArrayList<>();
    public List<String> excludedMembers = new ArrayList<>();
    private final Set<String> polymorphicMembers = new HashSet<>();
    public List<String> entryPoints = new ArrayList<>();

    public final Renamer renamer = new Renamer();
    public final Trimmer trimmer = new Trimmer();
    public final Constants constants = new Constants();
    public final Reflection reflection = new Reflection();
    public final ControlFlow controlFlow = new ControlFlow();
    public final Virtualizer virtualizer = new Virtualizer();
    public final Packing packing = new Packing();
    public final Ssa ssa = new Ssa();
    public final J2c j2c = new J2c();
    public final Integrity integrity = new Integrity();
    public final Bait bait = new Bait();
    public final Packager packager = new Packager();
    public final Verify verify = new Verify();
    public final Analysis analysis = new Analysis();
    public final NativeConfig nativeCfg = new NativeConfig();
    public final Protect protect = new Protect();
    public final DecompilerTraps decompilerTraps = new DecompilerTraps();
    public final Extraction extraction = new Extraction();
    public final KeyDispatch keyDispatch = new KeyDispatch();
    public final KeyedCff keyedCff = new KeyedCff();
    public final Indirection indirection = new Indirection();
    /**
     * Per-package protection profiles (P72).
     *
     * <p>A policy layer over the global switches above: a package may opt out of (or in to)
     * an individual protection without disabling it for the whole program. Resolved by
     * longest-prefix match, so the most specific entry wins and an entry that does not name
     * a facet inherits the global value.</p>
     */
    public final ProtectionProfiles protection = new ProtectionProfiles();
    public final Budgets budgets = new Budgets();

    public enum AnalysisBackend { LEGACY, SOOT }

    public static final class Analysis {
        public AnalysisBackend backend = AnalysisBackend.SOOT;
        public boolean resolveReflection = true;
        public boolean taintStrings = true;
    }

    public static final class NativeConfig {
        public boolean enabled = true;
        public String libraryName = "aegisj";
        public String libraryDir = "native";
        public boolean requireForFortress = true;
    }

    public static final class Renamer {
        public boolean enabled = true;
        public boolean overloads = true;
        public boolean homoglyphs = true;
        public boolean dictionary = false;
        public boolean flattenPackages = false;
        public boolean stripDebug = true;
        public boolean scrambleLineNumbers = true;
        /**
         * Shuffle the field and method lists of every application class.
         *
         * <p>The declaration order of a renamed class is still a fingerprint of the original
         * source, and it is the first thing a diff between the protected class and the
         * original reveals. Reordering removes it.</p>
         */
        public boolean reorderMembers = false;
        /**
         * Rebuild the {@code InnerClasses} attribute without the nested classes' simple
         * names and without the enclosing-class link, so reflection no longer reports them.
         */
        public boolean stripInnerNames = false;
        /**
         * Remove the generic {@code Signature} attributes (class, field, method).
         *
         * <p>The JVM ignores them; generic reflection does not. Removing them hides the
         * original generic types.</p>
         */
        public boolean stripGenericSignatures = false;
        /**
         * Remove non-JVM metadata that survives {@code stripDebug}: generic signatures,
         * Kotlin {@code @Metadata}, Scala signature annotations and parameter names. This is
         * a real behaviour trade-off (generic reflection and Kotlin reflection stop seeing
         * the original shape), so it is off by default and pinned on for FORTRESS.
         */
        public boolean scrubMetadata = false;
        /**
         * Attach an unknown, ignorable class-level attribute to every application class
         * (nullfuscator {@code FileCrasherTransformer}).
         *
         * <p>The JVMS requires a JVM to silently ignore attributes it does not recognise, so
         * the artifact stays loadable, while tools that parse the class file with a strict
         * attribute whitelist (several decompilers, older ASM builds and naive re-writers)
         * abort or drop the class. The payload is pseudo-random bytes derived from the build
         * seed, so it also acts as a per-build watermark.</p>
         */
        public boolean junkAttributes = false;
        /** Payload size in bytes of each junk attribute; clamped to 0..1024. */
        public int junkAttributeBytes = 96;
        /**
         * Never rename a field that carries a JSON/XML serialisation annotation
         * (nullfuscator {@code GsonSchemaTransformer}, extended to Jackson and JAXB).
         *
         * <p>Gson's {@code @SerializedName}, Jackson's {@code @JsonProperty} and JAXB's
         * {@code @XmlElement} pin the wire name of a field, but a schema that relies on the
         * <em>default</em> naming policy reads the Java field name itself. Renaming such a
         * field silently changes the serialised document. The freeze covers the explicit
         * annotations and the Gson/Jackson mapping annotations that mark a class as a
         * serialisation schema.</p>
         */
        public boolean freezeSerializationSchema = true;
        public boolean stackTraceTranslator = true;
        /** Embedding the full mapping inside the protected JAR is opt-in (it is a de-obfuscation table). */
        public boolean embedStackTraceMapping = false;
    }

    public static final class Trimmer {
        public boolean enabled = true;
        public boolean keepDecoys = true;
        /** Reflective invalid method planted to poison unused-method deletion (plan 3.3 CGF). */
        public boolean poisonUnusedDeletion = false;
    }

    public enum ConstantTier { FAST, STRONG, MAXIMUM }

    public static final class Constants {
        public boolean enabled = true;
        public ConstantTier tier = ConstantTier.STRONG;
        public boolean encryptStrings = true;
        public boolean encryptInts = true;
        public boolean encryptLongs = true;
        /**
         * Encrypt {@code float} and {@code double} literals by encrypting their raw bit
         * patterns and rebuilding them with {@code Float.intBitsToFloat} /
         * {@code Double.longBitsToDouble}. Raw bits preserve NaN payloads and signed zero.
         */
        public boolean encryptFloats = true;
        public boolean encryptDoubles = true;
        /**
         * Replace {@code ldc SomeClass.class} with a decrypted name and a runtime lookup.
         * Only object and array class literals are moved; method types and method handles
         * carry linker semantics that a name lookup cannot reproduce.
         */
        public boolean encryptClassLiterals = false;
        public boolean callerCheck = true;
        /**
         * Bind encryption keys to build-time environment material. When true, the effective
         * crypto root is {@code CipherKit.bindEnvironment(protectionSeed)} on both sides, so a
         * JAR built with a different {@code aegisj.key} / {@code AEGISJ_KEY} value cannot
         * decrypt its constants. See docs/reports/FLAG_WIRING_CONSTANTS.md.
         */
        public boolean keyFromEnvironment = false;
        public boolean integerLongMbaBlending = true;
        /** Adversarial patches (plan 3.2/3.4). */
        public boolean decoyConstants = true;
        public boolean writeFieldsTwice = true;
        /** true: assemble "AES/GCM/NoPadding" at runtime; false: emit the folded literal. */
        public boolean runtimeAlgorithmStrings = true;
        /** true: nonzero key/plaintext-derived GCM IV; false: a zero IV (different ciphertext). */
        public boolean nonzeroDerivedIv = true;
        public boolean callerDerivedKey = true;
        public boolean constantDynamic = false;
        public boolean encryptedStatics = true;
        /**
         * P71: move the {@code ConstantValue} of every eligible field into {@code <clinit>}
         * (static) or the constructor (instance), encrypted with the same cipher as the
         * {@code LDC} constants.
         *
         * <p>A {@code static final String FOO = "…"} that survives as a {@code ConstantValue}
         * is a one-line read of the class file, no matter what the constant encryptor did to
         * the rest of the body. This switch guarantees that no such value remains.</p>
         */
        public boolean stripFieldValues = true;
        /**
         * The kinds of {@code ConstantValue} that are moved, lower case: {@code string},
         * {@code int}, {@code long}. Unknown entries are ignored.
         */
        public List<String> stripFieldValuesKinds =
                new ArrayList<>(List.of("string", "int", "long"));
        public List<String> decryptorNames = new ArrayList<>();
        /** Stateful/order-dependent decoders (plan 3.4 gap #2). */
        public boolean statefulDecoders = true;
        /** Mix a native-root value into key derivation when the native library loads. */
        public boolean chachaNativeRoot = true;
        /** Anti-AI: per-call-site polymorphic decryptors and decoy plaintexts. */
        public boolean polymorphicDecryptors = true;
        /**
         * Enable strict caller checks in the injected runtime. The non-secret {@code BUILD_SEED}
         * remains available for compatibility and diagnostics; the independent protection seed is
         * always assembled from fragments in emitted bytecode.
         */
        public boolean hideBuildSeed = true;
    }

    public static final class Reflection {
        public boolean enabled = true;
        public boolean hideAccess = true;
        public boolean methodHandles = true;
        public boolean invokedynamic = true;
        public boolean callerCheckStackWalker = true;
        /** Adversarial patches (plan 3.2). */
        public boolean twoHopIndy = true;
        public boolean dummyBsmArgs = true;
        public int bsmArity = 5;
        public boolean customBsmDescriptor = true;
        public boolean specialCallerMismatch = true;
    }

    public static final class ControlFlow {
        public boolean enabled = true;
        public boolean opaquePredicates = true;
        public boolean bogusFlow = true;
        public boolean flattening = true;
        public boolean mba = true;
        public boolean exceptionObfuscation = false;
        public boolean verifierHostile = false;
        /** Adversarial patches (plan 3.1/3.3/3.4). */
        public boolean ifAcmpeqPredicates = true;
        public boolean branchFlattening = true;
        public boolean mutableCallSiteMorphing = false;
        public boolean jsrRetDivergence = false;
        /** Emit real ZKM-shaped fixtures (63-case indy switch, DES, state graph). */
        public boolean emitZkmShapes = false;
        /** E3: route all generated helper calls through invokedynamic. */
        public boolean e3AllIndy = false;
        /** E4: MutableCallSite/SwitchPoint target morphing. */
        public boolean e4CallSiteMorphing = false;
        /** E5: arithmetic-circuit state for opaque predicates. */
        public boolean e5ArithmeticCircuit = false;
        /** Anti-AI: diversify opaque-predicate shapes and identifier styles. */
        public boolean antiLlmPatterns = true;
        /** Inject anti-dump startup guards: detect instrumentation agents and poison results. */
        public boolean antiDump = true;
        /** Uncommon, JVM-legal decoys: SMAP, CP noise, exotic CONDy, exception-table noise. */
        public boolean uncommonObfuscation = true;
        /**
         * C2: constructs that target decompiler heuristics rather than the JVM.
         *
         * <p>Environment-derived opaque predicates, pseudo-foldable arithmetic, a switch with
         * duplicate case labels, dead stores, split constants, an injected loop, a bogus
         * local-variable table with an SMAP, generic-signature noise, a two-hop bootstrap and
         * a reflective decoy chain. Every sequence is stack neutral and only writes fresh
         * local slots, so it cannot change the program's behaviour.</p>
         */
        public boolean timeWasters = true;
        /**
         * Emit the injected two-iteration loop even in methods that already contain a
         * backward branch. Off by default: the construct is the only time-waster whose cost
         * is paid on every call of a hot method, and the other thirteen constructs still
         * run. Turn it on for maximum decompiler noise at a measurable hot-path cost.
         */
        public boolean timeWasterLoopOnLoopedMethods = false;
        public int maxSpeedOverheadPercent = 10;
    }

    public static final class J2c {
        /**
         * Opt-in native translation. Selected static int methods are replaced by JNI calls
         * backed by a Zig-compiled library embedded in the JAR. Unsupported methods fail the
         * build instead of being silently left behind.
         */
        public boolean enabled = false;
        /** Entries are {@code owner#method} or {@code owner.method}. */
        public java.util.List<String> methods = new java.util.ArrayList<>();
    }

    public static final class Ssa {        /**
         * Opt-in: split a local slot that carries more than one verifier type into one slot
         * per type, so {@code KeyedCffPass} can flatten methods it otherwise declines.
         */
        public boolean enabled = false;
    }

    public static final class Packing {        /**
         * Opt-in, ABI-breaking parameter packing: selected private static methods take one
         * {@code Object[]} instead of their declared parameters. Never on by default.
         */
        public boolean enabled = false;
        public int maxParameters = 16;
        public boolean includePrivateInstance = false;
        /** Skip reflection-visible names, varargs and framework packages. */
        public boolean safe = true;
        public java.util.List<String> excludePackages = new java.util.ArrayList<>(
                java.util.List.of("java", "javax", "jdk", "sun", "com/sun",
                        "org/springframework", "kotlin", "scala", "groovy",
                        "android", "androidx"));
    }

    public static final class Virtualizer {
        public boolean enabled = false;        public List<String> methods = new ArrayList<>();
        public boolean randomizedIsaPerBuild = true;
        /** true: VM operands are XOR-masked; false: plain literals in the emitted program. */
        public boolean encryptedOperands = true;
        public boolean superinstructions = true;
        public boolean nativeInterpreter = false;
        public boolean hiddenClassPayload = false;
        /** true: emit a call-order-dependent VM decode probe; false: stateless decode only. */
        public boolean statefulDecode = true;
    }

    public enum ResponsePolicy { SILENT_WRONG, CORRUPT_STATE, DELAYED, CRASH }

    public static final class Integrity {
        public boolean enabled = true;
        public boolean perClassChecksums = true;
        public boolean jarSignatureChecks = true;
        public boolean jarSealing = false;
        public boolean agentDebugDetection = true;
        public boolean rawByteChecksums = true;
        public boolean multiHashRegistry = true;
        public boolean watchdogSampling = true;
        public boolean nullCallerGuard = true;
        public ResponsePolicy responsePolicy = ResponsePolicy.SILENT_WRONG;
        // --- round 5: six further tamper layers --------------------------------
        /**
         * Write an alternative byte digest for every archive entry into the final JAR, under a
         * different domain and salt from the per-class self-hash.
         */
        public boolean byteLayerIndex = true;
        /**
         * Write a structural shape index (member signatures, real code lengths,
         * exception-table and StackMapTable counts) and compare shapes, not bytes.
         */
        public boolean shapeIndex = true;
        /** Digest the normalised manifest and text resources, so re-zipping is invisible. */
        public boolean resourceIndex = true;
        /**
         * Write an HMAC-SHA256 over the three archive indices, keyed from the deployment
         * secret (FORTRESS) or the protection seed (HARD). Repairing a class and recomputing
         * the plain SHA indices is no longer enough: the MAC needs the key.
         */
        public boolean keyedIndex = false;
        /** The string decoder hashes its own class entry once per JVM before decoding. */
        public boolean decoderSelfCheck = true;
        /** Reject a payload whose class name is also resolvable by the parent loader. */
        public boolean loaderAttestation = true;
        /** A generated method whose value the startup block compares with the build constant. */
        public boolean canaryTripwire = true;
        /**
         * Collapse every protector-side startup failure into one message and one exit code.
         * Turn off to keep the detailed stage message for diagnosis; the packaged artifact
         * carries the decision in its manifest, so an in-process unit call is unaffected.
         */
        public boolean neutralFailure = true;
        /** Sample the deep attestation on an execution counter and require progress. */
        public boolean counterEscalation = true;
        /** Ticks the program must accumulate before the progress check passes. */
        public int counterEscalationAfter = 1;
    }

    public static final class Bait {
        public boolean enabled = true;
        public boolean decoyClasses = true;
        public boolean honeypots = true;
        public boolean fakeDecryptors = true;
        public boolean beacon = false;
        public boolean canary = true;
        public boolean fakeChangelog = true;
        public boolean serviceDecoys = true;
        public boolean poisonedFallback = true;
        public int lureCount = 100;
        /** Anti-AI: misleading annotations, decoy story and trap strings for LLM summarizers. */
        public boolean semanticBait = true;
        /**
         * H2: make the decoy surface part of the call graph.
         *
         * <p>Every application class gets one unreachable-but-structural block in its
         * {@code <clinit>} that references decoys, a reflective lookup, a service loader and
         * an {@code invokedynamic} site, and a handful of decoy classes share the simple name
         * of a real class ("mirror world"). Round 2 and round 3 discarded the decoy island in
         * one step because nothing referenced it; a referenced decoy has to be analysed.</p>
         */
        public boolean decoyCallGraph = true;
        /** Number of decoy classes that carry the ring/graph edges (clamped to 0..192). */
        public int decoyCallGraphClasses = 40;
        /** Number of real classes that receive a same-simple-name mirror (clamped to 0..24). */
        public int mirrorClasses = 4;
    }

    public static final class Packager {
        public boolean enabled = false;
        /** false: payloads are stored as plain Base64 class bytes instead of AES-GCM tokens. */
        public boolean archiveEncryption = true;
        public String cipher = "AES/GCM/NoPadding";
        public boolean customClassLoader = true;
        public boolean hiddenClass = false;
        public boolean nativeBootstrap = false;
        public boolean multiReleaseHardening = true;
        /**
         * Strip every self-describing name from the protected artifact (manifest
         * {@code AegisJ-*} attributes, {@code aegisj-*} resources and the fixed
         * {@code com/aegisj/rt/**} runtime package). Names become deterministic functions of
         * the build seed. Default on so a protected JAR never advertises its own structure.
         */
        public boolean hideStructure = true;
        /**
         * Bind the encrypted payload to a deployment secret that is NOT part of the artifact.
         *
         * <p>When enabled, every key derivation mixes in material read from the
         * {@code aegisj.key} system property or the {@code AEGISJ_KEY} environment variable
         * (system property wins): the archive key, the constant cipher, the invokedynamic
         * selector cipher, the stateful decoder chain, the polymorphic site MAC, the string
         * fragment codec and the boot record. Without that material none of them can be
         * computed, so the artifact stops being self-contained.</p>
         *
         * <p>This is the only setting that makes the artifact unreadable by a purely static
         * analysis, because it is the only key input that is not stored in the artifact. It
         * requires the secret to be present both at obfuscation time (the packager has to
         * encrypt) and at run time (the loader has to decrypt); a build without it fails
         * closed before any work is done.</p>
         *
         * <p>Default off so existing builds stay reproducible and self-contained; the
         * FORTRESS profile turns it on.</p>
         */
        public boolean payloadSecret = false;
        /**
         * Remove source-code resources from the protected artifact.
         *
         * <p>An input JAR may ship its own sources next to the classes (a plain
         * {@code src/<package>/<Class>.java} tree is a common accident of an IDE "export
         * JAR"). Those files are not needed at run time, and shipping them defeats every
         * other protection in this project: the protected JAR would contain the complete,
         * readable program while the class files hide it.</p>
         *
         * <p>The strip removes resources whose extension is a JVM source language
         * ({@code .java}, {@code .kt}, {@code .kts}, {@code .scala}, {@code .groovy},
         * {@code .gvy}, {@code .gradle}). Default on; a build that legitimately ships a
         * source file as data can turn it off.</p>
         */
        public boolean stripSourceResources = true;
    }

    /**
     * Annotation-driven protection scope.
     *
     * <p>Lets a build select what is protected by marking the source instead of listing
     * classes and members in the YAML file. Both names are fully qualified annotation names
     * (for example {@code com.example.Protect}).</p>
     */
    public static final class Protect {
        /**
         * When set, only classes and methods carrying this annotation are protected; every
         * other class and method is excluded. The annotation on a class protects all of its
         * methods. An annotation on the class wins over {@link #excludeAnnotation}.
         */
        public String includeAnnotation = null;
        /**
         * When set, every class and method carrying this annotation is excluded from
         * protection. An annotation on a class excludes the whole class.
         */
        public String excludeAnnotation = null;
    }

    /**
     * Decompiler-hostile bytecode shapes ported from JavaShroud and nullfuscator.
     *
     * <p>Every transform in this section is <em>semantics preserving</em>: each inserted
     * sequence is stack neutral, uses only freshly allocated local slots or values that are
     * provably initialised, and either computes the identity function or a no-op. The JVM
     * therefore runs the original program, while a decompiler has to reconstruct control flow
     * and types through constructs it cannot resolve.</p>
     *
     * <p>The section is off by default because these shapes trade bytecode size and a small
     * amount of runtime work for decompiler resistance; FORTRESS turns it on.</p>
     */
    public static final class DecompilerTraps {
        /** Master switch for {@code DecompilerTrapPass}. */
        public boolean enabled = false;
        /** JavaShroud {@code GhostLocalTransforms}: indy identity round-trip on int locals. */
        public boolean ghostLocals = true;
        /** JavaShroud {@code StackMapTypePoisonTransforms}: force frames to merge to Object. */
        public boolean stackMapPoison = true;
        /** JavaShroud {@code CheckcastNarrowingTransforms}: indy identity + CHECKCAST on live refs. */
        public boolean checkcastNarrowing = true;
        /** JavaShroud {@code ComparisonManglingTransforms}: LCMP/FCMPx/DCMPx become helper calls. */
        public boolean comparisonMangling = true;
        /**
         * JavaShroud {@code FinallyDepthBombTransforms}: N nested catch-all layers whose
         * handlers contain an invokedynamic no-op. 0 disables; values are clamped to 2..4.
         */
        public int finallyDepth = 0;
        /** JavaShroud {@code WideInstructionTransforms}: net-zero IINC pairs (wide encoded). */
        public boolean wideInstructions = false;
        /** JavaShroud {@code MethodDescriptorPaddingTransforms}: pad private static descriptors. */
        public boolean descriptorPadding = false;
        /** nullfuscator {@code AntiDecompilerTransformer}: 0 off, 1..3 increasing poison. */
        public int antiDecompilerLevel = 0;
        /** nullfuscator {@code AntiDeobfuscatorTransformer}: 0 off, 1..3 increasing poison. */
        public int antiDeobfuscatorLevel = 0;
        /**
         * skidfuscator {@code InstanceOfHashTransformer} and
         * {@code StringEqualsHashTransformer}: replace INSTANCEOF and {@code String.equals}
         * with helper calls. The helper keeps the exact result; the hash is only a fast
         * path, never the answer.
         */
        public boolean hashOperators = false;
        /**
         * JavaShroud {@code StringArrayPoolTransforms}: collect the string constants of a
         * class into one private array, so the constant pool no longer names them one by
         * one.
         */
        public boolean stringPool = false;
        /**
         * skidfuscator {@code AhegaoTransformer}: add a per-class array of decorative
         * decoy strings. Pure noise for a static reader.
         */
        public boolean ahegao = false;
        /**
         * skidfuscator {@code SwitchSeedLoaderRenderer}: produce the opaque seed of a
         * predicate with a switch instead of a field read, so the predicate cannot be
         * folded by a reader that only understands constants and field loads.
         */
        public boolean switchSeeds = true;
        /** Mark every member this pass generates {@code ACC_SYNTHETIC} (always recommended). */
        public boolean syntheticFlags = true;
        /** Upper bound of trap sites per method, so a huge method cannot explode. */
        public int maxSitesPerMethod = 4;
    }

    /**
     * Whole-method extraction and cross-class operator dispersion
     * (nullfuscator {@code MethodExtractionTransformer} and
     * {@code CrossClassDispersionTransformer}).
     *
     * <p>Extraction moves the <em>body</em> of an eligible method into a synthetic carrier
     * class and rewrites every reference to it, so the original class no longer contains the
     * logic at all. Dispersion additionally lifts individual arithmetic instructions into
     * cross-class static helpers, so no single class holds a coherent computation.</p>
     */
    public static final class Extraction {
        public boolean enabled = false;
        /** Percentage of eligible methods that are moved (0..100). */
        public int percent = 100;
        /** Hard cap on moved methods per build. */
        public int maxMethods = 128;
        /** Number of synthetic carrier classes (clamped to 3..48). */
        public int carriers = 16;
        /** Methods shorter than this are not worth moving. */
        public int minInstructions = 8;
        /** Percentage of eligible arithmetic instructions dispersed (0 disables). */
        public int dispersionPercent = 0;
        /** Hard cap on dispersed instructions per build. */
        public int maxDispersionOperations = 8192;
        /** Hard cap on dispersed instructions per class. */
        public int maxDispersionPerClass = 600;
    }

    /**
     * Key dispatch (P59, ported from the neko-obfuscator design).
     *
     * <p>Every eligible method receives one extra hidden {@code long} parameter. Each call
     * site pushes the site's live key, and the callee refuses to run when the key is zero.
     * The effect is cumulative: every decompiled call carries an unexplained 64-bit
     * argument, and a recompiled copy of the caller has to reproduce the key to keep the
     * callee from failing.</p>
     *
     * <p>Only methods that cannot be called from outside the JAR are eligible: private
     * methods, and static methods that are neither public nor protected. A constructor, a
     * class initialiser, {@code main}, a lambda target, an interface method, a bridge, a
     * synthetic member, a reflectively resolved method and a method referenced by a
     * {@code MethodHandle} are never touched - changing their descriptor would break a
     * contract that lives outside the method.</p>
     */
    public static final class KeyDispatch {
        public boolean enabled = false;
        /** Hard cap on rewritten call sites per build. */
        public int maxSites = 20_000;
        /** Hard cap on methods whose descriptor is rewritten per build. */
        public int maxMethods = 4_000;
    }

    /**
     * Keyed control-flow flattening (P60).
     *
     * <p>Eligible method bodies are rebuilt as a dispatcher loop over randomly-derived
     * block tokens. The flattener declines a method whose verifier shape it cannot preserve
     * (a non-empty operand stack at a block boundary, a local slot with two types, an
     * exception handler, {@code jsr}/{@code ret}), so enabling the pass never makes an
     * artifact unloadable.</p>
     */
    public static final class KeyedCff {
        public boolean enabled = false;
        /** Hard cap on flattened methods per build. */
        public int maxMethods = 2_000;
    }

    /**
     * P70 — external access indirection.
     *
     * <p>Every access to a <em>public</em> member of a class outside the archive is replaced
     * by a call to a generated static wrapper in a carrier class. The caller's constant pool
     * then no longer names the external owner or member, the decompiled call graph gains a
     * layer of thin generated nodes, and the wrapper can later be extended by
     * {@code KeyDispatchPass} (which sees it as an ordinary package-private static method).</p>
     *
     * <p>Only members that can be proven accessible from the carrier are rewritten: a
     * loadable (JDK/platform) owner has to declare the member {@code public}; an unloadable
     * owner is accepted unless it is a supertype or nestmate of the caller, because the
     * carrier lives in the caller's package and the original access was already legal.</p>
     */
    public static final class Indirection {
        public boolean enabled = false;
        /** Hard cap on rewritten access sites per build. */
        public int maxSites = 60_000;
        /** Number of carrier classes per package (clamped to 1..64). */
        public int carriers = 4;
        public boolean includeFields = true;
        public boolean includeMethods = true;
    }

    /**
     * P72 — per-package protection profiles.
     *
     * <pre>{@code
     * protection:
     *   profiles:
     *     com.example.api:
     *       rename: false
     *       constants: false
     *     com.example.api.dto:
     *       integrity: false
     * }</pre>
     *
     * <p>Keys are package prefixes (source or internal form; a trailing {@code .*} is
     * accepted). Facet names are the lower-case identifiers used by
     * {@link ProtectionPolicy.Facet}. The map keeps a deterministic insertion order.</p>
     */
    public static final class ProtectionProfiles {
        public final Map<String, Map<String, Boolean>> profiles = new LinkedHashMap<>();
    }

    /**
     * Build-time growth budgets (nullfuscator {@code BudgetPolicy} / {@code Limits}).
     *
     * <p>A negative percentage disables the corresponding check. Absolute limits use 0 for
     * "unlimited". When {@link #failOnExceeded} is set the build aborts instead of silently
     * shipping an artifact whose size or complexity left the intended envelope.</p>
     */
    public static final class Budgets {
        public int maxJarGrowthPercent = -1;
        public int maxClassGrowthPercent = -1;
        public int maxMethodGrowthPercent = -1;
        public int maxInstructionGrowthPercent = -1;
        /** Absolute allowance added before the percentage is applied (class/method counts). */
        public int classGrowthAllowance = 0;
        public int methodGrowthAllowance = 0;
        public int instructionGrowthAllowance = 0;
        /** Reject any method whose instruction list exceeds this size (0 = unlimited). */
        public int maxMethodInstructions = 0;
        /** Reject any class declaring more than this many methods (0 = unlimited). */
        public int maxClassMethods = 0;
        /**
         * Classes that must have been changed by the build. An entry matches a class when
         * it equals the internal class name or is a package prefix of it.
         */
        public java.util.List<String> coverageRequired = new java.util.ArrayList<>();
        /** Minimum percentage of the required classes that must have been changed. */
        public int minCoveragePercent = 0;
        public boolean failOnExceeded = true;
    }

    public static final class Verify {
        public boolean enabled = true;
        public int decompilerResistanceThreshold = 90;
        public boolean runExternalTools = false;
        public boolean simulateTamper = true;
        public List<String> regressionCommands = new ArrayList<>();
        /** CI mode turns on the bundled adversary harness and fail-closed decompiler gate. */
        public boolean ciMode = false;
        public boolean failOnReadableDecompilation = true;
        public String adversaryDir = "tools/adversary";
    }

    /** Apply profile-driven tuning on top of whatever the user configured. */
    public Config applyProfile() {
        switch (profile) {
            case BALANCED -> {
                constants.tier = ConstantTier.FAST;
                constants.callerCheck = false;
                // P71 costs one decoder call per constant field at class initialization;
                // BALANCED keeps the plain ConstantValue.
                constants.stripFieldValues = false;
                reflection.twoHopIndy = false;
                controlFlow.exceptionObfuscation = false;
                controlFlow.branchFlattening = false;
                bait.lureCount = 20;
                integrity.responsePolicy = ResponsePolicy.CORRUPT_STATE;
                virtualizer.enabled = false;
                packager.enabled = false;
            }
            case HARD -> {
                constants.tier = ConstantTier.STRONG;
                constants.stripFieldValues = true;
                constants.encryptClassLiterals = true;
                bait.lureCount = 100;
                virtualizer.enabled = false;
                packager.enabled = false;
            }
            case FORTRESS -> {
                constants.tier = ConstantTier.MAXIMUM;
                constants.encryptClassLiterals = true;
                constants.keyFromEnvironment = true;
                reflection.twoHopIndy = true;
                controlFlow.exceptionObfuscation = true;
                controlFlow.verifierHostile = true;
                controlFlow.mutableCallSiteMorphing = true;
                controlFlow.e3AllIndy = true;
                controlFlow.e4CallSiteMorphing = true;
                controlFlow.e5ArithmeticCircuit = true;
                controlFlow.emitZkmShapes = true;
                virtualizer.enabled = true;
                packager.enabled = true;
                // FORTRESS binds the artifact to an out-of-band deployment secret. Without
                // it the protection seed lives in the artifact and every key derivation is
                // reproducible from it, which is exactly how a purely static analysis
                // recovers the whole program. The build fails closed when the secret is
                // missing, so a FORTRESS artifact is never accidentally self-contained.
                packager.payloadSecret = true;
                renamer.reorderMembers = true;
                renamer.junkAttributes = true;
                renamer.scrubMetadata = true;
                integrity.keyedIndex = true;
                ssa.enabled = true;
                packing.enabled = true;
                // J2C is native and non-portable: FORTRESS uses it only when the operator
                // selected at least one method. An empty list keeps the artifact portable.
                j2c.enabled = !j2c.methods.isEmpty();
                // P11: every application package moves to a seed-derived neutral package
                // (x<base36>/), one to one with the original. Package flattening is the
                // older, weaker mechanism: it collapses the whole program into the default
                // package, which changes the package-private access semantics of the
                // original program and would undo the neutral-package hardening. The
                // profile therefore pins it off, so the YAML file and the built-in
                // profile cannot disagree about it.
                renamer.flattenPackages = false;
                decompilerTraps.enabled = true;
                decompilerTraps.finallyDepth = 2;
                decompilerTraps.wideInstructions = true;
                decompilerTraps.descriptorPadding = true;
                decompilerTraps.antiDecompilerLevel = 2;
                decompilerTraps.antiDeobfuscatorLevel = 2;
                decompilerTraps.hashOperators = true;
                decompilerTraps.stringPool = true;
                decompilerTraps.ahegao = true;
                extraction.enabled = true;
                extraction.dispersionPercent = 25;
                bait.lureCount = 3000;
                // H2: a referenced decoy surface and a mirror world are FORTRESS-scale work;
                // the default build keeps a smaller (still referenced) graph.
                bait.decoyCallGraphClasses = 96;
                bait.mirrorClasses = 8;
                integrity.responsePolicy = ResponsePolicy.SILENT_WRONG;
                // P59/P60: the two signature-level protections are part of FORTRESS. Both
                // decline any shape they cannot prove safe (see docs/LIMITATIONS.md 8.2), so
                // enabling them can only cost coverage, never correctness.
                keyDispatch.enabled = true;
                keyedCff.enabled = true;
                // P70/P71: external-call indirection and field-constant stripping are
                // FORTRESS-grade work. Both decline any shape they cannot prove safe, so
                // enabling them only costs coverage, never correctness.
                indirection.enabled = true;
                constants.stripFieldValues = true;
            }
        }
        return this;
    }

    /** Cryptographic root for passes, with a legacy fallback for direct-pass callers. */
    public long cryptographicSeed() {
        return protectionSeed != null ? protectionSeed.longValue() : seed;
    }

    /** True when a named class is excluded from aggressive transformation. */
    public boolean isClassExcluded(String internalName) {
        for (String e : excludedClasses) {
            if (internalName.equals(e) || internalName.startsWith(e)) return true;
        }
        return false;
    }

    public void excludePolymorphicMember(String owner, String name) {
        polymorphicMembers.add(owner + "." + name);
    }

    public boolean isExplicitlyExcludedMember(String owner, String name) {
        if (isClassExcluded(owner)) return true;
        String member = owner + "." + name;
        for (String e : excludedMembers) {
            if (member.equals(e) || name.equals(e)) return true;
        }
        return false;
    }

    public boolean isMemberExcluded(String owner, String name) {
        return isExplicitlyExcludedMember(owner, name)
                || polymorphicMembers.contains(owner + "." + name);
    }

    // ---------------------------------------------------------------------
    // YAML loading
    // ---------------------------------------------------------------------

    public static Config load(Path path) throws AegisException {
        Config c = new Config();
        if (path == null) return c.applyProfile();
        try (InputStream in = Files.newInputStream(path)) {
            Object root = new Yaml().load(in);
            if (root instanceof Map<?, ?> map) {
                c.apply(map);
            }
        } catch (IOException e) {
            throw new AegisException("Cannot read config: " + path, e);
        }
        return c.applyProfile();
    }

    @SuppressWarnings("unchecked")
    private void apply(Map<?, ?> root) {
        str(root, "profile").ifPresent(v -> profile = Profile.parse(v));
        num(root, "seed").ifPresent(v -> seed = v.longValue());
        num(root, "protectionSeed").ifPresent(v -> protectionSeed = v.longValue());
        str(root, "input").ifPresent(v -> input = Path.of(v));
        str(root, "output").ifPresent(v -> output = Path.of(v));
        str(root, "mappingFile").ifPresent(v -> mappingFile = Path.of(v));
        str(root, "canaryFile").ifPresent(v -> canaryFile = Path.of(v));
        bool(root, "emitMapping").ifPresent(v -> emitMapping = v);
        bool(root, "verbose").ifPresent(v -> verbose = v);
        bool(root, "runtimeStringScrub").ifPresent(v -> runtimeStringScrub = v);
        list(root, "excludedClasses").ifPresent(v -> excludedClasses.addAll(v));
        list(root, "excludedMembers").ifPresent(v -> excludedMembers.addAll(v));
        list(root, "entryPoints").ifPresent(v -> entryPoints.addAll(v));

        section(root, "analysis", m -> {
            str(m, "backend").ifPresent(v -> analysis.backend = AnalysisBackend.valueOf(v.toUpperCase()));
            bool(m, "resolveReflection").ifPresent(v -> analysis.resolveReflection = v);
            bool(m, "taintStrings").ifPresent(v -> analysis.taintStrings = v);
        });
        section(root, "native", m -> {
            bool(m, "enabled").ifPresent(v -> nativeCfg.enabled = v);
            str(m, "libraryName").ifPresent(v -> nativeCfg.libraryName = v);
            str(m, "libraryDir").ifPresent(v -> nativeCfg.libraryDir = v);
            bool(m, "requireForFortress").ifPresent(v -> nativeCfg.requireForFortress = v);
        });
        section(root, "protect", m -> {
            str(m, "includeAnnotation").ifPresent(v -> protect.includeAnnotation = v);
            str(m, "excludeAnnotation").ifPresent(v -> protect.excludeAnnotation = v);
        });
        section(root, "constants", m -> {
            bool(m, "statefulDecoders").ifPresent(v -> constants.statefulDecoders = v);
            bool(m, "chachaNativeRoot").ifPresent(v -> constants.chachaNativeRoot = v);
            bool(m, "polymorphicDecryptors").ifPresent(v -> constants.polymorphicDecryptors = v);
        });
        section(root, "controlFlow", m -> {
            bool(m, "emitZkmShapes").ifPresent(v -> controlFlow.emitZkmShapes = v);
            bool(m, "e3AllIndy").ifPresent(v -> controlFlow.e3AllIndy = v);
            bool(m, "e4CallSiteMorphing").ifPresent(v -> controlFlow.e4CallSiteMorphing = v);
            bool(m, "e5ArithmeticCircuit").ifPresent(v -> controlFlow.e5ArithmeticCircuit = v);
            bool(m, "antiLlmPatterns").ifPresent(v -> controlFlow.antiLlmPatterns = v);
            bool(m, "antiDump").ifPresent(v -> controlFlow.antiDump = v);
            bool(m, "uncommonObfuscation").ifPresent(v -> controlFlow.uncommonObfuscation = v);
            bool(m, "timeWasters").ifPresent(v -> controlFlow.timeWasters = v);
            bool(m, "timeWasterLoopOnLoopedMethods").ifPresent(
                    v -> controlFlow.timeWasterLoopOnLoopedMethods = v);
        });
        section(root, "renamer", m -> {
            bool(m, "enabled").ifPresent(v -> renamer.enabled = v);
            bool(m, "overloads").ifPresent(v -> renamer.overloads = v);
            bool(m, "homoglyphs").ifPresent(v -> renamer.homoglyphs = v);
            bool(m, "dictionary").ifPresent(v -> renamer.dictionary = v);
            bool(m, "flattenPackages").ifPresent(v -> renamer.flattenPackages = v);
            bool(m, "stripDebug").ifPresent(v -> renamer.stripDebug = v);
            bool(m, "scrambleLineNumbers").ifPresent(v -> renamer.scrambleLineNumbers = v);
            bool(m, "reorderMembers").ifPresent(v -> renamer.reorderMembers = v);
            bool(m, "stripInnerNames").ifPresent(v -> renamer.stripInnerNames = v);
            bool(m, "stripGenericSignatures").ifPresent(v -> renamer.stripGenericSignatures = v);
            bool(m, "scrubMetadata").ifPresent(v -> renamer.scrubMetadata = v);
            bool(m, "junkAttributes").ifPresent(v -> renamer.junkAttributes = v);
            num(m, "junkAttributeBytes").ifPresent(v -> renamer.junkAttributeBytes = v.intValue());
            bool(m, "freezeSerializationSchema").ifPresent(v -> renamer.freezeSerializationSchema = v);
            bool(m, "stackTraceTranslator").ifPresent(v -> renamer.stackTraceTranslator = v);
            bool(m, "embedStackTraceMapping").ifPresent(v -> renamer.embedStackTraceMapping = v);
        });
        section(root, "trimmer", m -> {
            bool(m, "enabled").ifPresent(v -> trimmer.enabled = v);
            bool(m, "keepDecoys").ifPresent(v -> trimmer.keepDecoys = v);
            bool(m, "poisonUnusedDeletion").ifPresent(v -> trimmer.poisonUnusedDeletion = v);
        });
        section(root, "constants", m -> {
            bool(m, "enabled").ifPresent(v -> constants.enabled = v);
            str(m, "tier").ifPresent(v -> constants.tier = ConstantTier.valueOf(v.toUpperCase()));
            bool(m, "encryptStrings").ifPresent(v -> constants.encryptStrings = v);
            bool(m, "encryptInts").ifPresent(v -> constants.encryptInts = v);
            bool(m, "encryptLongs").ifPresent(v -> constants.encryptLongs = v);
            bool(m, "encryptFloats").ifPresent(v -> constants.encryptFloats = v);
            bool(m, "encryptDoubles").ifPresent(v -> constants.encryptDoubles = v);
            bool(m, "encryptClassLiterals").ifPresent(v -> constants.encryptClassLiterals = v);
            bool(m, "callerCheck").ifPresent(v -> constants.callerCheck = v);
            bool(m, "keyFromEnvironment").ifPresent(v -> constants.keyFromEnvironment = v);
            bool(m, "integerLongMbaBlending").ifPresent(v -> constants.integerLongMbaBlending = v);
            bool(m, "decoyConstants").ifPresent(v -> constants.decoyConstants = v);
            bool(m, "writeFieldsTwice").ifPresent(v -> constants.writeFieldsTwice = v);
            bool(m, "runtimeAlgorithmStrings").ifPresent(v -> constants.runtimeAlgorithmStrings = v);
            bool(m, "nonzeroDerivedIv").ifPresent(v -> constants.nonzeroDerivedIv = v);
            bool(m, "callerDerivedKey").ifPresent(v -> constants.callerDerivedKey = v);
            bool(m, "hideBuildSeed").ifPresent(v -> constants.hideBuildSeed = v);
            bool(m, "constantDynamic").ifPresent(v -> constants.constantDynamic = v);
            bool(m, "encryptedStatics").ifPresent(v -> constants.encryptedStatics = v);
            bool(m, "stripFieldValues").ifPresent(v -> constants.stripFieldValues = v);
            list(m, "stripFieldValuesKinds").ifPresent(v -> constants.stripFieldValuesKinds = v);
            list(m, "decryptorNames").ifPresent(v -> constants.decryptorNames.addAll(v));
        });
        section(root, "reflection", m -> {
            bool(m, "enabled").ifPresent(v -> reflection.enabled = v);
            bool(m, "hideAccess").ifPresent(v -> reflection.hideAccess = v);
            bool(m, "methodHandles").ifPresent(v -> reflection.methodHandles = v);
            bool(m, "invokedynamic").ifPresent(v -> reflection.invokedynamic = v);
            bool(m, "callerCheckStackWalker").ifPresent(v -> reflection.callerCheckStackWalker = v);
            bool(m, "twoHopIndy").ifPresent(v -> reflection.twoHopIndy = v);
            bool(m, "dummyBsmArgs").ifPresent(v -> reflection.dummyBsmArgs = v);
            num(m, "bsmArity").ifPresent(v -> reflection.bsmArity = v.intValue());
            bool(m, "customBsmDescriptor").ifPresent(v -> reflection.customBsmDescriptor = v);
            bool(m, "specialCallerMismatch").ifPresent(v -> reflection.specialCallerMismatch = v);
        });
        section(root, "controlFlow", m -> {
            bool(m, "enabled").ifPresent(v -> controlFlow.enabled = v);
            bool(m, "opaquePredicates").ifPresent(v -> controlFlow.opaquePredicates = v);
            bool(m, "bogusFlow").ifPresent(v -> controlFlow.bogusFlow = v);
            bool(m, "flattening").ifPresent(v -> controlFlow.flattening = v);
            bool(m, "mba").ifPresent(v -> controlFlow.mba = v);
            bool(m, "exceptionObfuscation").ifPresent(v -> controlFlow.exceptionObfuscation = v);
            bool(m, "verifierHostile").ifPresent(v -> controlFlow.verifierHostile = v);
            bool(m, "ifAcmpeqPredicates").ifPresent(v -> controlFlow.ifAcmpeqPredicates = v);
            bool(m, "branchFlattening").ifPresent(v -> controlFlow.branchFlattening = v);
            bool(m, "mutableCallSiteMorphing").ifPresent(v -> controlFlow.mutableCallSiteMorphing = v);
            bool(m, "jsrRetDivergence").ifPresent(v -> controlFlow.jsrRetDivergence = v);
            num(m, "maxSpeedOverheadPercent").ifPresent(v -> controlFlow.maxSpeedOverheadPercent = v.intValue());
        });
        section(root, "ssa", m -> {
            bool(m, "enabled").ifPresent(v -> ssa.enabled = v);
        });
        section(root, "j2c", m -> {
            bool(m, "enabled").ifPresent(v -> j2c.enabled = v);
            list(m, "methods").ifPresent(v -> j2c.methods.addAll(v));
        });
        section(root, "packing", m -> {            bool(m, "enabled").ifPresent(v -> packing.enabled = v);
            num(m, "maxParameters").ifPresent(v -> packing.maxParameters = v.intValue());
            bool(m, "includePrivateInstance")
                    .ifPresent(v -> packing.includePrivateInstance = v);
            bool(m, "safe").ifPresent(v -> packing.safe = v);
            list(m, "excludePackages").ifPresent(v -> packing.excludePackages.addAll(v));
        });
        section(root, "virtualizer", m -> {            bool(m, "enabled").ifPresent(v -> virtualizer.enabled = v);
            list(m, "methods").ifPresent(v -> virtualizer.methods.addAll(v));
            bool(m, "randomizedIsaPerBuild").ifPresent(v -> virtualizer.randomizedIsaPerBuild = v);
            bool(m, "encryptedOperands").ifPresent(v -> virtualizer.encryptedOperands = v);
            bool(m, "superinstructions").ifPresent(v -> virtualizer.superinstructions = v);
            bool(m, "nativeInterpreter").ifPresent(v -> virtualizer.nativeInterpreter = v);
            bool(m, "hiddenClassPayload").ifPresent(v -> virtualizer.hiddenClassPayload = v);
            bool(m, "statefulDecode").ifPresent(v -> virtualizer.statefulDecode = v);
        });
        section(root, "integrity", m -> {
            bool(m, "enabled").ifPresent(v -> integrity.enabled = v);
            bool(m, "perClassChecksums").ifPresent(v -> integrity.perClassChecksums = v);
            bool(m, "jarSignatureChecks").ifPresent(v -> integrity.jarSignatureChecks = v);
            bool(m, "jarSealing").ifPresent(v -> integrity.jarSealing = v);
            bool(m, "agentDebugDetection").ifPresent(v -> integrity.agentDebugDetection = v);
            bool(m, "rawByteChecksums").ifPresent(v -> integrity.rawByteChecksums = v);
            bool(m, "multiHashRegistry").ifPresent(v -> integrity.multiHashRegistry = v);
            bool(m, "watchdogSampling").ifPresent(v -> integrity.watchdogSampling = v);
            bool(m, "nullCallerGuard").ifPresent(v -> integrity.nullCallerGuard = v);
            bool(m, "byteLayerIndex").ifPresent(v -> integrity.byteLayerIndex = v);
            bool(m, "shapeIndex").ifPresent(v -> integrity.shapeIndex = v);
            bool(m, "resourceIndex").ifPresent(v -> integrity.resourceIndex = v);
            bool(m, "keyedIndex").ifPresent(v -> integrity.keyedIndex = v);
            bool(m, "decoderSelfCheck").ifPresent(v -> integrity.decoderSelfCheck = v);
            bool(m, "loaderAttestation").ifPresent(v -> integrity.loaderAttestation = v);
            bool(m, "canaryTripwire").ifPresent(v -> integrity.canaryTripwire = v);
            bool(m, "neutralFailure").ifPresent(v -> integrity.neutralFailure = v);
            bool(m, "counterEscalation").ifPresent(v -> integrity.counterEscalation = v);
            num(m, "counterEscalationAfter").ifPresent(
                    v -> integrity.counterEscalationAfter = v.intValue());
            str(m, "responsePolicy").ifPresent(v -> integrity.responsePolicy =
                    ResponsePolicy.valueOf(v.toUpperCase().replace('-', '_')));
        });
        section(root, "bait", m -> {
            bool(m, "enabled").ifPresent(v -> bait.enabled = v);
            bool(m, "decoyClasses").ifPresent(v -> bait.decoyClasses = v);
            bool(m, "honeypots").ifPresent(v -> bait.honeypots = v);
            bool(m, "fakeDecryptors").ifPresent(v -> bait.fakeDecryptors = v);
            bool(m, "beacon").ifPresent(v -> bait.beacon = v);
            bool(m, "canary").ifPresent(v -> bait.canary = v);
            bool(m, "fakeChangelog").ifPresent(v -> bait.fakeChangelog = v);
            bool(m, "serviceDecoys").ifPresent(v -> bait.serviceDecoys = v);
            bool(m, "poisonedFallback").ifPresent(v -> bait.poisonedFallback = v);
            num(m, "lureCount").ifPresent(v -> bait.lureCount = v.intValue());
            bool(m, "semanticBait").ifPresent(v -> bait.semanticBait = v);
            bool(m, "decoyCallGraph").ifPresent(v -> bait.decoyCallGraph = v);
            num(m, "decoyCallGraphClasses").ifPresent(v -> bait.decoyCallGraphClasses = v.intValue());
            num(m, "mirrorClasses").ifPresent(v -> bait.mirrorClasses = v.intValue());
        });
        section(root, "packager", m -> {
            bool(m, "enabled").ifPresent(v -> packager.enabled = v);
            bool(m, "archiveEncryption").ifPresent(v -> packager.archiveEncryption = v);
            str(m, "cipher").ifPresent(v -> packager.cipher = v);
            bool(m, "customClassLoader").ifPresent(v -> packager.customClassLoader = v);
            bool(m, "hiddenClass").ifPresent(v -> packager.hiddenClass = v);
            bool(m, "nativeBootstrap").ifPresent(v -> packager.nativeBootstrap = v);
            bool(m, "multiReleaseHardening").ifPresent(v -> packager.multiReleaseHardening = v);
            bool(m, "hideStructure").ifPresent(v -> packager.hideStructure = v);
            bool(m, "payloadSecret").ifPresent(v -> packager.payloadSecret = v);
            bool(m, "stripSourceResources").ifPresent(v -> packager.stripSourceResources = v);
        });
        section(root, "decompilerTraps", m -> {
            bool(m, "enabled").ifPresent(v -> decompilerTraps.enabled = v);
            bool(m, "ghostLocals").ifPresent(v -> decompilerTraps.ghostLocals = v);
            bool(m, "stackMapPoison").ifPresent(v -> decompilerTraps.stackMapPoison = v);
            bool(m, "checkcastNarrowing").ifPresent(v -> decompilerTraps.checkcastNarrowing = v);
            bool(m, "comparisonMangling").ifPresent(v -> decompilerTraps.comparisonMangling = v);
            num(m, "finallyDepth").ifPresent(v -> decompilerTraps.finallyDepth = v.intValue());
            bool(m, "wideInstructions").ifPresent(v -> decompilerTraps.wideInstructions = v);
            bool(m, "descriptorPadding").ifPresent(v -> decompilerTraps.descriptorPadding = v);
            num(m, "antiDecompilerLevel").ifPresent(v -> decompilerTraps.antiDecompilerLevel = v.intValue());
            num(m, "antiDeobfuscatorLevel").ifPresent(v -> decompilerTraps.antiDeobfuscatorLevel = v.intValue());
            bool(m, "hashOperators").ifPresent(v -> decompilerTraps.hashOperators = v);
            bool(m, "stringPool").ifPresent(v -> decompilerTraps.stringPool = v);
            bool(m, "ahegao").ifPresent(v -> decompilerTraps.ahegao = v);
            bool(m, "switchSeeds").ifPresent(v -> decompilerTraps.switchSeeds = v);
            bool(m, "syntheticFlags").ifPresent(v -> decompilerTraps.syntheticFlags = v);
            num(m, "maxSitesPerMethod").ifPresent(v -> decompilerTraps.maxSitesPerMethod = v.intValue());
        });
        section(root, "extraction", m -> {
            bool(m, "enabled").ifPresent(v -> extraction.enabled = v);
            num(m, "percent").ifPresent(v -> extraction.percent = v.intValue());
            num(m, "maxMethods").ifPresent(v -> extraction.maxMethods = v.intValue());
            num(m, "carriers").ifPresent(v -> extraction.carriers = v.intValue());
            num(m, "minInstructions").ifPresent(v -> extraction.minInstructions = v.intValue());
            num(m, "dispersionPercent").ifPresent(v -> extraction.dispersionPercent = v.intValue());
            num(m, "maxDispersionOperations").ifPresent(v -> extraction.maxDispersionOperations = v.intValue());
            num(m, "maxDispersionPerClass").ifPresent(v -> extraction.maxDispersionPerClass = v.intValue());
        });
        section(root, "keyedCff", m -> {
            bool(m, "enabled").ifPresent(v -> keyedCff.enabled = v);
            num(m, "maxMethods").ifPresent(v -> keyedCff.maxMethods = v.intValue());
        });
        section(root, "keyDispatch", m -> {
            bool(m, "enabled").ifPresent(v -> keyDispatch.enabled = v);
            num(m, "maxSites").ifPresent(v -> keyDispatch.maxSites = v.intValue());
            num(m, "maxMethods").ifPresent(v -> keyDispatch.maxMethods = v.intValue());
        });
        section(root, "indirection", m -> {
            bool(m, "enabled").ifPresent(v -> indirection.enabled = v);
            num(m, "maxSites").ifPresent(v -> indirection.maxSites = v.intValue());
            num(m, "carriers").ifPresent(v -> indirection.carriers = v.intValue());
            bool(m, "includeFields").ifPresent(v -> indirection.includeFields = v);
            bool(m, "includeMethods").ifPresent(v -> indirection.includeMethods = v);
        });
        section(root, "protection", m -> readProtectionProfiles(m, protection.profiles));
        section(root, "budgets", m -> {
            num(m, "maxJarGrowthPercent").ifPresent(v -> budgets.maxJarGrowthPercent = v.intValue());
            num(m, "maxClassGrowthPercent").ifPresent(v -> budgets.maxClassGrowthPercent = v.intValue());
            num(m, "maxMethodGrowthPercent").ifPresent(v -> budgets.maxMethodGrowthPercent = v.intValue());
            num(m, "maxInstructionGrowthPercent").ifPresent(v -> budgets.maxInstructionGrowthPercent = v.intValue());
            num(m, "classGrowthAllowance").ifPresent(v -> budgets.classGrowthAllowance = v.intValue());
            num(m, "methodGrowthAllowance").ifPresent(v -> budgets.methodGrowthAllowance = v.intValue());
            num(m, "instructionGrowthAllowance").ifPresent(v -> budgets.instructionGrowthAllowance = v.intValue());
            num(m, "maxMethodInstructions").ifPresent(v -> budgets.maxMethodInstructions = v.intValue());
            num(m, "maxClassMethods").ifPresent(v -> budgets.maxClassMethods = v.intValue());
            num(m, "minCoveragePercent").ifPresent(v -> budgets.minCoveragePercent = v.intValue());
            list(m, "coverageRequired").ifPresent(v -> budgets.coverageRequired = v);
            bool(m, "failOnExceeded").ifPresent(v -> budgets.failOnExceeded = v);
        });
        section(root, "verify", m -> {
            bool(m, "enabled").ifPresent(v -> verify.enabled = v);
            num(m, "decompilerResistanceThreshold").ifPresent(v -> verify.decompilerResistanceThreshold = v.intValue());
            bool(m, "runExternalTools").ifPresent(v -> verify.runExternalTools = v);
            bool(m, "simulateTamper").ifPresent(v -> verify.simulateTamper = v);
            list(m, "regressionCommands").ifPresent(v -> verify.regressionCommands.addAll(v));
            bool(m, "ciMode").ifPresent(v -> verify.ciMode = v);
            bool(m, "failOnReadableDecompilation").ifPresent(v -> verify.failOnReadableDecompilation = v);
            str(m, "adversaryDir").ifPresent(v -> verify.adversaryDir = v);
        });
    }

    // --- tiny typed helpers over Map -------------------------------------
    /**
     * Reads {@code protection.profiles}: a map of package prefix to a map of facet name to
     * boolean. Values may be YAML booleans or their string spellings.
     */
    private static void readProtectionProfiles(Map<?, ?> protectionSection,
                                               Map<String, Map<String, Boolean>> out) {
        Object raw = protectionSection.get("profiles");
        if (!(raw instanceof Map<?, ?> profiles)) return;
        for (Map.Entry<?, ?> entry : profiles.entrySet()) {
            if (entry.getKey() == null || !(entry.getValue() instanceof Map<?, ?> facets)) {
                continue;
            }
            Map<String, Boolean> parsed = new LinkedHashMap<>();
            for (Map.Entry<?, ?> facet : facets.entrySet()) {
                if (facet.getKey() == null) continue;
                Boolean value = asBoolean(facet.getValue());
                if (value != null) parsed.put(String.valueOf(facet.getKey()), value);
            }
            if (!parsed.isEmpty()) out.put(String.valueOf(entry.getKey()), parsed);
        }
    }

    private static Boolean asBoolean(Object value) {
        if (value instanceof Boolean b) return b;
        if (value instanceof String s) return Boolean.parseBoolean(s.trim());
        return null;
    }

    @SuppressWarnings("unchecked")
    private static void section(Map<?, ?> root, String key, java.util.function.Consumer<Map<?, ?>> fn) {
        Object v = root.get(key);
        if (v instanceof Map<?, ?> m) fn.accept((Map<?, ?>) m);
    }

    private static Optional<String> str(Map<?, ?> m, String k) {
        Object v = m.get(k);
        return v == null ? Optional.empty() : Optional.of(String.valueOf(v));
    }

    private static Optional<Number> num(Map<?, ?> m, String k) {
        Object v = m.get(k);
        return v instanceof Number n ? Optional.of(n) : Optional.empty();
    }

    private static Optional<Boolean> bool(Map<?, ?> m, String k) {
        Object v = m.get(k);
        if (v instanceof Boolean b) return Optional.of(b);
        if (v instanceof String s) return Optional.of(Boolean.parseBoolean(s));
        return Optional.empty();
    }

    @SuppressWarnings("unchecked")
    private static Optional<List<String>> list(Map<?, ?> m, String k) {
        Object v = m.get(k);
        if (!(v instanceof List<?> l)) return Optional.empty();
        List<String> out = new ArrayList<>();
        for (Object o : l) out.add(String.valueOf(o));
        return Optional.of(out);
    }
}
