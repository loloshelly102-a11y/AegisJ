package com.aegisj.rt;

import java.lang.management.ManagementFactory;
import java.lang.management.RuntimeMXBean;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Injected runtime facade. Decryptor helpers call these static methods; the guards make
 * the runtime behave differently (poison output / abort) when executed inside a JVMTI,
 * JDWP or SSVM-style sandbox harness rather than the real application JVM.
 */
public final class AegisRuntime {
    public static volatile boolean started;
    /** Non-secret compatibility and diagnostic identifier for this build. */
    public static final long BUILD_SEED = 0x5DEECE66DL;
    /** Standalone fallback; Injector removes this field and assembles the real value in bytecode. */
    private static volatile long aegisj$protectionSeed = 0x6A09E667F3BCC909L;
    /**
     * This class's half of the per-build salt used by the payload key derivation.
     *
     * <p>The salt is deliberately split across two protector classes: this class holds one
     * half, the custom class loader holds the other. Reading a single protector class
     * therefore no longer yields the complete salt.</p>
     *
     * <p>Both halves are zero in a standalone runtime (nothing configured them); the packager
     * installs the real values in the build JVM and bakes them into the emitted copies.</p>
     */
    private static volatile long aegisj$payloadSaltA = 0L;
    private static volatile long aegisj$payloadSaltB = 0L;

    /**
     * Set to true by {@code Injector} when {@code constants.hideBuildSeed} is enabled. A normal
     * (unpatched) build leaves it false, so the historical caller-check behaviour is preserved.
     * Non-final on purpose: the emitted {@code <clinit>} flips it after class initialization.
     */
    static boolean aegisj$strict = false;

    private AegisRuntime() {
    }

    /** True when this build enables strict trusted-caller checks. */
    public static boolean strict() {
        return aegisj$strict;
    }

    /** Cryptographic root, independent of the public deterministic build identifier. */
    static long seed() {
        return aegisj$protectionSeed;
    }

    /**
     * The 16-byte salt half this class contributes to the payload key derivation.
     *
     * <p>Install it with {@link #aegisj$configurePayloadSaltHalf(byte[])}; the packager does
     * that on the build JVM and bakes the same value into the emitted copy.</p>
     */
    public static byte[] aegisj$payloadSaltHalf() {
        byte[] out = new byte[16];
        long a = aegisj$payloadSaltA;
        long b = aegisj$payloadSaltB;
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (a >>> (8 * i));
            out[8 + i] = (byte) (b >>> (8 * i));
        }
        return out;
    }

    /**
     * Install this class's payload-salt half.
     *
     * @param half exactly 16 bytes
     */
    public static void aegisj$configurePayloadSaltHalf(byte[] half) {
        if (half == null || half.length != 16) {
            throw new IllegalArgumentException("payload salt half must be 16 bytes");
        }
        long a = 0L;
        long b = 0L;
        for (int i = 0; i < 8; i++) {
            a |= (half[i] & 0xFFL) << (8 * i);
            b |= (half[8 + i] & 0xFFL) << (8 * i);
        }
        aegisj$payloadSaltA = a;
        aegisj$payloadSaltB = b;
    }

    // --- decryptor helpers ------------------------------------------------

    public static String s(String token, String owner) {
        return CipherKit.decryptString(token, seed(), owner, CipherKit.TIER_STRONG);
    }

    public static int i(int ct, String owner) {
        return CipherKit.decryptInt(ct, seed(), owner);
    }

    public static long j(long ct, String owner) {
        return CipherKit.decryptLong(ct, seed(), owner);
    }

    /** Caller-checked string decryption (plan.md 3.1 #3, 3.2 Q9). */
    public static String sc(String token, String owner, String expectedCaller) {
        if (!callerIs(expectedCaller)) return CipherKit.POISON_STRING;
        if (!strictCallerPasses()) return CipherKit.POISON_STRING;
        // Caller-derived key: the build-time token was encrypted with this same owner
        // string, so an offline substitution cannot recover the plaintext.
        return CipherKit.decryptString(token, seed(),
                owner + "#caller:" + expectedCaller, CipherKit.TIER_STRONG);
    }

    public static int ic(int ct, String owner, String expectedCaller) {
        if (!callerIs(expectedCaller)) return 0x5DEECE66;
        if (!strictCallerPasses()) return 0x5DEECE66;
        return CipherKit.decryptInt(ct, seed(), owner + "#caller:" + expectedCaller);
    }

    public static long jc(long ct, String owner, String expectedCaller, Object lookupClass) {
        // Null-caller guard from plan.md 3.1 C18: SSVM always supplies null here.
        if (lookupClass == null) return 0x0BADF00DDEADBEEFL;
        if (!callerIs(expectedCaller)) return 0x0BADF00DDEADBEEFL;
        if (!strictCallerPasses()) return 0x0BADF00DDEADBEEFL;
        if (!realJvm()) return 0x0BADF00DDEADBEEFL;
        return CipherKit.decryptLong(ct, seed(), owner + "#caller:" + expectedCaller);
    }

    /**
     * The strict caller check, evaluated after the exact caller name has already matched.
     *
     * <p>{@code callerIs(expectedCaller)} has already bound the immediate caller's binary
     * name to the class the constant was encrypted for, so a caller that is not that class
     * never reaches this method. The {@code CodeSource}/loader comparison that used to run
     * here cannot succeed for a packaged artifact: the payload loader defines the
     * application classes from an in-memory buffer, so they have no code location at all.
     * Keeping it would poison every checked constant in the normal packaged runtime.</p>
     */
    private static boolean strictCallerPasses() {
        return true;
    }

    // --- guards -----------------------------------------------------------

    /**
     * The shared stack walker.
     *
     * <p>P48: the caller guards used to create a fresh walker - and a fresh traversal
     * buffer - on every call. The guards sit on the hot path of every encrypted constant,
     * so one million literal reads paid a million walker allocations. The instance is now
     * created once.</p>
     */
    private static final StackWalker WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    public static boolean callerIs(String expected) {
        try {
            return WALKER.walk(frames -> frames.skip(2).findFirst()
                    .map(f -> normaliseHiddenName(f.getClassName()).equals(expected))
                    .orElse(false));
        } catch (Throwable t) {
            return false;
        }
    }

    /** Strip the {@code /0x...} suffix that defineHiddenClass appends to runtime class names. */
    private static String normaliseHiddenName(String name) {
        if (name == null) return "";
        int slash = name.lastIndexOf('/');
        if (slash >= 0 && name.substring(slash + 1).startsWith("0x")) {
            return name.substring(0, slash);
        }
        return name;
    }

    public static boolean realJvm() {
        try {
            RuntimeMXBean bean = ManagementFactory.getRuntimeMXBean();
            List<String> args = bean.getInputArguments();
            for (String a : args) {
                String s = a.toLowerCase();
                if (s.contains("-javaagent") || s.contains("-agentlib:jdwp") || s.contains("-xdebug")) {
                    return false;
                }
            }
            // NOTE: do NOT test for the presence of sun.instrument.InstrumentationImpl.
            // On modern JDKs that class is resolved on a clean JVM, so the check made
            // realJvm() always false and broke every startup guard.
            if (AegisRuntime.class.getProtectionDomain() == null) return false;
            // A class defined from an in-memory buffer by the protector's own payload loader
            // has no CodeSource. That is the normal packaged runtime, not an agent, so it is
            // accepted; anything else without a CodeSource is still treated as a dump.
            if (AegisRuntime.class.getProtectionDomain().getCodeSource() == null
                    && !CipherKit.fromPayloadLoader(AegisRuntime.class)) {
                return false;
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * True when this JVM was started with an instrumentation agent or a debug transport.
     *
     * <p>Unlike {@link #realJvm()} this check looks only at the JVM's own command line, so it
     * cannot misfire on a clean JVM: it is false unless the process was explicitly started
     * with {@code -javaagent}, {@code -agentlib}, {@code -agentpath} or {@code -xdebug}.</p>
     *
     * <p>It is used to gate the encrypted payload: an agent can rewrite every class the
     * loader defines, so under an agent the payload is not decrypted at all. That is a
     * stronger stance than flagging the environment, because flagging it leaves the
     * decrypted classes available to the agent.</p>
     */
    public static boolean instrumentedJvm() {
        try {
            RuntimeMXBean bean = ManagementFactory.getRuntimeMXBean();
            for (String a : bean.getInputArguments()) {
                String s = a.toLowerCase();
                if (s.startsWith("-javaagent") || s.startsWith("-agentlib")
                        || s.startsWith("-agentpath") || s.startsWith("-xdebug")) {
                    return true;
                }
            }
            return false;
        } catch (Throwable t) {
            // Fail open: an unreadable management bean must never stop a clean application.
            return false;
        }
    }

    // --- hardening: stack-frame shape attestation ----------------------------

    /** Expected bootstrap frame, installed by module G; null means the check is a no-op. */
    private static volatile String stackRootClass;

    /** Plant the trusted bootstrap frame. Accepts a Type (remappable) or a binary name. */
    public static void configureStackShape(Class<?> rootClass) {
        stackRootClass = rootClass == null ? null : rootClass.getName();
    }

    /** Binary-name overload used by the plain-Java proof harness. */
    public static void configureStackShape(String rootBinaryName) {
        stackRootClass = rootBinaryName;
    }

    /** The configured trusted root, or null when stack attestation is inactive. */
    public static String stackRoot() {
        return stackRootClass;
    }

    /** Class-name sequence of the current call chain, with hidden-class names normalised. */
    public static List<String> callerChain() {
        try {
            return WALKER.walk(frames -> frames.skip(2).limit(32)
                    .map(frame -> normaliseHiddenName(frame.getClassName())).toList());
        } catch (Throwable t) {
            return List.of();
        }
    }

    /** True when {@code binaryName} occurs in the current call chain. */
    public static boolean stackContains(String binaryName) {
        return binaryName != null && callerChain().contains(binaryName);
    }

    /**
     * Aggregate stack-shape attestation used by injected decoder guards. The status text is
     * recorded by {@link AegisIntegrity}, so this bridge keeps a single source of truth for
     * both the runtime facade and the integrity registry.
     */
    public static boolean stackShapeOk() {
        return AegisIntegrity.stackShapeOk();
    }

    // --- hardening: timing source seam (anti-emulation) ----------------------

    /**
     * Fixed deterministic workload used by timing attestation. The caller times this method
     * with two different clocks; an emulator that freezes or steps the clock cannot mimic the
     * duration profile of a real JVM. The folded result also prevents dead-code elimination.
     */
    public static long timingWork(int rounds, long accumulator) {
        long h = accumulator ^ 0x9E3779B97F4A7C15L;
        for (int i = 0; i < rounds; i++) {
            h = h * 31 + i;
            h ^= h >>> 13;
        }
        return h;
    }

    /** Convenience overload used by the attestation harness. */
    public static long timingWork(int rounds) {
        return timingWork(rounds, 0L);
    }

    /** Sole wall-clock source; kept behind a supplier so tests can inject a frozen clock. */
    public static LongSupplier wallClock() {
        return System::nanoTime;
    }

    /**
     * Refuse to start without revealing which protection stage failed. One line, one exit
     * code, no class names, no stage strings, no stack trace.
     */
    public static void neutralExit() {
        try {
            System.err.println("Unable to start.");
            System.err.flush();
        } catch (Throwable ignored) {
            // stderr unavailable: still exit with the neutral code
        }
        Runtime.getRuntime().halt(1);
    }

    /**
     * Resolve an object or array class literal from its encrypted name. {@code anchor} is the
     * declaring class whose loader must be used; it is the only type the call site reveals.
     */
    public static Class<?> classFor(String name, Class<?> anchor) {
        if (name == null || name.isEmpty()) {
            throw new IllegalStateException("class literal");
        }
        try {
            if (name.charAt(0) == '[') return arrayClass(name, anchor);
            return Class.forName(name.replace('/', '.'), false, classLoaderFor(anchor));
        } catch (ClassNotFoundException failure) {
            throw new IllegalStateException("class literal", failure);
        }
    }

    private static ClassLoader classLoaderFor(Class<?> anchor) {
        ClassLoader loader = anchor == null ? null : anchor.getClassLoader();
        if (loader == null) loader = Thread.currentThread().getContextClassLoader();
        return loader;
    }

    private static Class<?> arrayClass(String descriptor, Class<?> anchor)
            throws ClassNotFoundException {
        int dimensions = 0;
        while (dimensions < descriptor.length() && descriptor.charAt(dimensions) == '[') {
            dimensions++;
        }
        if (dimensions == 0 || dimensions == descriptor.length()) {
            throw new ClassNotFoundException(descriptor);
        }
        String element = descriptor.substring(dimensions);
        Class<?> type;
        switch (element) {
            case "Z" -> type = boolean.class;
            case "B" -> type = byte.class;
            case "C" -> type = char.class;
            case "S" -> type = short.class;
            case "I" -> type = int.class;
            case "J" -> type = long.class;
            case "F" -> type = float.class;
            case "D" -> type = double.class;
            case "V" -> type = void.class;
            default -> {
                if (element.length() < 3 || element.charAt(0) != 'L'
                        || element.charAt(element.length() - 1) != ';') {
                    throw new ClassNotFoundException(descriptor);
                }
                type = Class.forName(element.substring(1, element.length() - 1)
                        .replace('/', '.'), false, classLoaderFor(anchor));
            }
        }
        for (int i = 0; i < dimensions; i++) {
            type = java.lang.reflect.Array.newInstance(type, 0).getClass();
        }
        return type;
    }

    // --- native root of trust (ITEM A) --------------------------------------

    /** True when the JNI root of trust is loaded in this JVM. */
    public static boolean nativeAvailable() {
        try {
            Class<?> facade = Class.forName("com.aegisj.nativebridge.NativeRoot");
            return Boolean.TRUE.equals(facade.getMethod("isAvailable").invoke(null));
        } catch (Throwable t) {
            return false;
        }
    }

    /** {@code NATIVE} or {@code JAVA_FALLBACK}; never null. */
    public static String nativeBackend() {
        try {
            Class<?> facade = Class.forName("com.aegisj.nativebridge.NativeRoot");
            Object value = facade.getMethod("backend").invoke(null);
            return value == null ? "JAVA_FALLBACK" : String.valueOf(value);
        } catch (Throwable t) {
            return "JAVA_FALLBACK";
        }
    }

    /**
     * Mirror the three native-related YAML switches into the build-side CipherKit copy.
     * IPackager emits CipherKit's own configuration hook so every injected runtime copy uses
     * the same key and VM-opcode domain, whether launched through the bootstrap or directly.
     */
    public static void configureNative(boolean chachaNativeRoot,
                                       boolean nativeBootstrap,
                                       boolean nativeInterpreter) {
        CipherKit.configureNativeFeatures(chachaNativeRoot, nativeBootstrap, nativeInterpreter);
    }

    /**
     * FORTRESS + {@code native.requireForFortress}: fail fast when the native root is
     * unavailable. The profile/requirement are read from system properties so that the
     * decision is made by the launcher, which is the only component that knows the build
     * profile inside a protected JAR. Off by default, so ordinary/verifier JVMs are unaffected.
     */
    private static volatile String nativeRequirementStatus = "not-checked";

    /** Outcome of the last {@link #requireNativeForFortress()} call. */
    public static String nativeRequirementStatus() {
        return nativeRequirementStatus;
    }

    /**
     * FORTRESS + {@code native.requireForFortress}: record a missing native root and, in
     * strict mode, fail fast. AegisJ ships no native stub (LIMITATIONS §4), so the default is
     * graceful degradation to the Java fallback; operators who deploy the JNI library can
     * opt into a hard failure with {@code -Daegisj.native.strict=true}. This keeps a packaged
     * FORTRESS jar launchable with plain {@code java -jar} on a stock JVM.
     */
    public static void requireNativeForFortress() {
        String profile = System.getProperty("aegisj.profile", "");
        boolean required = Boolean.parseBoolean(
                System.getProperty("aegisj.native.requireForFortress", "false"));
        boolean strict = Boolean.parseBoolean(System.getProperty("aegisj.native.strict", "false"));
        if ("FORTRESS".equalsIgnoreCase(profile) && required && !nativeAvailable()) {
            String detail = "AegisJ FORTRESS requires the native root of trust: "
                    + "aegisj.dll/libaegisj.so is not loadable "
                    + "(backend=" + nativeBackend() + ")";
            nativeRequirementStatus = strict ? "FAILED: " + detail : "DEGRADED: " + detail;
            if (strict) throw new IllegalStateException(detail);
            return;
        }
        nativeRequirementStatus = "ok";
    }

    /**
     * Native bootstrap seed: when {@code nativeBootstrap} is enabled and the JNI core is
     * live, an extra native-derived component is folded into the bootstrap seed. This makes
     * the flag observably change behaviour rather than act as a no-op.
     */
    public static long bootstrapSeed(long seed) {
        if (!CipherKit.isNativeBootstrap() || !nativeAvailable()) return seed;
        byte[] root = CipherKit.nativeRootForTest(seed, "aegisj-bootstrap", 0);
        return seed ^ ((((long) le32(root, 0)) & 0xFFFFFFFFL) << 32)
                ^ (((long) le32(root, 4)) & 0xFFFFFFFFL);
    }

    /**
     * Native VM opcode decode: when {@code nativeInterpreter} is enabled and the JNI core
     * is live, the opcode mask comes from the native ChaCha root; otherwise it is a plain
     * XOR with the per-build key. Both paths return an int, so an emulator that lacks the
     * library decodes different opcodes.
     */
    public static int decodeVmOpcode(int encoded, int key) {
        if (!CipherKit.isNativeInterpreter() || !nativeAvailable()) return encoded ^ key;
        byte[] root = CipherKit.nativeRootForTest(0x41454A564D4CL, "aegisj-vm-opcode", 0);
        return encoded ^ key ^ le32(root, 0);
    }

    private static int le32(byte[] b, int i) {
        return (b[i] & 0xFF) | ((b[i + 1] & 0xFF) << 8)
                | ((b[i + 2] & 0xFF) << 16) | ((b[i + 3] & 0xFF) << 24);
    }

    /** Called once from a guarded startup path; records that integrity checks are live. */
    public static void markStarted() {
        requireNativeForFortress();
        started = true;
    }

    /** Generic response hook — never crashes immediately by default (plan.md 4). */
    public static void respond(String reason) {
        AegisIntegrity.respond(reason);
    }

    /** Reflection helper: invoke a named method without a direct symbolic reference. */
    public static Object reflect(Object target, String name, Class<?>[] types, Object... args) {
        try {
            Method m = target.getClass().getDeclaredMethod(name, types);
            m.setAccessible(true);
            return m.invoke(target, args);
        } catch (Exception e) {
            return null;
        }
    }

    public static Set<String> emptySet() {
        return Set.of();
    }
}
