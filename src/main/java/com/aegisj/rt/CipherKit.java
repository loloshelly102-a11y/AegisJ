package com.aegisj.rt;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cipher primitives shared by the build-time constant encryptor and the injected runtime.
 * Has no dependency on ASM or on any AegisJ class, so its compiled bytes can be embedded
 * verbatim into a protected JAR.
 *
 * <p>Adversarial properties (plan.md 3.2/3.4): tokens are URL-safe and unpadded (defeats the
 * HP888 {@code endsWith("==")} packer key search), the AES IV is nonzero and key-derived
 * (defeats the whole offline DES family), and the algorithm string is assembled at runtime
 * so no {@code LDC "AES/GCM/NoPadding"} detector signature exists.</p>
 */
public final class CipherKit {
    public static final int TIER_FAST = 1;
    public static final int TIER_STRONG = 2;
    public static final int TIER_MAXIMUM = 3;

    /**
     * Prefix that identifies an encrypted invokedynamic call-site selector.
     *
     * <p>The marker is part of the token (not of the ciphertext) so that any tool that has to
     * rewrite a selector - most importantly the structure-hiding remapper, which renames the
     * protector classes and methods - can recognise the token, decrypt it, apply the same
     * rename and re-encrypt it. Without the marker the remapper would happily rename the
     * hop method while the ciphertext kept pointing at the old name, and every protected
     * call site would fail at run time with {@code NoSuchMethodException}.</p>
     *
     * <p>The characters are legal in both a Java string constant and an invokedynamic name
     * (the JVM forbids {@code . ; [ /} and the angle brackets in method names).</p>
     */
    public static final String SELECTOR_MARKER = "$s$";

    private static final byte[] MAGIC = {0x41, 0x4a, 0x01}; // AJ, version 1

    /*
     * ITEM A native-root configuration. These fields mirror the YAML flags
     * constants.chachaNativeRoot, packager.nativeBootstrap and
     * virtualizer.nativeInterpreter. The defaults match Config's defaults for standalone
     * use. IPackager appends one configureNativeFeatures call to this class's initializer,
     * after these default assignments, so every injected runtime copy selects the build's
     * domain on first use even when AegisBootstrap is never initialized. Each flag changes
     * the derived key; none is a silent no-op (see docs/reports/ITEM-A.md).
     *
     * NOTE ON CONSISTENCY: the root is a pure function of (seed, owner, tier) and a
     * fixed domain string. It does NOT depend on whether the DLL is loaded, on the
     * JVM pid, on environment variables or on any anti-debug state. The JNI core and
     * the two pure-Java copies are bit-identical (proven by NativeRoot's self-test),
     * so build-time and injected-runtime results agree even when the native library
     * exists on only one side of the process boundary.
     */
    private static volatile boolean nativeRootEnabled = true;
    private static volatile boolean nativeBootstrap = false;
    private static volatile boolean nativeInterpreter = false;

    // --- build-time mode switches (mirrors Config.Constants / Config.Packager) ---------
    //
    // These four switches are selected by the build and appended to this class's <clinit>
    // by IPackager, so the injected runtime copy makes exactly the same choices as the
    // build-time copy. Every switch changes either key material, ciphertext bytes or the
    // emitted bytecode; none is a documentation-only no-op.

    /** System property read for {@code constants.keyFromEnvironment}. */
    public static final String ENV_PROPERTY = "aegisj.key";
    /** Environment variable fallback read for {@code constants.keyFromEnvironment}. */
    public static final String ENV_VARIABLE = "AEGISJ_KEY";

    private static volatile boolean environmentBinding = false;
    private static volatile boolean derivedIv = true;
    private static volatile boolean runtimeAlgorithmStrings = true;
    private static volatile boolean archiveEncryption = true;
    /**
     * Payload-secret binding ({@code packager.payloadSecret}). When enabled, the encrypted
     * payload additionally needs a deployment secret that is not stored in the artifact.
     */
    private static volatile boolean payloadSecretBinding = false;

    // --- memoised derivations ------------------------------------------------------
    //
    // Every derivation below is a pure function of its arguments and of the
    // process-wide deployment secret. Recomputing them per call was correct but
    // ruinously slow: a constant read costs a SHA-256 (which allocates a fresh
    // MessageDigest and a fresh native digest context) plus a getenv, and the
    // protector's own opaque-predicate literals put such a read into *every* method.
    // A third-party sample application then spent minutes in a floor-generation loop
    // that normally takes milliseconds.
    //
    // The caches are bounded, so a program that derives a key for a very large number
    // of distinct owners cannot grow them without limit.

    /** The upper bound of every memoisation table. */
    private static final int CACHE_LIMIT = 4096;

    /** The memoised deployment secret; {@code null} means "not resolved yet". */
    private static volatile byte[] cachedPayloadSecret;
    /** True once the deployment secret has been resolved (successfully or not). */
    private static volatile boolean payloadSecretResolved;
    /** The memoised fragment keys, keyed by the protection seed. */
    private static final java.util.concurrent.ConcurrentMap<Long, Integer> FRAG_KEYS =
            new java.util.concurrent.ConcurrentHashMap<>();
    /** The memoised cipher keys, keyed by seed, owner and tier. */
    private static final java.util.concurrent.ConcurrentMap<String, byte[]> CIPHER_KEYS =
            new java.util.concurrent.ConcurrentHashMap<>();
    /** The memoised VM key masks, keyed by the protection seed. */
    private static final java.util.concurrent.ConcurrentMap<Long, Integer> VM_MASKS =
            new java.util.concurrent.ConcurrentHashMap<>();
    /** The memoised environment bindings, keyed by the unbound seed. */
    private static final java.util.concurrent.ConcurrentMap<Long, Long> ENV_BINDINGS =
            new java.util.concurrent.ConcurrentHashMap<>();
    /**
     * The memoised plaintexts of the string cipher.
     *
     * <p>The plaintext of a ciphertext is a pure function of the ciphertext and of the
     * key material, so it is memoised. Without it, an application that reads a constant
     * inside a hot loop paid a fresh {@code Cipher.getInstance("AES/GCM/NoPadding")} -
     * a provider lookup and a fresh cipher object - for <em>every</em> read: a protected
     * hot loop ran 100 times slower than the original.</p>
     *
     * <p>The key carries the seed, the owner, the tier and the token, so two call sites
     * that happen to share a ciphertext but not an owner still get their own (and
     * different) plaintext.</p>
     */
    private static final java.util.concurrent.ConcurrentMap<String, String> STRING_CACHE =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * The stack walker used by every caller check.
     *
     * <p>P48: the walker used to be created on <em>every</em> call. The JDK caches the
     * underlying stack-walking machinery, but it still allocates a fresh
     * {@code StackWalker} instance (and a fresh traversal buffer) per call, and the
     * protected hot path asked for the caller identity once per encrypted-constant
     * read. The instance is now created once.</p>
     */
    private static final StackWalker WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    /**
     * A counter that is bumped whenever a memoised derivation becomes stale.
     *
     * <p>P48: the decryptor-side memos (the parsed site envelope, the site MAC verdict and
     * the decrypted plaintext) are pure functions of the envelope, the caller identity, the
     * protection seed and the deployment secret. The seed and the secret can change when the
     * runtime is reconfigured, so those memos carry this counter and are dropped when it
     * moves. The counter is an {@code int} on purpose: it is only compared, never used as
     * a key, so wrapping is harmless.</p>
     */
    private static volatile int cacheEpoch;

    /**
     * The current cache epoch; see {@link #cacheEpoch}.
     *
     * <p>Callers that memoise a value derived from the deployment material compare the
     * epoch they captured with the current one and recompute when it moved.</p>
     */
    public static int cacheEpoch() {
        return cacheEpoch;
    }

    private CipherKit() {
    }

    /**
     * Configure all four build modes at once. AegisJ calls this on the build JVM; IPackager
     * emits the identical call into the injected CipherKit initializer.
     */
    public static void configureBuildModes(boolean envBinding,
                                           boolean nonzeroDerivedIv,
                                           boolean runtimeAlgoStrings,
                                           boolean archiveEnc) {
        configureBuildModes(envBinding, nonzeroDerivedIv, runtimeAlgoStrings, archiveEnc, false);
    }

    /**
     * Configure all five build modes at once, including the payload-secret binding.
     *
     * <p>The four-argument overload stays the entry point for every existing caller: it
     * deliberately keeps the payload-secret binding switched off, so no build changes
     * behaviour unless it asks for the deployment secret explicitly.</p>
     */
    public static void configureBuildModes(boolean envBinding,
                                           boolean nonzeroDerivedIv,
                                           boolean runtimeAlgoStrings,
                                           boolean archiveEnc,
                                           boolean payloadSecret) {
        environmentBinding = envBinding;
        derivedIv = nonzeroDerivedIv;
        runtimeAlgorithmStrings = runtimeAlgoStrings;
        archiveEncryption = archiveEnc;
        payloadSecretBinding = payloadSecret;
        // The memoised derivations depend on the modes and on the deployment material, so
        // a reconfiguration invalidates them.
        clearCaches();
    }

    /**
     * True when the immediate caller is part of the protector's own runtime or the build tool.
     *
     * <p>Round 3 recovered every payload class with a 40-line driver that called
     * {@code AegisClassLoader.decryptToken} directly: the method was public and checked
     * nothing but the deployment secret. The gate below makes the method usable only from the
     * runtime package (the bootstrap and the loader itself) or from the build tool, so an
     * external driver has to re-implement the KDF instead of borrowing it.</p>
     *
     * <p>The check is a cost, not a wall: a caller that deliberately places itself in the
     * protector's package can pass it. It removes the "call the API and you are done"
     * shortcut, which is what the round-3 attack used.</p>
     *
     * @param runtimePackage the package of the injected runtime, resolved at run time so it
     *                       keeps working after structure hiding renames it
     */
    /** Methods that belong to the gate itself and must not be mistaken for the caller. */
    private static final java.util.Set<String> GATE_METHODS = java.util.Set.of(
            "internalCaller", "requireInternalCaller", "decryptToken", "payloadResourceName");

    public static boolean internalCaller(String runtimePackage) {
        if (runtimePackage == null || runtimePackage.isEmpty()) return false;
        String self = CipherKit.class.getName();
        try {
            return WALKER.walk(frames -> frames
                    // Skip the gate's own chain (helper, lambda, wrapper and the API method
                    // being called) and the platform frames below it. The next frame is the
                    // code that actually asked for the payload API.
                    .filter(frame -> !frame.getClassName().equals(self)
                            && !GATE_METHODS.contains(frame.getMethodName())
                            && !isPlatformClass(frame.getClassName()))
                    .findFirst()
                    .map(frame -> {
                        String name = frame.getClassName();
                        return name.startsWith(runtimePackage + ".")
                                || name.startsWith("com.aegisj.");
                    })
                    .orElse(false));
        } catch (Throwable t) {
            return false;
        }
    }

    /** True for a class shipped with the JDK, which is never the caller of interest. */
    private static boolean isPlatformClass(String name) {
        return name.startsWith("java.") || name.startsWith("javax.")
                || name.startsWith("jdk.") || name.startsWith("sun.")
                || name.startsWith("com.sun.");
    }

    /**
     * The per-build member marker (P57).
     *
     * <p>Every member the protector plants receives this suffix, and the reflective filter in
     * {@code AegisTraps} drops a member whose name carries it. It is derived from the
     * protection seed, so two builds share no marker, and the artifact needs no runtime
     * annotation to identify the protector's own members.</p>
     */
    /**
     * Keyed integrity root: the deployment secret when the binding is on, plus the
     * protection seed. Used at build time and at runtime, so both sides derive the same key.
     */
    public static byte[] integrityKey(long seed, byte[] secret) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update("aegisj-integrity-v1".getBytes(StandardCharsets.US_ASCII));
            digest.update(new byte[]{
                    (byte) (seed >>> 56), (byte) (seed >>> 48),
                    (byte) (seed >>> 40), (byte) (seed >>> 32),
                    (byte) (seed >>> 24), (byte) (seed >>> 16),
                    (byte) (seed >>> 8), (byte) seed});
            if (secret != null) digest.update(secret);
            return digest.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }

    /** HMAC-SHA256 as lower-case hex. */
    public static String hmacHex(byte[] data, byte[] key) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] value = mac.doFinal(data);
            StringBuilder sb = new StringBuilder(value.length * 2);
            for (byte b : value) {
                sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("HMAC failure", e);
        }
    }

    /**
     * Canonical byte string hashed by the keyed archive index: a domain tag and
     * length-prefixed index blobs, so a MAC over one index cannot be replayed as another.
     */
    public static byte[] keyedIndexInput(byte[] alt, byte[] shape, byte[] resources) {
        byte[] domain = "aegisj-keyed-index-v1".getBytes(StandardCharsets.US_ASCII);
        byte[] a = alt == null ? new byte[0] : alt;
        byte[] s = shape == null ? new byte[0] : shape;
        byte[] r = resources == null ? new byte[0] : resources;
        byte[] out = new byte[domain.length + 12 + a.length + s.length + r.length];
        int at = 0;
        System.arraycopy(domain, 0, out, at, domain.length);
        at += domain.length;
        at = putInt(out, at, a.length);
        System.arraycopy(a, 0, out, at, a.length);
        at += a.length;
        at = putInt(out, at, s.length);
        System.arraycopy(s, 0, out, at, s.length);
        at += s.length;
        at = putInt(out, at, r.length);
        System.arraycopy(r, 0, out, at, r.length);
        return out;
    }

    private static int putInt(byte[] target, int offset, int value) {
        target[offset] = (byte) (value >>> 24);
        target[offset + 1] = (byte) (value >>> 16);
        target[offset + 2] = (byte) (value >>> 8);
        target[offset + 3] = (byte) value;
        return offset + 4;
    }

    public static String memberMarker(long seed) {
        return "m" + Long.toUnsignedString(mix(seed, "member-marker"), 36);
    }

    /**
     * Drops every memoised derivation.
     *
     * <p>Called by {@link #configureBuildModes} when the modes change, and available to a
     * launcher that changes the deployment material at run time (a test that simulates a
     * missing secret by clearing the property, for example).</p>
     */
    public static void clearCaches() {
        cachedPayloadSecret = null;
        payloadSecretResolved = false;
        FRAG_KEYS.clear();
        CIPHER_KEYS.clear();
        VM_MASKS.clear();
        ENV_BINDINGS.clear();
        STRING_CACHE.clear();
        // The fragment key of the injected seed depends on the deployment material too.
        cachedFragKeyValid = false;
        // P48: the decryptor-side memos live in PolymorphicDecoder, which cannot reach this
        // class' private state. The epoch is the hand-over point: every memo that depends
        // on the deployment material carries the epoch it was computed under.
        cacheEpoch++;
    }

    /** True when the encrypted payload is bound to an out-of-band deployment secret. */
    public static boolean isPayloadSecretBinding() {
        return payloadSecretBinding;
    }

    /**
     * The deployment secret for the encrypted payload, or {@code null} when the binding is
     * off or no material is available.
     *
     * <p>The material comes from the same place as {@link #environmentMaterial()}: the
     * {@code aegisj.key} system property first, the {@code AEGISJ_KEY} environment variable
     * as fallback. It is hashed before it enters the key derivation, so the secret itself is
     * never embedded in the derived key material.</p>
     *
     * <p>This is the single source of the out-of-band material. Every derivation that an
     * analyst could otherwise recompute from the artifact alone - the constant cipher, the
     * invokedynamic selector cipher, the stateful decoder chain, the polymorphic site MAC,
     * the string-fragment codec and the boot record - mixes this value in. One leaked
     * derivation therefore no longer unlocks the others, and the artifact as a whole is
     * useless without the deployment secret.</p>
     */
    public static byte[] payloadSecret() {
        if (!payloadSecretBinding) return null;
        byte[] cached = cachedPayloadSecret;
        if (cached != null) return cached;
        if (payloadSecretResolved) return null;
        synchronized (CipherKit.class) {
            cached = cachedPayloadSecret;
            if (cached != null) return cached;
            if (payloadSecretResolved) return null;
            String material = environmentMaterial();
            if (material.isEmpty()) {
                // Remember the negative result too: a missing secret must not make every
                // constant read repeat the property and environment lookup.
                payloadSecretResolved = true;
                return null;
            }
            cached = sha256(("aegisj-payload-secret|" + material).getBytes(StandardCharsets.UTF_8));
            cachedPayloadSecret = cached;
            payloadSecretResolved = true;
            return cached;
        }
    }

    /**
     * The deployment secret, or a failure when the binding is on and no material exists.
     *
     * <p>Every derivation that must not work without the secret goes through this method, so
     * the "fail closed" behaviour is implemented once instead of at every call site.</p>
     */
    private static byte[] requiredSecret() {
        byte[] secret = payloadSecret();
        if (secret == null) {
            throw new IllegalStateException("deployment secret missing: set the '"
                    + ENV_PROPERTY + "' system property or the '" + ENV_VARIABLE
                    + "' environment variable");
        }
        return secret;
    }

    /**
     * Fails with an actionable message when the deployment secret is required but absent.
     *
     * <p>The bootstrap calls this before it touches the payload. Without it a FORTRESS
     * artifact launched without its secret fails later with a confusing
     * {@code ClassNotFoundException} for the default main class, because the encrypted boot
     * record cannot be opened. The message names the two ways to supply the secret.</p>
     */
    public static void requireDeploymentSecret() {
        if (!payloadSecretBinding) return;
        requiredSecret();
    }

    /**
     * Mixes the deployment secret into a domain-separated digest.
     *
     * <p>When the binding is off the input is returned unchanged, so an unbound build stays
     * byte-for-byte reproducible.</p>
     */
    private static byte[] withSecret(String domain, byte[] material) {
        if (!payloadSecretBinding) return material;
        byte[] secret = requiredSecret();
        byte[] tag = domain.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[tag.length + secret.length + material.length];
        System.arraycopy(tag, 0, out, 0, tag.length);
        System.arraycopy(secret, 0, out, tag.length, secret.length);
        System.arraycopy(material, 0, out, tag.length + secret.length, material.length);
        return sha256(out);
    }

    /** Domain separation string for the constant cipher. */
    private static final String KEY_SECRET_DOMAIN = "aegisj-key-secret-v1";
    /** Domain separation string for the invokedynamic selector cipher. */
    private static final String SELECTOR_SECRET_DOMAIN = "aegisj-selector-secret-v1";
    /** Domain separation string for the stateful decoder chain. */
    private static final String STATEFUL_SECRET_DOMAIN = "aegisj-state-secret-v1";
    /** Domain separation string for the string-fragment codec. */
    private static final String FRAG_SECRET_DOMAIN = "aegisj-frag-secret-v1";
    /** Domain separation string for the boot record cipher. */
    private static final String BOOT_SECRET_DOMAIN = "aegisj-boot-secret-v1";
    /** Domain separation string for the virtualized-method program key. */
    private static final String VM_KEY_SECRET_DOMAIN = "aegisj-vm-key-secret-v1";

    /**
     * The mask that hides a virtualized method's 32-bit program key.
     *
     * <p>The program key lives in bytes 4-7 of every VM program. It is the XOR mask of
     * the opcodes and of the operands, so an analyst who reads it out of the artifact can
     * decode the whole program body and rebuild the virtualized method. That made the
     * virtualizer a plain encoding rather than a protection.</p>
     *
     * <p>The mask is now derived from the deployment secret alone, which keeps it
     * invertible: the builder stores {@code key ^ mask} and the interpreter recovers
     * {@code key = stored ^ mask}. Without the secret the interpreter recovers a wrong
     * key, so the program decodes to noise and the method returns the poison value. The
     * mask never evaluates to zero, so the key is never left in the clear by accident,
     * and it never evaluates to {@link #VM_KEY_MASK_POISON}, so a missing secret can
     * never accidentally reproduce the right key.</p>
     *
     * <p>When the payload-secret binding is off the mask is zero and the artifact keeps
     * the legacy, reproducible layout: a build without a deployment secret must stay
     * byte-for-byte reproducible.</p>
     *
     * @return the 32-bit mask; zero when the binding is off
     */
    public static int vmKeyMask() {
        if (!payloadSecretBinding) return 0;
        Integer cached = VM_MASKS.get(0L);
        if (cached != null) return cached;
        byte[] secret = payloadSecret();
        if (secret == null) return VM_KEY_MASK_POISON;
        byte[] tag = VM_KEY_SECRET_DOMAIN.getBytes(StandardCharsets.US_ASCII);
        byte[] material = new byte[tag.length + secret.length];
        System.arraycopy(tag, 0, material, 0, tag.length);
        System.arraycopy(secret, 0, material, tag.length, secret.length);
        byte[] digest = sha256(material);
        int mask = ((digest[0] & 0xFF) << 24) | ((digest[1] & 0xFF) << 16)
                | ((digest[2] & 0xFF) << 8) | (digest[3] & 0xFF);
        if (mask == 0 || mask == VM_KEY_MASK_POISON) mask ^= 0xFFFFFFFF;
        if (VM_MASKS.size() < CACHE_LIMIT) VM_MASKS.put(0L, mask);
        return mask;
    }

    /** The mask used when the binding is on but the deployment secret is absent. */
    public static final int VM_KEY_MASK_POISON = 0x5A5A5A5A;

    /**
     * Encrypt an invokedynamic call-site selector so the constant pool carries no readable
     * pointer to the protector's classes and methods.
     *
     * <p>The selector is the {@code owner::method} pair the bootstrap resolves. Written in
     * cleartext it is a roadmap: a deobfuscator can grep the constant pool for {@code ::},
     * recover every protection call site at once and read the protector's architecture off
     * the names. The protected form is Base64URL, so it is also a legal invokedynamic name
     * (no {@code . ; [ /} characters).</p>
     *
     * <p>This is a keyed stream cipher over SHA-256 counter blocks. It is not meant to hide
     * the selector from an analyst who has the seed — nothing in the artifact can do that —
     * but it removes the one-line grep that turns the analysis into a transcription job.</p>
     */
    public static String aegisj$protectSelector(String plain, long seed) {
        if (plain == null) return "";
        byte[] data = plain.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[data.length];
        byte[] block = selectorBlock(seed, 0);
        for (int i = 0; i < data.length; i++) {
            if (i != 0 && i % 32 == 0) block = selectorBlock(seed, i / 32);
            out[i] = (byte) (data[i] ^ block[i % 32]);
        }
        return SELECTOR_MARKER + Base64.getUrlEncoder().withoutPadding().encodeToString(out);
    }

    /** Inverse of {@link #aegisj$protectSelector(String, long)}. */
    public static String aegisj$unprotectSelector(String token, long seed) {
        if (token == null || !token.startsWith(SELECTOR_MARKER)) return "";
        String body = token.substring(SELECTOR_MARKER.length());
        if (body.isEmpty()) return "";
        byte[] data;
        try {
            data = Base64.getUrlDecoder().decode(body);
        } catch (IllegalArgumentException malformed) {
            return "";
        }
        byte[] out = new byte[data.length];
        byte[] block = selectorBlock(seed, 0);
        for (int i = 0; i < data.length; i++) {
            if (i != 0 && i % 32 == 0) block = selectorBlock(seed, i / 32);
            out[i] = (byte) (data[i] ^ block[i % 32]);
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    private static byte[] selectorBlock(long seed, int counter) {
        byte[] block = sha256(("aegisj-selector|" + seed + "|" + counter)
                .getBytes(StandardCharsets.UTF_8));
        // The selector cipher is a separate derivation from the constant cipher: an analyst
        // who recovers one key must not thereby recover the other.
        return withSecret(SELECTOR_SECRET_DOMAIN, block);
    }

    public static boolean isEnvironmentBinding() {
        return environmentBinding;
    }

    public static boolean isDerivedIv() {
        return derivedIv;
    }

    public static boolean isRuntimeAlgorithmStrings() {
        return runtimeAlgorithmStrings;
    }

    public static boolean isArchiveEncryption() {
        return archiveEncryption;
    }

    /**
     * Environment material for {@code constants.keyFromEnvironment}. A system property wins
     * over the environment variable so a build pipeline can pin the value explicitly.
     */
    public static String environmentMaterial() {
        String value = System.getProperty(ENV_PROPERTY);
        if (value == null || value.isEmpty()) value = System.getenv(ENV_VARIABLE);
        return value == null ? "" : value;
    }

    /**
     * Mix real process material into the crypto root. When the flag is off, or no material is
     * present, the root is returned unchanged (so reproducible/unbound builds keep working).
     * A JAR built with material {@code A} therefore derives a different key from a JAR built
     * with material {@code B}, and a runtime that cannot supply {@code A} gets poison text.
     */
    public static long bindEnvironment(long seed) {
        if (!environmentBinding) return seed;
        Long cached = ENV_BINDINGS.get(seed);
        if (cached != null) return cached;
        String material = environmentMaterial();
        if (material.isEmpty()) return seed;
        long bound = seed ^ mix(seed, "aegisj-env|" + ENV_PROPERTY + "|" + material);
        // The deployment material is fixed for the lifetime of the process, so the binding
        // is memoised: reading the environment for every constant read was one of the
        // dominant costs of a protected hot loop.
        if (ENV_BINDINGS.size() < CACHE_LIMIT) ENV_BINDINGS.put(seed, bound);
        return bound;
    }

    /** Configure the three native-root switches. Call before encrypt/decrypt on both sides. */
    public static void configureNativeFeatures(boolean chachaNativeRoot,
                                               boolean nativeBootstrap,
                                               boolean nativeInterpreter) {
        nativeRootEnabled = chachaNativeRoot;
        CipherKit.nativeBootstrap = nativeBootstrap;
        CipherKit.nativeInterpreter = nativeInterpreter;
    }

    public static boolean isNativeRootEnabled() {
        return nativeRootEnabled;
    }

    public static boolean isNativeBootstrap() {
        return nativeBootstrap;
    }

    public static boolean isNativeInterpreter() {
        return nativeInterpreter;
    }

    /** Exposes the derived 32-byte root for verification / self-tests. */
    public static byte[] nativeRootForTest(long seed, String owner, int tier) {
        return nativeRoot(seed, owner, tier);
    }

    // --- public build-time / runtime API ---------------------------------

    public static String encryptString(String plain, long seed, String owner, int tier) {
        if (plain == null) return null;
        byte[] data = plain.getBytes(StandardCharsets.UTF_8);
        byte[] key = key(seed, owner, tier);
        byte[] iv = tier == TIER_FAST ? new byte[0] : iv(key, data);
        byte[] ct = tier == TIER_FAST
                ? rolling(data, key, true)
                : aesGcm(data, key, iv, true);
        byte[] blob = new byte[MAGIC.length + 1 + iv.length + ct.length];
        System.arraycopy(MAGIC, 0, blob, 0, MAGIC.length);
        blob[MAGIC.length] = (byte) tier;
        System.arraycopy(iv, 0, blob, MAGIC.length + 1, iv.length);
        System.arraycopy(ct, 0, blob, MAGIC.length + 1 + iv.length, ct.length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(blob);
    }

    public static String decryptString(String token, long seed, String owner, int tier) {
        if (token == null) return null;
        // The plaintext is a pure function of the ciphertext and of the key material, so
        // it is memoised: an application that reads a constant in a hot loop must not
        // pay a fresh AES-GCM initialisation for every single read.
        String cacheKey = seed + "|" + owner + "|" + tier + "|" + token;
        String cached = STRING_CACHE.get(cacheKey);
        if (cached != null) return cached;
        String plain = decryptStringUncached(token, seed, owner, tier);
        if (STRING_CACHE.size() < CACHE_LIMIT) STRING_CACHE.put(cacheKey, plain);
        return plain;
    }

    /** The actual decryption, without the memoisation. */
    private static String decryptStringUncached(String token, long seed, String owner, int tier) {
        // Round 5: the decoder hashes its own class entry once per JVM and refuses to hand
        // out plaintext when it no longer matches the build. The single call here cannot
        // slow a hot path down: the check is an AtomicBoolean after the first decode.
        if (!AegisIntegrity.decoderSelfCheck()) return POISON_STRING;
        try {
            byte[] blob = Base64.getUrlDecoder().decode(token);
            if (blob.length < MAGIC.length + 1) return POISON_STRING;
            for (int i = 0; i < MAGIC.length; i++) {
                if (blob[i] != MAGIC[i]) return POISON_STRING;
            }
            int actualTier = blob[MAGIC.length] & 0xFF;
            int ivLength = actualTier == TIER_FAST ? 0 : 12;
            if (blob.length < MAGIC.length + 1 + ivLength) return POISON_STRING;
            byte[] iv = Arrays.copyOfRange(blob, MAGIC.length + 1, MAGIC.length + 1 + ivLength);
            byte[] ct = Arrays.copyOfRange(blob, MAGIC.length + 1 + ivLength, blob.length);
            byte[] key = key(seed, owner, actualTier);
            byte[] pt = actualTier == TIER_FAST
                    ? rolling(ct, key, false)
                    : aesGcm(ct, key, iv, false);
            return new String(pt, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return POISON_STRING;
        }
    }

    public static final String POISON_STRING = "\u0000aegisj\u0000";

    /**
     * Binds a seed to the deployment secret for the integer and long constant ciphers.
     *
     * <p>The integer and long ciphers used {@code mix(seed, owner)}, which is completely
     * reproducible from the artifact: the protection seed lives in the protector runtime and
     * the owner string is visible in the call site. The round-2 attacker recovered the
     * application's {@code long} constants ({@code EXPIRY}, {@code DAY},
     * {@code WINDOW_DAYS}) exactly that way, with no access to the secret.</p>
     *
     * <p>Mixing the deployment secret in removes the possibility: without the secret the
     * key stream is wrong and every constant decodes to noise. The domains are separate, so
     * recovering one constant cipher does not unlock the others.</p>
     */
    private static long secretBoundSeed(long seed, String domain) {
        if (!payloadSecretBinding) return seed;
        byte[] secret = payloadSecret();
        if (secret == null) {
            // Fail closed without throwing: a wrong key produces noise, never plaintext.
            return seed ^ 0x5E3EC7E75E3EC7E7L;
        }
        byte[] material = new byte[8];
        for (int i = 0; i < 8; i++) material[i] = (byte) (seed >>> (8 * (7 - i)));
        byte[] digest = sha256(concat(domain.getBytes(StandardCharsets.US_ASCII),
                secret, material));
        long out = 0L;
        for (int i = 0; i < 8; i++) out = (out << 8) | (digest[i] & 0xFFL);
        return out;
    }

    /** Domain separation string for the integer constant cipher. */
    private static final String INT_SECRET_DOMAIN = "aegisj-int-secret-v1";
    /** Domain separation string for the long constant cipher. */
    private static final String LONG_SECRET_DOMAIN = "aegisj-long-secret-v1";

    public static int encryptInt(int value, long seed, String owner) {
        return value ^ (int) mix(secretBoundSeed(seed, INT_SECRET_DOMAIN), owner);
    }

    public static int decryptInt(int ct, long seed, String owner) {
        return ct ^ (int) mix(secretBoundSeed(seed, INT_SECRET_DOMAIN), owner);
    }

    public static long encryptLong(long value, long seed, String owner) {
        return value ^ mix(secretBoundSeed(seed, LONG_SECRET_DOMAIN), owner + "#long");
    }

    public static long decryptLong(long ct, long seed, String owner) {
        return ct ^ mix(secretBoundSeed(seed, LONG_SECRET_DOMAIN), owner + "#long");
    }

    // ---------------------------------------------------------------------
    // ITEM I — stateful / order-dependent decoder primitives
    // ---------------------------------------------------------------------

    public static final int STATEFUL_VERSION = 2;
    public static final int STATEFUL_HEADER_LENGTH = 24;
    public static final int STATEFUL_COMMITMENT_LENGTH = 16;
    private static final int STATEFUL_CHAIN_LENGTH = 32;

    /** Initial diagnostic nonce for an owner. */
    public static int statefulNonce(long seed, String owner) {
        return (int) (mix(seed, owner + "#aegisj-state-nonce") & 0x7FFFFFFFL);
    }

    /** Odd diagnostic stride retained for nonce reporting and regression checks. */
    public static int statefulStride(long seed, String owner) {
        return 1 | ((int) (mix(seed, owner + "#aegisj-state-stride") & 0x7FL));
    }

    /** Derive the initial 32-byte secret chain from the protection seed and owner. */
    public static byte[] statefulInitialChain(long seed, String owner) {
        return statefulDigest(seed, owner, "initial", null);
    }

    /** Advance a chain only after the current token has authenticated. */
    public static byte[] statefulNextChain(byte[] chain, long seed, String owner) {
        requireStatefulChain(chain);
        return statefulDigest(seed, owner, "next", chain);
    }

    /** Build-time-only projection of the chain at a sequence ordinal. */
    public static byte[] statefulChainAt(long seed, String owner, int ordinal) {
        if (ordinal < 0) throw new IllegalArgumentException("Negative stateful ordinal");
        byte[] chain = statefulInitialChain(seed, owner);
        for (int i = 0; i < ordinal; i++) {
            chain = statefulNextChain(chain, seed, owner);
        }
        return chain;
    }

    /** Generate a domain-separated SHA-256 keystream from the current chain. */
    public static byte[] statefulKeystream(byte[] chain, String owner, long seed,
                                           boolean stateful, int length) {
        requireStatefulChain(chain);
        if (length < 0) throw new IllegalArgumentException("Negative keystream length");
        byte[] out = new byte[length];
        String mode = stateful ? "stream-S|" : "stream-N|";
        for (int offset = 0; offset < length; offset += STATEFUL_CHAIN_LENGTH) {
            byte[] block = statefulDigest(seed, owner,
                    mode + (offset / STATEFUL_CHAIN_LENGTH), chain);
            int count = Math.min(STATEFUL_CHAIN_LENGTH, length - offset);
            System.arraycopy(block, 0, out, offset, count);
        }
        return out;
    }

    /** Bind a token to its chain, owner, protection seed, mode and ciphertext. */
    public static byte[] statefulCommitment(byte[] chain, String owner, long seed,
                                            boolean stateful, byte[] ciphertext) {
        requireStatefulChain(chain);
        if (ciphertext == null) throw new IllegalArgumentException("Missing ciphertext");
        byte[] digest = statefulDigest(seed, owner,
                stateful ? "commitment-S" : "commitment-N", chain, ciphertext);
        return Arrays.copyOf(digest, STATEFUL_COMMITMENT_LENGTH);
    }

    /** Authenticate ciphertext rather than plaintext so verification precedes decoding. */
    public static byte[] statefulTag(byte[] ciphertext, byte[] chain, String owner, long seed,
                                     boolean stateful) {
        requireStatefulChain(chain);
        byte[] key = statefulDigest(seed, owner,
                stateful ? "tag-S" : "tag-N", chain);
        byte[] material = new byte[key.length + ciphertext.length];
        System.arraycopy(key, 0, material, 0, key.length);
        System.arraycopy(ciphertext, 0, material, key.length, ciphertext.length);
        return Arrays.copyOf(sha256Bytes(material), 4);
    }

    /** Emit a version-2 token: header, chain commitment, then XOR ciphertext. */
    public static String encodeStateful(String plain, String owner, int ordinal, long seed,
                                        boolean stateful) {
        if (plain == null) return null;
        byte[] data = plain.getBytes(StandardCharsets.UTF_8);
        byte[] chain = stateful
                ? statefulChainAt(seed, owner, ordinal)
                : statefulInitialChain(seed, owner);
        byte[] ks = statefulKeystream(chain, owner, seed, stateful, data.length);
        byte[] ct = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            ct[i] = (byte) (data[i] ^ ks[i]);
        }
        byte[] commitment = statefulCommitment(chain, owner, seed, stateful, ct);
        byte[] tag = statefulTag(ct, chain, owner, seed, stateful);
        byte[] token = new byte[STATEFUL_HEADER_LENGTH + ct.length];
        token[0] = 0x41;
        token[1] = 0x53;
        token[2] = (byte) STATEFUL_VERSION;
        token[3] = (byte) (stateful ? 1 : 0);
        System.arraycopy(tag, 0, token, 4, tag.length);
        System.arraycopy(commitment, 0, token, 8, commitment.length);
        System.arraycopy(ct, 0, token, STATEFUL_HEADER_LENGTH, ct.length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(token);
    }

    private static void requireStatefulChain(byte[] chain) {
        if (chain == null || chain.length != STATEFUL_CHAIN_LENGTH) {
            throw new IllegalArgumentException("Invalid stateful chain");
        }
    }

    private static byte[] statefulDigest(long seed, String owner, String domain, byte[] chain) {
        return statefulDigest(seed, owner, domain, chain, null);
    }

    private static byte[] statefulDigest(long seed, String owner, String domain, byte[] chain,
                                         byte[] ciphertext) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update("aegisj-state-v2|".getBytes(StandardCharsets.US_ASCII));
            md.update(domain.getBytes(StandardCharsets.US_ASCII));
            md.update((byte) 0);
            for (int i = 0; i < 8; i++) md.update((byte) (seed >>> (i * 8)));
            byte[] ownerBytes = (owner == null ? "" : owner).getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < 4; i++) md.update((byte) (ownerBytes.length >>> (i * 8)));
            md.update(ownerBytes);
            if (chain == null) {
                md.update((byte) 0);
            } else {
                md.update((byte) 1);
                md.update(chain);
            }
            if (ciphertext == null) {
                md.update((byte) 0);
            } else {
                md.update((byte) 1);
                for (int i = 0; i < 4; i++) md.update((byte) (ciphertext.length >>> (i * 8)));
                md.update(ciphertext);
            }
            byte[] digest = md.digest();
            // The stateful chain is the key of the decoder sequence, so it depends on the
            // deployment secret as well: recovering the chain from the artifact alone would
            // otherwise be enough to replay every decoder token.
            return withSecret(STATEFUL_SECRET_DOMAIN, digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }

    /** SHA-256 over raw bytes; shared by the chain and whole-jar digests. */
    public static byte[] sha256Bytes(byte[] data) {
        return sha256(data);
    }

    /**
     * Content-addressed, neutral identifier for a stored payload entry.
     *
     * <p>The name of a payload resource must never contain the name of the class it holds.
     * The JAR layout alone would then reveal the application's package structure - and the
     * class names are exactly what the renamer worked to hide. The identifier is derived
     * from the <em>already obfuscated</em> internal class name, so the loader can recompute
     * it at run time from the class it was asked to load; no extra metadata is needed and
     * nothing has to be stored in the artifact.</p>
     *
     * <p>Forty hex characters (160 bits) are enough to make a collision irrelevant and
     * keep the name short enough for every filesystem.</p>
     *
     * @param domain separation string, so two namespaces never share an identifier
     * @param value  the obfuscated internal class name
     * @return forty lowercase hex characters
     */
    public static String neutralPayloadId(String domain, String value) {
        byte[] digest = sha256((domain + "|" + value).getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder(40);
        for (int i = 0; i < 20; i++) {
            hex.append(Character.forDigit((digest[i] >>> 4) & 0xF, 16));
            hex.append(Character.forDigit(digest[i] & 0xF, 16));
        }
        return hex.toString();
    }

    /** Constant-time comparison used by all ITEM I verifiers. */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) return false;
        int diff = 0;
        for (int i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }

    // ---------------------------------------------------------------------
    // Anti-AI — per-call-site key derivation for polymorphic decryptors
    // ---------------------------------------------------------------------
    //
    // A scripted deobfuscator defeats a single repeated decryptor shape by
    // enumerating every (ciphertext, LDC owner) pair and reimplementing the one
    // decoder. The polymorphic emitter instead derives a *different* owner for
    // every call site from values that are computed at runtime (the caller class
    // name) plus a small per-site ordinal and a shape variant. No plain salt LDC
    // sits next to the call, so there is no flat table to scrape. Build time and
    // the injected runtime both call this exact method, so keys always agree.

    /**
     * Per-call-site key owner. {@code internalName} is the post-rename internal name of the
     * calling class, {@code ordinal} the deterministic call-site index and {@code variant} the
     * decoder shape tag. The string is derived, never emitted verbatim as a decryptor argument.
     */
    public static String polymorphicOwner(String internalName, int ordinal, String variant,
                                          long seed) {
        if (internalName == null) internalName = "";
        if (variant == null) variant = "";
        // Per-build salt: the same (owner, ordinal, variant) triple derives a different key for
        // every build seed. The salt is computed at build time by CConstantEncryptor and again
        // at runtime by PolymorphicDecoder, so an offline helper that only knows the public
        // field values cannot derive the key without also knowing this build's seed domain.
        String salt = Long.toHexString(mix(seed, "#aegisj-poly-salt-v2"));
        return internalName + "#poly|" + variant + "|" + salt + "|" + ordinal;
    }

    /**
     * Legacy three-argument form retained for tooling that enumerates decoder names. It uses
     * the historical default seed and is never used by a patched build's call sites.
     */
    public static String polymorphicOwner(String internalName, int ordinal, String variant) {
        return polymorphicOwner(internalName, ordinal, variant, 0x5DEECE66DL);
    }

    /** Deterministic dummy parameter for the "inline helper" shape's mutated key schedule. */
    public static int polymorphicDummy(long seed, String owner, int ordinal) {
        return (int) (mix(seed, owner + "#poly-dummy|" + ordinal) & 0xFFFFL);
    }

    /** Mixed Boolean-Arithmetic blend of {@code a + b}: (a^b) + 2*(a&b). */
    public static int mbaAdd(int a, int b) {
        return (a ^ b) + 2 * (a & b);
    }

    public static long mbaAdd(long a, long b) {
        return (a ^ b) + 2L * (a & b);
    }

    // ---------------------------------------------------------------------
    // Environment binding — block "load the shipped decryptor in a fresh JVM" attacks
    // ---------------------------------------------------------------------
    //
    // An attacker can decompile the cleartext com/aegisj/rt helpers and call them from a
    // throwaway class loader with ciphertexts scraped from the JAR. The algorithm, seed and
    // key owner are then all attacker-controlled constants. The checks below bind every
    // decryptor entry point to the process that bootstrapped the protected JAR:
    //
    //   * a decryptor entered through a java.lang.reflect.Method.invoke frame whose caller is
    //     NOT another runtime class is treated as an offline harness (the legitimate shape-D
    //     decoder uses reflection internally, so reflection frames followed by runtime frames
    //     are explicitly allowed);
    //   * the first external caller must either come from the same CodeSource as the decryptor
    //     (the in-JAR URLClassLoader used by ordinary obfuscated JARs) or the stack must carry
    //     the AegisBootstrap frame (the packaged java -jar path, where application classes are
    //     defined by AegisClassLoader and have no CodeSource of their own).

    /** Summary of the stack as seen from inside a decryptor entry point. */
    public static final class CallContext {
        public final Class<?> caller;
        public final boolean reflectiveEntry;
        public final boolean bootstrap;

        CallContext(Class<?> caller, boolean reflectiveEntry, boolean bootstrap) {
            this.caller = caller;
            this.reflectiveEntry = reflectiveEntry;
            this.bootstrap = bootstrap;
        }
    }

    private static boolean isRuntimeFrame(Class<?> self, String selfPackage, StackWalker.StackFrame frame) {
        // P48: the package test is done on the frame's *name* first. Resolving the declaring
        // Class of every frame is what made the walk expensive: getDeclaringClass() resolves
        // and caches a Class object, while getClassName() is a plain String. The loader test
        // (which needs the Class) only runs for frames that are already in our own package.
        String name = frame.getClassName();
        if (!samePackage(name, selfPackage)) return false;
        try {
            Class<?> c = frame.getDeclaringClass();
            return c != null && c.getClassLoader() == self.getClassLoader();
        } catch (Throwable t) {
            return false;
        }
    }

    /** Allocation-free variant used by the hot walk: compares a frame name with our package. */
    private static boolean samePackage(String name, String packageName) {
        int dot = name.lastIndexOf('.');
        if (dot < 0) return packageName.isEmpty();
        if (dot != packageName.length()) return false;
        if (!packageName.isEmpty() && !name.regionMatches(0, packageName, 0, dot)) return false;
        return true;
    }

    private static boolean isBootstrapFrame(StackWalker.StackFrame frame) {
        try {
            return frame.getDeclaringClass() == AegisBootstrap.class;
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean isReflectionFrame(String name) {
        if (name == null) return false;
        return name.startsWith("java.lang.reflect.")
                || name.startsWith("jdk.internal.reflect.")
                || name.startsWith("sun.reflect.");
    }

    /**
     * Inspect the current stack, ignoring the runtime's own frames and internal reflection.
     *
     * <p>This is the full form: it also reports whether the stack carries the
     * {@link AegisBootstrap} frame, which is only knowable after the whole stack has been
     * scanned. The 1-argument {@link #trustedCallerContext(Class)} needs that flag, so it
     * keeps using this method.</p>
     */
    public static CallContext callContext(Class<?> self) {
        try {
            String selfPackage = packageName(self);
            return WALKER.walk(stream -> {
                boolean bootstrap = false;
                boolean lastReflective = false;
                Class<?> external = null;
                boolean reflectiveEntry = false;
                java.util.Iterator<StackWalker.StackFrame> frames = stream.iterator();
                while (frames.hasNext()) {
                    StackWalker.StackFrame f = frames.next();
                    if (isBootstrapFrame(f)) bootstrap = true;
                    String name = f.getClassName();
                    if (isRuntimeFrame(self, selfPackage, f)) {
                        lastReflective = false; // internal reflection (shape D) ends here
                        continue;
                    }
                    if (isReflectionFrame(name)) {
                        lastReflective = true;
                        continue;
                    }
                    try {
                        external = f.getDeclaringClass();
                    } catch (Throwable t) {
                        // Frames such as hidden reflection accessors may not expose a class.
                        lastReflective = true;
                        continue;
                    }
                    reflectiveEntry = lastReflective;
                    break;
                }
                return new CallContext(external, reflectiveEntry, bootstrap);
            });
        } catch (Throwable t) {
            return new CallContext(null, false, false);
        }
    }

    /** The package of a class, computed once per call instead of once per stack frame. */
    private static String packageName(Class<?> self) {
        String name = self.getName();
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(0, dot);
    }

    /**
     * The cheap form of {@link #callContext(Class)}: it finds the external caller and
     * stops the walk there.
     *
     * <p>P48: the full form materialised the whole stack with {@code s.toList()} and then
     * scanned it twice. The two-argument {@link #trustedCallerContext(Class, Class)} and
     * {@link #callerClass(Class)} only need the first frame that is neither a runtime frame
     * nor an internal-reflection frame, so the walk can end as soon as it is found - the
     * stack is not materialised and the frames below the caller are never visited.</p>
     */
    public static CallContext callerContext(Class<?> self) {
        try {
            String selfPackage = packageName(self);
            return WALKER.walk(stream -> {
                boolean lastReflective = false;
                Class<?> external = null;
                boolean reflectiveEntry = false;
                java.util.Iterator<StackWalker.StackFrame> frames = stream.iterator();
                while (frames.hasNext()) {
                    StackWalker.StackFrame f = frames.next();
                    String name = f.getClassName();
                    if (isRuntimeFrame(self, selfPackage, f)) {
                        lastReflective = false;
                        continue;
                    }
                    if (isReflectionFrame(name)) {
                        lastReflective = true;
                        continue;
                    }
                    try {
                        external = f.getDeclaringClass();
                    } catch (Throwable t) {
                        lastReflective = true;
                        continue;
                    }
                    reflectiveEntry = lastReflective;
                    break;
                }
                return new CallContext(external, reflectiveEntry, false);
            });
        } catch (Throwable t) {
            return new CallContext(null, false, false);
        }
    }

    /** True when this context is a non-reflective entry from exactly {@code expectedCaller}. */
    public static boolean isTrustedCaller(CallContext ctx, Class<?> expectedCaller) {
        return ctx != null && expectedCaller != null && ctx.caller == expectedCaller
                && !ctx.reflectiveEntry;
    }

    /** True only when this decryptor was reached from trusted code inside the protected JAR. */
    public static boolean trustedCallerContext(Class<?> self) {
        try {
            CallContext ctx = callContext(self);
            if (ctx.caller == null) return false;
            // The packaged path enters the application through the bootstrap, so a reflective
            // entry is expected there; the exact caller binding is enforced by callerIs().
            if (ctx.reflectiveEntry && !fromPayloadLoader(ctx.caller)) return false;
            if (ctx.bootstrap) return true; // packaged java -jar path
            // Compare *locations*, not CodeSource objects: a class defined by a custom loader
            // from an in-memory buffer gets a default CodeSource whose location is null.
            String callerLocation = location(sourceOf(ctx.caller));
            String selfLocation = location(sourceOf(self));
            if (callerLocation == null) {
                // A packaged payload class is defined from an in-memory buffer by the
                // protector's own loader, so it has no location at all. Rejecting it would
                // poison every checked decryptor in the packaged configuration - the normal
                // runtime for a FORTRESS artifact. It is trusted exactly when it came from
                // that loader.
                return fromPayloadLoader(ctx.caller);
            }
            return selfLocation != null && callerLocation.equals(selfLocation);
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * True when the class was defined by the protector's payload class loader.
     *
     * <p>The comparison is by class name, so it keeps working after structure hiding renames
     * both classes.</p>
     */
    public static boolean fromPayloadLoader(Class<?> caller) {
        ClassLoader loader = caller == null ? null : caller.getClassLoader();
        if (loader == null) return false;
        String expected = CipherKit.class.getPackageName() + ".AegisClassLoader";
        return expected.equals(loader.getClass().getName());
    }

    /** True only for the exact caller class bound to an opaque decoder site. */
    public static boolean trustedCallerContext(Class<?> self, Class<?> expectedCaller) {
        if (expectedCaller == null) return false;
        try {
            return isTrustedCaller(callerContext(self), expectedCaller);
        } catch (Throwable t) {
            return false;
        }
    }

    /** Actual external caller class, derived from a runtime Class object. */
    public static Class<?> callerClass(Class<?> self) {
        try {
            return callerContext(self).caller;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Binary name of the trusted external caller, derived from a runtime Class object. */
    public static String callerBinaryName(Class<?> self) {
        try {
            Class<?> caller = callerClass(self);
            return caller == null ? null : caller.getName();
        } catch (Throwable t) {
            return null;
        }
    }

    private static CodeSource sourceOf(Class<?> c) {
        if (c == null) return null;
        java.security.ProtectionDomain pd = c.getProtectionDomain();
        return pd == null ? null : pd.getCodeSource();
    }

    private static String location(CodeSource cs) {
        return cs.getLocation() == null ? "" : cs.getLocation().toExternalForm();
    }

    // --- internals --------------------------------------------------------

    public static long mix(long seed, String value) {
        long h = seed ^ 0x9E3779B97F4A7C15L;
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            h ^= b & 0xFFL;
            h *= 0xFF51AFD7ED558CCDL;
            h ^= h >>> 33;
        }
        h ^= h >>> 33;
        h *= 0xC4CEB9FE1A85EC53L;
        h ^= h >>> 33;
        return h;
    }

    private static byte[] key(long seed, String owner, int tier) {
        // The derivation is a pure function of (seed, owner, tier) and the process-wide
        // deployment secret, so the result is memoised: a constant read must not cost a
        // SHA-256 (and a native digest context) every time it is executed.
        long bound = bindEnvironment(seed);
        String cacheKey = bound + "|" + owner + "|" + tier;
        byte[] cached = CIPHER_KEYS.get(cacheKey);
        if (cached != null) return cached;
        // runtimeAlgorithmStrings selects a different key domain as well as a different
        // implementation of the transformation name, so the choice changes ciphertext bytes
        // and is not merely a bytecode-level curiosity.
        String algoDomain = runtimeAlgorithmStrings
                ? "|algo-runtime|aegisj-v1" : "|algo-folded|aegisj-v1";
        byte[] base = sha256(bound + "|" + owner + "|" + tier + algoDomain);
        // The deployment secret is mixed into the constant cipher. Without it the whole
        // string table of the artifact is reproducible from the artifact alone: the seed is
        // stored in the protector runtime, so a purely static analysis recovers every
        // constant. With it, the artifact is not self-contained any more.
        base = withSecret(KEY_SECRET_DOMAIN, base);
        if (!nativeRootEnabled && !nativeBootstrap && !nativeInterpreter) {
            if (CIPHER_KEYS.size() < CACHE_LIMIT) CIPHER_KEYS.put(cacheKey, base);
            return base;
        }
        byte[] root = nativeRoot(bound, owner, tier);
        StringBuilder domain = new StringBuilder("|aegisj-native-v1|");
        if (nativeRootEnabled) domain.append('R');
        if (nativeBootstrap) domain.append('B');
        if (nativeInterpreter) domain.append('I');
        byte[] nativeKey = sha256(concat(base, domain.toString().getBytes(StandardCharsets.US_ASCII), root));
        if (CIPHER_KEYS.size() < CACHE_LIMIT) CIPHER_KEYS.put(cacheKey, nativeKey);
        return nativeKey;
    }

    /**
     * The key of the string-fragment codec.
     *
     * <p>The codec used to embed its key as a literal constant in the generated helper
     * class, which made it a one-line extraction for any static reader: read the constant,
     * XOR the fragments, done. The key is now derived at run time from the protection seed
     * and - when the deployment-secret binding is on - from the deployment secret, so the
     * artifact no longer contains it.</p>
     *
     * <p>The build-time overload takes the seed explicitly, because the obfuscator's own
     * copy of the runtime facade does not carry the injected seed yet.</p>
     */
    public static int fragKey(long seed) {
        Integer cached = FRAG_KEYS.get(seed);
        if (cached != null) return cached;
        byte[] material = new byte[8];
        for (int i = 0; i < 8; i++) material[i] = (byte) (seed >>> (8 * (7 - i)));
        byte[] digest = withSecret(FRAG_SECRET_DOMAIN, material);
        int key = ((digest[0] & 0xFF) << 8) | (digest[1] & 0xFF);
        if (FRAG_KEYS.size() < CACHE_LIMIT) FRAG_KEYS.put(seed, key);
        return key;
    }

    /**
     * The memoised fragment key of the injected seed.
     *
     * <p>P48: the generated fragment helper asks for this key <em>once per character</em>, so
     * the overload was on the hottest path in the artifact. It used to box the seed into a
     * {@code Long} and look it up in a map on every character; the value is now kept in a
     * plain {@code int} field together with the seed it was derived from.</p>
     *
     * <p>The three fields are published in the order key, seed, valid and read in the order
     * valid, seed, key, so a reader that sees the {@code valid} flag also sees the value it
     * belongs to.</p>
     */
    private static volatile int cachedFragKey;
    private static volatile long cachedFragKeySeed;
    private static volatile boolean cachedFragKeyValid;

    /** The run-time overload used by the generated helper: it reads the injected seed. */
    public static int fragKey() {
        long seed = AegisRuntime.seed();
        if (cachedFragKeyValid && seed == cachedFragKeySeed) return cachedFragKey;
        int key = fragKey(seed);
        cachedFragKey = key;
        cachedFragKeySeed = seed;
        cachedFragKeyValid = true;
        return key;
    }

    /**
     * Encrypts the boot record.
     *
     * <p>The record names the real entry point, so it is the one resource that must not be
     * readable without the deployment secret. It is authenticated (AES-GCM): the previous
     * single-byte XOR could be brute-forced over 256 candidates and yielded the protection
     * seed, which in turn unlocked every other derivation.</p>
     *
     * @return {@code nonce[12] || ciphertext || tag}
     */
    public static byte[] sealBootRecord(byte[] plain, long seed) {
        try {
            byte[] key = bootKey(seed);
            byte[] nonce = bootNonce(key, plain);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, nonce));
            byte[] sealed = cipher.doFinal(plain);
            byte[] out = new byte[nonce.length + sealed.length];
            System.arraycopy(nonce, 0, out, 0, nonce.length);
            System.arraycopy(sealed, 0, out, nonce.length, sealed.length);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("boot record cipher failure", e);
        }
    }

    /**
     * Decrypts and authenticates the boot record.
     *
     * @return the plaintext, or {@code null} when the record is absent, truncated or
     *         tampered with
     */
    public static byte[] openBootRecord(byte[] token, long seed) {
        try {
            if (token == null || token.length < 28) return null;
            byte[] key = bootKey(seed);
            byte[] nonce = Arrays.copyOfRange(token, 0, 12);
            byte[] sealed = Arrays.copyOfRange(token, 12, token.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, nonce));
            return cipher.doFinal(sealed);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The boot-record key: seed-derived, and deployment-secret-derived when bound.
     *
     * <p>The key is always a 32-byte SHA-256 output, so the AES-GCM cipher gets a valid key
     * length whether the deployment-secret binding is on or off. When the binding is on, the
     * secret is mixed into that digest, which is what makes the record unreadable without
     * it.</p>
     */
    private static byte[] bootKey(long seed) {
        long bound = bindEnvironment(seed);
        byte[] material = new byte[8];
        for (int i = 0; i < 8; i++) material[i] = (byte) (bound >>> (8 * (7 - i)));
        byte[] tag = BOOT_SECRET_DOMAIN.getBytes(StandardCharsets.US_ASCII);
        byte[] base = new byte[tag.length + material.length];
        System.arraycopy(tag, 0, base, 0, tag.length);
        System.arraycopy(material, 0, base, tag.length, material.length);
        return withSecret(BOOT_SECRET_DOMAIN, sha256(base));
    }

    /** Deterministic, nonzero nonce derived from the key and the plaintext. */
    private static byte[] bootNonce(byte[] key, byte[] plain) {
        byte[] material = new byte[key.length + plain.length];
        System.arraycopy(key, 0, material, 0, key.length);
        System.arraycopy(plain, 0, material, key.length, plain.length);
        byte[] nonce = Arrays.copyOf(sha256(material), 12);
        for (int i = 0; i < nonce.length; i++) {
            if (nonce[i] == 0) nonce[i] = (byte) 0x5A;
        }
        return nonce;
    }

    private static byte[] sha256(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (Exception e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }

    /**
     * Derive the 32-byte native root deterministically. When the nativebridge classes
     * are on the classpath, {@code NativeRoot.chachaMix} is used (JNI when the DLL is
     * loadable, exact Java fallback otherwise). The injected runtime does not ship
     * those classes, so it falls back to the identical inlined core below.
     */
    private static byte[] nativeRoot(long seed, String owner, int tier) {
        byte[] keyMaterial = sha256(seed + "|aegisj-native-key|" + owner + "|" + tier);
        byte[] nonce = Arrays.copyOf(
                sha256(seed + "|aegisj-native-nonce|" + owner + "|" + tier), 12);
        byte[] input = sha256(seed + "|aegisj-native-input|" + owner + "|" + tier);
        try {
            Class<?> facade = Class.forName("com.aegisj.nativebridge.NativeRoot");
            Method mix = facade.getMethod("chachaMix", byte[].class, byte[].class, byte[].class);
            Object result = mix.invoke(null, keyMaterial, nonce, input);
            if (result instanceof byte[] b && b.length == 32) return b;
        } catch (Throwable ignored) {
            // Expected inside a protected JAR: only com/aegisj/rt/** is injected.
        }
        return InlinedChaCha.mix(keyMaterial, nonce, input);
    }

    private static byte[] concat(byte[] a, byte[] b, byte[] c) {
        byte[] out = new byte[a.length + b.length + c.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        System.arraycopy(c, 0, out, a.length + b.length, c.length);
        return out;
    }

    /**
     * IV selection for {@code constants.nonzeroDerivedIv}. The derived branch is the
     * nonzero key-and-plaintext IV used by the original build; the other branch is a plain
     * zero IV. Both are stored in the token, so decryption is exact either way, but the
     * ciphertext bytes differ and the switch is visible in the emitted bytecode.
     */
    private static byte[] iv(byte[] key, byte[] payload) {
        if (!derivedIv) return new byte[12];
        byte[] m = Arrays.copyOf(key, 12);
        for (int i = 0; i < payload.length; i++) {
            m[i % m.length] ^= payload[i];
        }
        byte[] out = sha256(new String(m, StandardCharsets.ISO_8859_1) + "|iv");
        byte[] iv = Arrays.copyOf(out, 12);
        for (int i = 0; i < iv.length; i++) {
            if (iv[i] == 0) iv[i] = (byte) 0x5A; // guarantee nonzero
        }
        return iv;
    }

    /**
     * Algorithm-string selection for {@code constants.runtimeAlgorithmStrings}. The folded
     * branch emits one {@code LDC "AES/GCM/NoPadding"}; the runtime branch assembles the name
     * from fragments so no such constant-pool signature exists. Both produce identical
     * plaintext/ciphertext — the observable difference is the emitted bytecode.
     */
    private static String algorithmName() {
        if (!runtimeAlgorithmStrings) return "AES/GCM/NoPadding";
        return new StringBuilder().append("AE").append('S').append('/')
                .append("GC").append('M').append('/').append("No").append("Padding").toString();
    }

    private static byte[] aesGcm(byte[] data, byte[] key, byte[] iv, boolean encrypt) {
        try {
            String algo = algorithmName();
            java.security.Provider provider = java.security.Security.getProvider("SunJCE");
            Cipher c = provider == null
                    ? Cipher.getInstance(algo)
                    : Cipher.getInstance(algo, provider);
            c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            return c.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("cipher failure", e);
        }
    }

    private static byte[] rolling(byte[] data, byte[] key, boolean encrypt) {
        byte[] out = data.clone();
        int s = 0;
        for (byte k : key) s = (s + (k & 0xFF)) & 0xFF;
        for (int i = 0; i < out.length; i++) {
            int k = ((key[i % key.length] & 0xFF) + s + i * 31) & 0xFF;
            if (encrypt) {
                int v = (out[i] & 0xFF) ^ k;
                out[i] = (byte) (((v << 3) | (v >>> 5)) & 0xFF); // 8-bit rotate-left
            } else {
                int v = out[i] & 0xFF;
                int r = ((v >>> 3) | (v << 5)) & 0xFF; // 8-bit rotate-right
                out[i] = (byte) (r ^ k);
            }
        }
        return out;
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }

    /**
     * Bit-identical copy of com.aegisj.nativebridge.ChaCha20 kept inside the injectable
     * runtime package. The Injector only ships com/aegisj/rt/**, so the protected JAR
     * cannot reference the nativebridge facade; this copy lets the injected decryptor
     * compute exactly the same root as the build-time obfuscator.
     */
    private static final class InlinedChaCha {
        private static final int[] TAU = {
                0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
        };

        static byte[] mix(byte[] key, byte[] nonce, byte[] input) {
            byte[] out = new byte[input.length];
            int[] state = state(key, 0, nonce);
            byte[] block = new byte[64];
            int counter = 0;
            for (int offset = 0; offset < input.length; offset += 64) {
                state[12] = counter++;
                block(state, block);
                int n = Math.min(64, input.length - offset);
                for (int i = 0; i < n; i++) {
                    out[offset + i] = (byte) (input[offset + i] ^ block[i]);
                }
            }
            return out;
        }

        private static int[] state(byte[] key, int counter, byte[] nonce) {
            int[] s = new int[16];
            System.arraycopy(TAU, 0, s, 0, 4);
            for (int i = 0; i < 8; i++) {
                s[4 + i] = (key[4 * i] & 0xFF) | ((key[4 * i + 1] & 0xFF) << 8)
                        | ((key[4 * i + 2] & 0xFF) << 16) | ((key[4 * i + 3] & 0xFF) << 24);
            }
            s[12] = counter;
            for (int i = 0; i < 3; i++) {
                s[13 + i] = (nonce[4 * i] & 0xFF) | ((nonce[4 * i + 1] & 0xFF) << 8)
                        | ((nonce[4 * i + 2] & 0xFF) << 16) | ((nonce[4 * i + 3] & 0xFF) << 24);
            }
            return s;
        }

        private static void block(int[] state, byte[] out) {
            int[] w = state.clone();
            for (int round = 0; round < 10; round++) {
                qr(w, 0, 4, 8, 12);
                qr(w, 1, 5, 9, 13);
                qr(w, 2, 6, 10, 14);
                qr(w, 3, 7, 11, 15);
                qr(w, 0, 5, 10, 15);
                qr(w, 1, 6, 11, 12);
                qr(w, 2, 7, 8, 13);
                qr(w, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                int v = w[i] + state[i];
                out[4 * i] = (byte) v;
                out[4 * i + 1] = (byte) (v >>> 8);
                out[4 * i + 2] = (byte) (v >>> 16);
                out[4 * i + 3] = (byte) (v >>> 24);
            }
        }

        private static void qr(int[] w, int a, int b, int c, int d) {
            w[a] += w[b]; w[d] ^= w[a]; w[d] = rotl(w[d], 16);
            w[c] += w[d]; w[b] ^= w[c]; w[b] = rotl(w[b], 12);
            w[a] += w[b]; w[d] ^= w[a]; w[d] = rotl(w[d], 8);
            w[c] += w[d]; w[b] ^= w[c]; w[b] = rotl(w[b], 7);
        }

        private static int rotl(int x, int n) {
            return (x << n) | (x >>> (32 - n));
        }
    }
}
