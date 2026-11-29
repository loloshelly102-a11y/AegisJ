package com.aegisj.rt;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Runtime half of the anti-AI polymorphic string-decryption hardening.
 *
 * <p>{@link com.aegisj.module.CConstantEncryptor} emits opaque invokedynamic call sites into
 * application bytecode. The legacy entry points below remain for existing artifacts, while the
 * path taken, the argument order and the key derivation differ per envelope. The
 * per-call-site owner is <em>never</em> a constant LDC next to the call: it is rebuilt here from
 * the caller class name (obtained from {@code MethodHandles.lookup().lookupClass().getName()}
 * at the call site) plus the site ordinal and a shape variant. A script that lists ciphertext
 * and owner constants therefore finds nothing to list.</p>
 *
 * <p>The runtime seed is obtained through {@link AegisRuntime#seed()} (a single method whose
 * LDC is rewritten by {@code Injector}'s hide-seed pass), not through a public constant. The
 * caller identity is derived from a runtime {@code Class} capability rather than trusting a
 * String argument. New sites bind that class while linking and reject later calls from any
 * other class, including a same-named class loaded by another class loader.</p>
 *
 * <p>New call sites use one invokedynamic bootstrap and carry an authenticated binary envelope
 * containing the token and route metadata. Application methods therefore contain neither a
 * token LDC nor one of the five legacy route-shaped calls. Shape E uses a distinct key schedule
 * without imposing static bytecode order on runtime calls; replay resistance belongs to the
 * authenticated chain in {@link StatefulDecoder}.</p>
 *
 * <p>This class is a plain member of {@code com.aegisj/rt/}: the build-time encryptor copies its
 * compiled bytes into the protected JAR (the shared {@code Injector} list deliberately stays
 * untouched). The packager keeps all {@code com/aegisj/rt/**} classes cleartext, so the decoder
 * is present in every launch mode.</p>
 */
public final class PolymorphicDecoder {

    public static final String POISON = "\u0000aegisj\u0000";

    private static final Map<String, SiteBinding> SITE_CALLERS = new ConcurrentHashMap<>();
    private static final byte[] SITE_MAGIC = {0x41, 0x4A, 0x53, 0x02};
    private static final byte[] SITE_DOMAIN = "aegisj-site-v2".getBytes(StandardCharsets.US_ASCII);
    private static final int SITE_PREFIX_LENGTH = 17;
    private static final int SITE_MAC_LENGTH = 16;
    private static final int MAX_SITE_TOKEN_LENGTH = 1 << 20;
    private static final int MAX_SITE_ENVELOPE_LENGTH = 65535;

    /**
     * The parsed site envelopes, keyed by the envelope string.
     *
     * <p>P48: the envelope is a constant of the call site, so decoding it again on every
     * single read was pure waste: a Base64 decode, a length check and a fresh byte array
     * per encrypted-constant read. The parse is a pure function of the envelope string, so
     * the result is memoised. The table is bounded, so an artifact with a very large number
     * of distinct sites cannot grow it without limit.</p>
     */
    private static final Map<String, SiteEnvelope> ENVELOPES = new ConcurrentHashMap<>();

    /** The upper bound of the parsed-envelope table. */
    private static final int MAX_ENVELOPE_CACHE = 4096;

    private PolymorphicDecoder() {
    }

    private static long seed() {
        return AegisRuntime.seed();
    }

    /**
     * Normalise a runtime binary name (dots) to the internal name used at build time.
     * A class defined through {@code Lookup.defineHiddenClass} reports a runtime name with
     * a {@code /0x...} suffix; the build-time caller name has no such suffix, so strip it
     * before deriving the per-call-site key. Without this, hidden-class packaging makes
     * every caller-derived decryptor return poison.
     */
    private static String internal(String runtimeClassName) {
        if (runtimeClassName == null) return "";
        String name = runtimeClassName;
        int hidden = name.lastIndexOf('/');
        if (hidden >= 0 && name.substring(hidden + 1).startsWith("0x")) {
            name = name.substring(0, hidden);
        }
        return name.replace('.', '/');
    }

    private static String owner(String runtimeClassName, int ordinal, String variant) {
        return CipherKit.polymorphicOwner(internal(runtimeClassName), ordinal, variant, seed());
    }

    /** Encode the token and route metadata carried by an opaque invokedynamic call site. */
    public static String encodeSite(String token, String internalName, int ordinal,
                                    String variant, int dummy, long seed) {
        int shape = siteVariantCode(variant);
        if (token == null || internalName == null || ordinal < 0 || shape < 0) return null;
        byte[] tokenBytes = token.getBytes(StandardCharsets.UTF_8);
        if (tokenBytes.length == 0 || tokenBytes.length > MAX_SITE_TOKEN_LENGTH) return null;
        int rawLength = SITE_PREFIX_LENGTH + tokenBytes.length + SITE_MAC_LENGTH;
        int encodedLength = ((rawLength + 2) / 3) * 4;
        int remainder = rawLength % 3;
        if (remainder != 0) encodedLength -= 3 - remainder;
        if (encodedLength > MAX_SITE_ENVELOPE_LENGTH) return null;
        byte[] payload = new byte[SITE_PREFIX_LENGTH + tokenBytes.length];
        System.arraycopy(SITE_MAGIC, 0, payload, 0, SITE_MAGIC.length);
        payload[4] = (byte) shape;
        putInt(payload, 5, ordinal);
        putInt(payload, 9, dummy);
        putInt(payload, 13, tokenBytes.length);
        System.arraycopy(tokenBytes, 0, payload, SITE_PREFIX_LENGTH, tokenBytes.length);
        byte[] envelope = Arrays.copyOf(payload, payload.length + SITE_MAC_LENGTH);
        byte[] mac = siteMac(seed, internalName, payload, payload.length);
        System.arraycopy(mac, 0, envelope, payload.length, SITE_MAC_LENGTH);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(envelope);
    }

    /** Bind one authenticated envelope to its actual no-argument application call site. */
    public static CallSite siteBootstrap(MethodHandles.Lookup lookup, String name,
                                         MethodType type, String envelope) {
        try {
            if (!MethodType.methodType(String.class).equals(type)) {
                throw new IllegalArgumentException("Unsupported polymorphic site type");
            }
            Class<?> caller = lookup.lookupClass();
            SiteEnvelope site = parseEnvelope(envelope);
            Object capability = bindSite(envelope, caller, site);
            MethodType targetType = MethodType.methodType(String.class, Class.class, String.class, Object.class);
            MethodHandle target = lookup.findStatic(PolymorphicDecoder.class, "decodeSite", targetType);
            return new ConstantCallSite(MethodHandles.insertArguments(
                    target, 0, caller, envelope, capability));
        } catch (Throwable t) {
            throw new RuntimeException("aegisj polymorphic site link", t);
        }
    }

    private static Object bindSite(String envelope, Class<?> caller, SiteEnvelope site) {
        if (site == null || !siteMatchesCaller(site, internal(caller.getName()), seed())) return null;
        String callerName = internal(caller.getName());
        SiteBinding binding = SITE_CALLERS.computeIfAbsent(envelope,
                ignored -> new SiteBinding(caller.getClassLoader(), callerName, site));
        return binding.add(caller, callerName);
    }

    /** Single opaque entry point used by newly emitted polymorphic call sites. */
    public static String decodeSite(Class<?> boundCaller, String envelope, Object capability) {
        try {
            if (boundCaller == null) return POISON;
            // P48: one map lookup, not two. The binding already carries the parsed envelope
            // and the caller's internal name, both of which are fixed for the lifetime of
            // the call site.
            SiteBinding binding = SITE_CALLERS.get(envelope);
            if (binding == null || !binding.matches(boundCaller, capability)) return POISON;
            SiteEnvelope site = binding.site;
            String callerInternal = binding.callerName;
            Class<?> runtimeCaller = boundCaller;
            CipherKit.CallContext context = null;
            if (!runtimeCaller.isHidden()) {
                // P48: one stack walk per read. The context carries the external caller, the
                // reflective-entry flag and the bootstrap flag, so both the identity check
                // and the strict trusted-caller check reuse it instead of walking again.
                context = CipherKit.callerContext(PolymorphicDecoder.class);
                Class<?> stackCaller = context == null ? null : context.caller;
                if (stackCaller != boundCaller) return POISON;
                runtimeCaller = stackCaller;
            }
            if (!siteMatchesCaller(site, callerInternal, seed())) return POISON;

            String variant = siteVariant(site.shape);
            int effectiveOrdinal = site.shape == 2
                    ? site.ordinal ^ (site.dummy * 0x9E3779B1) : site.ordinal;
            return dec(runtimeCaller, site, callerInternal, effectiveOrdinal, variant, true,
                    context);
        } catch (Throwable t) {
            return POISON;
        }
    }

    private static SiteEnvelope parseEnvelope(String envelope) {
        if (envelope == null || envelope.length() > MAX_SITE_ENVELOPE_LENGTH) return null;
        SiteEnvelope cached = ENVELOPES.get(envelope);
        if (cached != null) return cached;
        final byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(envelope);
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (raw.length < SITE_PREFIX_LENGTH + SITE_MAC_LENGTH) return null;
        for (int i = 0; i < SITE_MAGIC.length; i++) {
            if (raw[i] != SITE_MAGIC[i]) return null;
        }
        int shape = raw[4] & 0xFF;
        int ordinal = readInt(raw, 5);
        int dummy = readInt(raw, 9);
        int tokenLength = readInt(raw, 13);
        if (ordinal < 0 || tokenLength <= 0 || tokenLength > MAX_SITE_TOKEN_LENGTH
                || raw.length != SITE_PREFIX_LENGTH + tokenLength + SITE_MAC_LENGTH
                || siteVariant(shape) == null) return null;
        SiteEnvelope parsed = new SiteEnvelope(raw, shape, ordinal, dummy, tokenLength);
        if (ENVELOPES.size() < MAX_ENVELOPE_CACHE) ENVELOPES.put(envelope, parsed);
        return parsed;
    }

    /**
     * The site MAC verdict.
     *
     * <p>P48: the verdict is a pure function of the envelope payload, the caller identity,
     * the protection seed and the deployment secret. It used to be recomputed on every
     * read, which cost two SHA-256 digests (and two native digest contexts) per encrypted
     * constant. The verdict is therefore memoised per envelope, keyed by the caller, the
     * seed and the runtime's cache epoch - the epoch moves when the deployment material
     * is reconfigured, so a stale verdict can never survive a reconfiguration.</p>
     */
    private static boolean siteMatchesCaller(SiteEnvelope site, String caller, long seed) {
        // P48: the verdict is memoised in plain fields instead of a table keyed by a freshly
        // formatted string. A string key per read was a measurable part of the remaining cost.
        int epoch = CipherKit.cacheEpoch();
        if (site.macEpoch == epoch && site.macSeed == seed && caller.equals(site.macCaller)) {
            return site.macOk;
        }
        byte[] expectedMac = siteMac(seed, caller, site.raw, site.payloadLength);
        byte[] actualMac = Arrays.copyOfRange(site.raw, site.payloadLength, site.raw.length);
        boolean result = MessageDigest.isEqual(expectedMac, actualMac);
        // Published in the order value, then epoch: a reader that sees the new epoch also
        // sees the value that belongs to it.
        site.macCaller = caller;
        site.macSeed = seed;
        site.macOk = result;
        site.macEpoch = epoch;
        return result;
    }

    private static final class SiteBinding {
        final ClassLoader loader;
        final String callerName;
        final SiteEnvelope site;
        final Map<Class<?>, Object> capabilities = new ConcurrentHashMap<>();

        SiteBinding(ClassLoader loader, String callerName, SiteEnvelope site) {
            this.loader = loader;
            this.callerName = callerName;
            this.site = site;
        }

        Object add(Class<?> caller, String callerName) {
            if (caller.getClassLoader() != loader || !this.callerName.equals(callerName)) return null;
            Object capability = new Object();
            Object existing = capabilities.putIfAbsent(caller, capability);
            return existing == null ? capability : existing;
        }

        boolean matches(Class<?> caller, Object capability) {
            return caller != null && capability != null && caller.getClassLoader() == loader
                    && capabilities.get(caller) == capability;
        }
    }

    private static final class SiteEnvelope {
        final byte[] raw;
        final int shape;
        final int ordinal;
        final int dummy;
        final int tokenLength;
        final int payloadLength;
        /** The decrypted token; a pure function of the envelope, so it is computed once. */
        final String token;
        /**
         * P48: the memoised site-MAC verdict. The MAC is a pure function of the payload, the
         * caller, the protection seed and the deployment secret, so it is computed once per
         * (caller, seed, epoch) instead of on every encrypted-constant read - it used to cost
         * two SHA-256 digests per read.
         */
        volatile String macCaller;
        volatile long macSeed;
        volatile boolean macOk;
        volatile int macEpoch = -1;
        /**
         * P48: the memoised plaintext. Same purity argument; {@code plainEpoch} is written
         * last so a reader that sees it also sees a matching plaintext.
         */
        volatile long plainSeed;
        volatile String plain;
        volatile int plainEpoch = -1;

        SiteEnvelope(byte[] raw, int shape, int ordinal, int dummy, int tokenLength) {
            this.raw = raw;
            this.shape = shape;
            this.ordinal = ordinal;
            this.dummy = dummy;
            this.tokenLength = tokenLength;
            this.payloadLength = SITE_PREFIX_LENGTH + tokenLength;
            this.token = new String(raw, SITE_PREFIX_LENGTH, tokenLength, StandardCharsets.UTF_8);
        }
    }

    private static int siteVariantCode(String variant) {
        if (variant == null) return -1;
        return switch (variant) {
            case "A" -> 0;
            case "B" -> 1;
            case "C" -> 2;
            case "D0" -> 3;
            case "D1" -> 4;
            case "E" -> 5;
            default -> -1;
        };
    }

    private static String siteVariant(int shape) {
        return switch (shape) {
            case 0 -> "A";
            case 1 -> "B";
            case 2 -> "C";
            case 3 -> "D0";
            case 4 -> "D1";
            case 5 -> "E";
            default -> null;
        };
    }

    /**
     * The site MAC: binds a call site to its owner class, the protection seed and the
     * deployment secret.
     *
     * <p>The secret is part of the MAC input, so a site token that was recorded from a
     * running application cannot be transplanted into another deployment, and - more
     * importantly - the MAC cannot be recomputed from the artifact alone.</p>
     */
    private static byte[] siteMac(long seed, String caller, byte[] payload, int length) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(SITE_DOMAIN);
            md.update(SITE_MAGIC);
            for (int i = 0; i < 8; i++) md.update((byte) (seed >>> (i * 8)));
            md.update(caller.getBytes(StandardCharsets.UTF_8));
            md.update(payload, 0, length);
            byte[] digest = md.digest();
            byte[] secret = CipherKit.payloadSecret();
            if (secret == null) {
                if (CipherKit.isPayloadSecretBinding()) return new byte[SITE_MAC_LENGTH];
                return Arrays.copyOf(digest, SITE_MAC_LENGTH);
            }
            byte[] material = new byte[secret.length + digest.length];
            System.arraycopy(secret, 0, material, 0, secret.length);
            System.arraycopy(digest, 0, material, secret.length, digest.length);
            return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(material),
                    SITE_MAC_LENGTH);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }

    private static void putInt(byte[] out, int offset, int value) {
        out[offset] = (byte) (value >>> 24);
        out[offset + 1] = (byte) (value >>> 16);
        out[offset + 2] = (byte) (value >>> 8);
        out[offset + 3] = (byte) value;
    }

    private static int readInt(byte[] in, int offset) {
        return ((in[offset] & 0xFF) << 24) | ((in[offset + 1] & 0xFF) << 16)
                | ((in[offset + 2] & 0xFF) << 8) | (in[offset + 3] & 0xFF);
    }

    private static String dec(String token, String runtimeClassName, int ordinal, String variant) {
        if (token == null || runtimeClassName == null) return POISON;
        CipherKit.CallContext context = CipherKit.callerContext(PolymorphicDecoder.class);
        Class<?> stackCaller = context == null ? null : context.caller;
        if (stackCaller == null
                || !internal(stackCaller.getName()).equals(internal(runtimeClassName))) {
            return POISON;
        }
        return dec(stackCaller, token, ordinal, variant, false, context);
    }

    /**
     * The decryption core.
     *
     * <p>{@code context} is the stack context the caller already resolved. P48: the caller
     * identity used to be looked up again here, which cost a second (and, in strict mode, a
     * third) full stack walk per encrypted-constant read. The identity cannot have changed
     * between the two lookups: both frames belong to this class, so both walks skip them and
     * report the same external caller.</p>
     */
    private static String dec(Class<?> runtimeCaller, String token, int ordinal,
                              String variant, boolean bound, CipherKit.CallContext context) {
        if (runtimeCaller == null) return POISON;
        if (!(bound && runtimeCaller.isHidden())) {
            // The strict check only decides the outcome in strict mode; in the default mode
            // it is pure overhead, so it is not evaluated there.
            if (AegisRuntime.strict()) {
                boolean trusted = bound
                        ? CipherKit.isTrustedCaller(context, runtimeCaller)
                        : CipherKit.trustedCallerContext(PolymorphicDecoder.class);
                if (!trusted) return POISON;
            }
            if (context == null || context.caller != runtimeCaller) return POISON;
        }
        return CipherKit.decryptString(token, seed(), owner(runtimeCaller.getName(), ordinal, variant),
                CipherKit.TIER_STRONG);
    }

    /**
     * The decryption of an opaque site.
     *
     * <p>P48: the plaintext of a site is a pure function of the envelope, the caller
     * identity, the protection seed and the deployment secret, so it is memoised per
     * envelope. Before this, every read re-derived the per-call-site key owner (a string
     * hash over the caller name), re-keyed the cipher cache (a fresh cache-key string) and
     * looked the plaintext up again.</p>
     */
    private static String dec(Class<?> runtimeCaller, SiteEnvelope site, String callerInternal,
                              int ordinal, String variant, boolean bound,
                              CipherKit.CallContext context) {
        if (runtimeCaller == null) return POISON;
        // The security checks always run; only the expensive crypto is memoised.
        if (!(bound && runtimeCaller.isHidden())) {
            if (AegisRuntime.strict()) {
                boolean trusted = bound
                        ? CipherKit.isTrustedCaller(context, runtimeCaller)
                        : CipherKit.trustedCallerContext(PolymorphicDecoder.class);
                if (!trusted) return POISON;
            }
            if (context == null || context.caller != runtimeCaller) return POISON;
        }
        long currentSeed = seed();
        int epoch = CipherKit.cacheEpoch();
        if (site.plainEpoch == epoch && site.plainSeed == currentSeed && site.plain != null) {
            return site.plain;
        }
        String owner = CipherKit.polymorphicOwner(callerInternal, ordinal, variant, currentSeed);
        String plain = CipherKit.decryptString(site.token, currentSeed, owner, CipherKit.TIER_STRONG);
        site.plainSeed = currentSeed;
        site.plain = plain;
        site.plainEpoch = epoch;
        return plain;
    }

    // --- shape A: direct static call ---------------------------------------

    /** Shape A — a plain static call; the salt is still runtime-derived, not an LDC. */
    public static String direct(String runtimeClassName, String token, int ordinal) {
        return dec(token, runtimeClassName, ordinal, "A");
    }

    // --- shape B: two-hop invokedynamic through this bootstrap -------------

    /** Shape B target, reached only through {@link #indyBootstrap}. */
    public static String indyTarget(String runtimeClassName, String token, int ordinal) {
        return dec(token, runtimeClassName, ordinal, "B");
    }

    /**
     * Bootstrap for the indy shape. The lookup belongs to the application caller, so linking a
     * public static target is legal from the protected JAR's custom class loader as well.
     */
    public static CallSite indyBootstrap(MethodHandles.Lookup lookup, String name, MethodType type) {
        try {
            MethodHandle target = lookup.findStatic(PolymorphicDecoder.class, "indyTarget", type);
            return new ConstantCallSite(target);
        } catch (Throwable t) {
            throw new RuntimeException("aegisj polymorphic indy link", t);
        }
    }

    // --- shape C: generated helper with a dummy parameter / mutated key ----

    /**
     * Shape C — the application helper passes an extra dummy int; it mutates the ordinal, so
     * the derived key schedule differs from every other shape.
     */
    public static String helper(String runtimeClassName, String token, int ordinal, int dummy) {
        int mutatedOrdinal = ordinal ^ (dummy * 0x9E3779B1);
        return dec(token, runtimeClassName, mutatedOrdinal, "C");
    }

    // --- shape D: reflective call with a runtime-built method name ---------

    public static String decodeR0(String runtimeClassName, String token, int ordinal) {
        return dec(token, runtimeClassName, ordinal, "D0");
    }

    public static String decodeR1(String runtimeClassName, String token, int ordinal) {
        return dec(token, runtimeClassName, ordinal, "D1");
    }

    /**
     * Shape D — the call site assembles the target name at runtime (e.g. {@code "decodeR" + n})
     * and this method resolves it through reflection, leaving no symbolic decryptor reference.
     */
    public static String reflective(String runtimeClassName, String token, int ordinal,
                                    String methodName) {
        try {
            Method m = PolymorphicDecoder.class.getMethod(methodName,
                    String.class, String.class, int.class);
            return (String) m.invoke(null, runtimeClassName, token, Integer.valueOf(ordinal));
        } catch (Throwable t) {
            return POISON;
        }
    }

    // --- shape E: distinct key schedule ------------------------------------

    /** Shape E retains a separate key schedule without assuming runtime bytecode order. */
    public static String sequence(String runtimeClassName, String token, int ordinal) {
        return dec(token, runtimeClassName, ordinal, "E");
    }

    // --- decoy support ------------------------------------------------------

    /**
     * Unreachable decoy calls pass a plausible-but-wrong literal (e.g. "license accepted")
     * through here. The method deliberately returns it unchanged: a decompiler reader sees a
     * decryptor-shaped call next to an attractive string and picks the wrong branch.
     */
    public static String decoy(String value) {
        return value;
    }
}
