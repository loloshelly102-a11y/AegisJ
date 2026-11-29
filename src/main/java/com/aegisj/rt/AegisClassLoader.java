package com.aegisj.rt;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureClassLoader;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Custom class loader for the packager tier (plan.md 3.2 / module I): class bytes are
 * stored encrypted-at-rest with AES-256-GCM (the cipher configured by
 * {@code packager.cipher}) in a resource and decrypted only at define time.
 *
 * <p>The token layout is {@code Base64URL(nonce[12] || GCM ciphertext+tag)} with no
 * padding (also defeats the HP888 {@code endsWith("==")} key search). The nonce is
 * deterministic per key/plaintext so builds remain reproducible, but is nonzero and
 * never reused across distinct plaintexts in practice.</p>
 *
 * <p>Multi-release payloads follow the same encryption contract. For each class the loader
 * selects the highest available release not newer than the running JVM, then falls back to the
 * base payload only when no supported release exists.</p>
 */
public final class AegisClassLoader extends SecureClassLoader {
    private static final int MIN_MULTI_RELEASE_VERSION = 9;
    private static final String PAYLOAD_PREFIX = "aegisj-payload/";
    private static final String MULTI_RELEASE_PREFIX = PAYLOAD_PREFIX + "mr/";

    /**
     * Number of iterated SHA-256 rounds in the payload key derivation.
     *
     * <p>The old derivation was a single SHA-256 over a printable formula, which an analyst
     * could copy in one line. The chain below costs 512 compressions per payload operation
     * and mixes in material that is not visible in a single class file.</p>
     */
    public static final int KDF_ROUNDS = 512;
    /** Domain separation string for the payload key derivation. */
    private static final byte[] KDF_DOMAIN =
            "aegisj-payload-v2".getBytes(StandardCharsets.UTF_8);
    /** Domain separation string for the neutral payload resource names. */
    private static final String PAYLOAD_NAME_DOMAIN = "aegisj-payload-name";

    /**
     * This class's half of the per-build salt used by the payload key derivation. The other
     * half lives in the runtime facade, so no single protector class reveals the full salt.
     */
    private static volatile long aegisj$loaderSaltA = 0L;
    private static volatile long aegisj$loaderSaltB = 0L;

    private final String keyOwner;
    private final long seed;

    public AegisClassLoader(ClassLoader parent, long seed, String keyOwner) {
        super(parent);
        this.seed = seed;
        this.keyOwner = keyOwner;
    }

    /**
     * Install this class's payload-salt half.
     *
     * @param half exactly 16 bytes
     */
    public static void aegisj$configureLoaderSaltHalf(byte[] half) {
        if (half == null || half.length != 16) {
            throw new IllegalArgumentException("loader salt half must be 16 bytes");
        }
        long a = 0L;
        long b = 0L;
        for (int i = 0; i < 8; i++) {
            a |= (half[i] & 0xFFL) << (8 * i);
            b |= (half[8 + i] & 0xFFL) << (8 * i);
        }
        aegisj$loaderSaltA = a;
        aegisj$loaderSaltB = b;
    }

    /** This class's 16-byte payload-salt half. */
    public static byte[] aegisj$loaderSaltHalf() {
        byte[] out = new byte[16];
        long a = aegisj$loaderSaltA;
        long b = aegisj$loaderSaltB;
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (a >>> (8 * i));
            out[8 + i] = (byte) (b >>> (8 * i));
        }
        return out;
    }

    /**
     * Encode a class payload. With {@code packager.archiveEncryption=true} this is the
     * AES-GCM token described in the class Javadoc; with the flag off it is plain Base64URL
     * of the class bytes, so flipping the flag is directly observable in the output JAR
     * (the decoded payload starts with CAFEBABE instead of a 12-byte nonce).
     */
    public static String encryptClassBytes(byte[] plain, long seed, String owner) {
        byte[] blob = CipherKit.isArchiveEncryption()
                ? crypt(plain, seed, owner, true)
                : plain;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(blob);
    }

    /**
     * Decrypt an at-rest token (Base64URL of {@code nonce[12] || ciphertext+tag}) into raw
     * bytes. Shared by the custom loader and by the hidden-class / VM-holder paths (ITEM G):
     * every encrypted-at-rest payload uses the same AES-GCM layout and key derivation, with a
     * distinct {@code owner} string separating application classes, hidden main classes and VM
     * holder classes.
     */
    public static byte[] decryptToken(byte[] tokenBytes, long seed, String owner) {
        requireInternalCaller();
        String token = new String(tokenBytes, StandardCharsets.UTF_8).trim();
        byte[] raw = Base64.getUrlDecoder().decode(token);
        return CipherKit.isArchiveEncryption() ? crypt(raw, seed, owner, false) : raw;
    }

    /** Convenience overload for a token already decoded to a String. */
    public static byte[] decryptToken(String token, long seed, String owner) {
        requireInternalCaller();
        byte[] raw = Base64.getUrlDecoder().decode(token.trim());
        return CipherKit.isArchiveEncryption() ? crypt(raw, seed, owner, false) : raw;
    }

    /**
     * Refuses a decryption requested from outside the protector's runtime.
     *
     * <p>Round 3 decrypted all 45 payload classes with a small driver that called
     * {@code decryptToken} directly — the method was public and checked nothing but the
     * deployment secret. The gate makes the API usable only from the runtime package (the
     * loader itself, the bootstrap, the hidden-class path) or from the build tool. An
     * external driver now has to re-implement the KDF.</p>
     *
     * @throws IllegalStateException when the caller is not part of the protector
     */
    private static void requireInternalCaller() {
        if (!CipherKit.internalCaller(AegisClassLoader.class.getPackageName())) {
            throw new IllegalStateException("reserved");
        }
    }

    /**
     * The resource name that holds the encrypted payload of one class.
     *
     * <p>The name is content-addressed: it contains neither the package nor the simple name
     * of the class. A protected JAR therefore does not reveal the application's package
     * structure through its own directory layout, and the loader can recompute the name
     * from the class it was asked to load.</p>
     *
     * @param internalName the obfuscated internal class name, e.g. {@code x1y2z/AbCdEf}
     * @return the resource path inside the JAR
     */
    public static String payloadResourceName(String internalName) {
        requireInternalCaller();
        String id = CipherKit.neutralPayloadId(PAYLOAD_NAME_DOMAIN, internalName);
        return PAYLOAD_PREFIX + id.substring(0, 2) + "/" + id.substring(2) + ".class";
    }

    /** The resource name that holds the encrypted multi-release payload of one class. */
    public static String multiReleaseResourceName(int version, String internalName) {
        String id = CipherKit.neutralPayloadId(PAYLOAD_NAME_DOMAIN, internalName);
        return MULTI_RELEASE_PREFIX + version + "/" + id.substring(0, 2) + "/"
                + id.substring(2) + ".class";
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        String internal = name.replace('.', '/');
        try {
            byte[] plain = readPayload(internal);
            if (plain == null) throw new ClassNotFoundException(name);
            return defineClass(name, plain, 0, plain.length);
        } catch (ClassNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new ClassNotFoundException(name, e);
        }
    }

    /**
     * Reads the highest multi-release variant supported by this JVM, falling back to the base
     * payload only when no such variant exists. A present but invalid selected token is an
     * error, never a reason to silently weaken loading by trying another release.
     */
    private byte[] readPayload(String internalName) throws IOException {
        int featureVersion = Runtime.version().feature();
        for (int version = featureVersion; version >= MIN_MULTI_RELEASE_VERSION; version--) {
            String resource = multiReleaseResourceName(version, internalName);
            try (InputStream in = getResourceAsStream(resource)) {
                if (in != null) {
                    return decryptToken(in.readAllBytes(), seed, keyOwner);
                }
            }
        }
        try (InputStream in = getResourceAsStream(payloadResourceName(internalName))) {
            return in == null ? null : decryptToken(in.readAllBytes(), seed, keyOwner);
        }
    }

    private static byte[] crypt(byte[] input, long seed, String owner, boolean encrypt) {
        try {
            byte[] key = derive(seed, owner);
            byte[] nonce;
            byte[] payload;
            if (encrypt) {
                nonce = nonce(key, input);
                payload = input;
            } else {
                if (input.length < 28) throw new IllegalArgumentException("short payload");
                nonce = Arrays.copyOfRange(input, 0, 12);
                payload = Arrays.copyOfRange(input, 12, input.length);
            }
            String algo = CipherKit.isRuntimeAlgorithmStrings()
                    ? new StringBuilder().append("AE").append('S').append('/')
                            .append("GC").append('M').append('/').append("No").append("Padding").toString()
                    : "AES/GCM/NoPadding";
            java.security.Provider provider = java.security.Security.getProvider("SunJCE");
            Cipher cipher = provider == null
                    ? Cipher.getInstance(algo)
                    : Cipher.getInstance(algo, provider);
            cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            byte[] result = cipher.doFinal(payload);
            if (!encrypt) return result;
            byte[] out = new byte[nonce.length + result.length];
            System.arraycopy(nonce, 0, out, 0, nonce.length);
            System.arraycopy(result, 0, out, nonce.length, result.length);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("archive cipher failure", e);
        }
    }

    /** Deterministic, nonzero 96-bit nonce derived from the key and the plaintext. */
    private static byte[] nonce(byte[] key, byte[] plain) {
        byte[] material = new byte[key.length + plain.length];
        System.arraycopy(key, 0, material, 0, key.length);
        System.arraycopy(plain, 0, material, key.length, plain.length);
        byte[] hash = sha256(material);
        byte[] nonce = Arrays.copyOf(hash, 12);
        for (int i = 0; i < nonce.length; i++) {
            if (nonce[i] == 0) nonce[i] = (byte) 0x5A;
        }
        return nonce;
    }

    /**
     * Derive the payload archive key.
     *
     * <p>The chain is:</p>
     * <pre>
     *   K1 = SHA-256(domain || seedBytes || owner || saltA || saltB || secret)
     *   K  = iterated SHA-256 over (K || counter), KDF_ROUNDS times
     * </pre>
     *
     * <p>{@code saltA} comes from the runtime facade and {@code saltB} from this class, so
     * neither protector class alone determines the key. {@code secret} is present only when
     * {@code packager.payloadSecret} is enabled; in that case the derivation fails closed
     * when the deployment secret is absent, because a key that does not depend on any
     * out-of-band material can always be recomputed from the artifact alone.</p>
     *
     * <p>The previous one-shot {@code SHA-256(seed|owner|loader|aes-gcm)} formula is gone and
     * no longer decrypts any payload.</p>
     */
    private static byte[] derive(long seed, String owner) {
        // Same environment binding as CipherKit constants, so a relocated JAR fails both
        // constant decryption and payload loading when the material no longer matches.
        long bound = CipherKit.bindEnvironment(seed);
        byte[] secret = CipherKit.payloadSecret();
        if (CipherKit.isPayloadSecretBinding() && secret == null) {
            throw new IllegalStateException("payload secret missing: set the '"
                    + CipherKit.ENV_PROPERTY + "' system property or the '"
                    + CipherKit.ENV_VARIABLE + "' environment variable");
        }
        byte[] saltA = AegisRuntime.aegisj$payloadSaltHalf();
        byte[] saltB = aegisj$loaderSaltHalf();
        byte[] seedBytes = new byte[8];
        for (int i = 0; i < 8; i++) {
            seedBytes[i] = (byte) (bound >>> (8 * (7 - i)));
        }
        byte[] ownerBytes = owner.getBytes(StandardCharsets.UTF_8);
        int secretLength = secret == null ? 0 : secret.length;
        byte[] material = new byte[KDF_DOMAIN.length + seedBytes.length + ownerBytes.length
                + saltA.length + saltB.length + secretLength];
        int at = 0;
        System.arraycopy(KDF_DOMAIN, 0, material, at, KDF_DOMAIN.length);
        at += KDF_DOMAIN.length;
        System.arraycopy(seedBytes, 0, material, at, seedBytes.length);
        at += seedBytes.length;
        System.arraycopy(ownerBytes, 0, material, at, ownerBytes.length);
        at += ownerBytes.length;
        System.arraycopy(saltA, 0, material, at, saltA.length);
        at += saltA.length;
        System.arraycopy(saltB, 0, material, at, saltB.length);
        at += saltB.length;
        if (secret != null) {
            System.arraycopy(secret, 0, material, at, secret.length);
        }

        byte[] key = sha256(material);
        for (int round = 0; round < KDF_ROUNDS; round++) {
            byte[] block = new byte[key.length + 4];
            System.arraycopy(key, 0, block, 0, key.length);
            block[key.length] = (byte) (round >>> 24);
            block[key.length + 1] = (byte) (round >>> 16);
            block[key.length + 2] = (byte) (round >>> 8);
            block[key.length + 3] = (byte) round;
            key = sha256(block);
        }
        return key;
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (Exception e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }
}
