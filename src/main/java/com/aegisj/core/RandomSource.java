package com.aegisj.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Random;

/**
 * Deterministic randomness derived from the build seed. Every pass, class and method gets
 * its own independent stream so pass order changes do not perturb other passes — a
 * prerequisite for the "deterministic/incremental builds" goal in plan.md section 2.
 */
public final class RandomSource {
    private final long buildSeed;

    public RandomSource(long buildSeed) {
        this.buildSeed = buildSeed;
    }

    public Random forPass(String passId) {
        return new Random(mix(buildSeed, passId));
    }

    public Random forPass(String passId, String owner) {
        return new Random(mix(mix(buildSeed, passId), owner));
    }

    public Random forMember(String passId, String owner, String name, String desc) {
        return new Random(mix(mix(mix(buildSeed, passId), owner), name + desc));
    }

    /** Stable 64-bit mix (Murmur3 finalizer style) of a seed and a string. */
    public static long mix(long seed, String value) {
        long h = seed ^ 0x9E3779B97F4A7C15L;
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            h ^= b & 0xFFL;
            h *= 0xFF51AFD7ED558CCDL;
            h ^= h >>> 33;
        }
        h ^= h >>> 33;
        h *= 0xC4CEB9FE1A85EC53L;
        h ^= h >>> 33;
        return h;
    }

    /** Random 128-bit build tag used for canaries and per-build keys. */
    public byte[] buildTag() {
        Random r = new Random(mix(buildSeed, "aegisj-build-tag"));
        byte[] tag = new byte[16];
        r.nextBytes(tag);
        return tag;
    }

    /**
     * A non-invertible, per-build tag derived from a seed.
     *
     * <p>Markers embedded in the artifact must identify the build without publishing the
     * seed itself. {@link #mix(long, String)} is a bijection on 64 bits, so its output can
     * be inverted back to the seed; a truncated SHA-256 digest cannot. The tag is therefore
     * a digest of the seed and a domain string, which keeps the marker's per-build identity
     * while removing the seed from the artifact.</p>
     *
     * @param seed   the seed to derive from
     * @param domain separation string, so two markers never share a tag
     * @return sixteen lowercase hex characters
     */
    public static String buildTag(long seed, String domain) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(domain.getBytes(StandardCharsets.UTF_8));
            byte[] bytes = new byte[8];
            for (int i = 0; i < 8; i++) bytes[i] = (byte) (seed >>> (8 * (7 - i)));
            md.update(bytes);
            byte[] digest = md.digest();
            StringBuilder hex = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                hex.append(Character.forDigit((digest[i] >>> 4) & 0xF, 16));
                hex.append(Character.forDigit(digest[i] & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-256", e);
        }
    }
}
