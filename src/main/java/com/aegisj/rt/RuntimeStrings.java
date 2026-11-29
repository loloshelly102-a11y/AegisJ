package com.aegisj.rt;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Seed-keyed string decode for the injected runtime.
 *
 * <p>The build replaces readable runtime literals with URL-safe Base64 tokens; the key is the
 * per-build protection seed mixed with {@code AegisRuntime.seed()}, so two builds share no
 * token. This is a cost raiser, not a cryptographic boundary: the decoder is in the artifact.
 * It removes the plaintext KDF domains, resource labels and failure messages that a static
 * reader can otherwise grep for.</p>
 */
public final class RuntimeStrings {

    private RuntimeStrings() {
    }

    public static String d(String token) {
        if (token == null || token.isEmpty()) return token;
        byte[] data = Base64.getUrlDecoder().decode(token);
        long key = AegisRuntime.seed() ^ 0x9E3779B97F4A7C15L;
        for (int i = 0; i < data.length; i++) {
            data[i] ^= (byte) (key >>> ((i & 7) * 8));
        }
        return new String(data, StandardCharsets.UTF_8);
    }

    /** Build-time projection; the artifact only needs {@link #d(String)}. */
    public static String e(String plain, long seed) {
        byte[] data = plain.getBytes(StandardCharsets.UTF_8);
        long key = seed ^ 0x9E3779B97F4A7C15L;
        for (int i = 0; i < data.length; i++) {
            data[i] ^= (byte) (key >>> ((i & 7) * 8));
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}
