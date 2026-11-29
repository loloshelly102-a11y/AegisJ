package com.aegisj.nativebridge;

/**
 * Pure-Java RFC 8439 ChaCha20 fallback for {@link NativeRoot}.
 *
 * <p>This is deliberately bit-identical to the ChaCha20 core in
 * {@code native/aegisj_native.c}. The native library and this implementation must
 * produce the same bytes for every (key, nonce, input) triple; {@code NativeRoot}'s
 * self-test asserts that on every run. Because the fallback is exact, the build-time
 * obfuscator and the injected runtime derive identical keys whether or not the DLL is
 * present on either side — no runtime state is mixed into the key root.</p>
 */
public final class ChaCha20 {
    private static final int[] TAU = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
    };

    private ChaCha20() {
    }

    /** ChaCha20 stream with the initial 32-bit block counter set to zero. */
    public static byte[] chachaMix(byte[] key, byte[] nonce, byte[] input) {
        validate(key, nonce);
        if (input == null) throw new IllegalArgumentException("input must not be null");
        byte[] out = new byte[input.length];
        int[] state = newState(key, 0, nonce);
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

    /** One 64-byte RFC 8439 keystream block with an explicit counter (for test vectors). */
    public static byte[] chachaBlock(byte[] key, int counter, byte[] nonce) {
        validate(key, nonce);
        int[] state = newState(key, counter, nonce);
        byte[] out = new byte[64];
        block(state, out);
        return out;
    }

    private static void validate(byte[] key, byte[] nonce) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("ChaCha20 key must be exactly 32 bytes");
        }
        if (nonce == null || nonce.length != 12) {
            throw new IllegalArgumentException("ChaCha20 nonce must be exactly 12 bytes");
        }
    }

    private static int[] newState(byte[] key, int counter, byte[] nonce) {
        int[] s = new int[16];
        System.arraycopy(TAU, 0, s, 0, 4);
        for (int i = 0; i < 8; i++) s[4 + i] = le32(key, 4 * i);
        s[12] = counter;
        for (int i = 0; i < 3; i++) s[13 + i] = le32(nonce, 4 * i);
        return s;
    }

    private static void block(int[] state, byte[] out) {
        int[] w = state.clone();
        for (int round = 0; round < 10; round++) {
            // column rounds
            qr(w, 0, 4, 8, 12);
            qr(w, 1, 5, 9, 13);
            qr(w, 2, 6, 10, 14);
            qr(w, 3, 7, 11, 15);
            // diagonal rounds
            qr(w, 0, 5, 10, 15);
            qr(w, 1, 6, 11, 12);
            qr(w, 2, 7, 8, 13);
            qr(w, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            put32(out, 4 * i, w[i] + state[i]);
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

    private static int le32(byte[] b, int i) {
        return (b[i] & 0xFF)
                | ((b[i + 1] & 0xFF) << 8)
                | ((b[i + 2] & 0xFF) << 16)
                | ((b[i + 3] & 0xFF) << 24);
    }

    private static void put32(byte[] out, int i, int v) {
        out[i] = (byte) v;
        out[i + 1] = (byte) (v >>> 8);
        out[i + 2] = (byte) (v >>> 16);
        out[i + 3] = (byte) (v >>> 24);
    }
}
