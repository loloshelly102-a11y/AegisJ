package com.aegisj.rt;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * ITEM I — stateful/order-dependent decoding, a cross-class checksum chain and a whole-JAR
 * digest (plan.md §3.4 remaining gaps #1, #2 and #5).
 *
 * <p>This class is pure Java with no ASM/AegisJ build-time dependency, so — like
 * {@link CipherKit} — its compiled bytes can be embedded verbatim into a protected JAR.
 * It holds three independent defenses:</p>
 *
 * <ol>
 *   <li><b>Stateful decoder.</b> {@link #decode(String, String)} verifies a commitment to the owner's current secret chain before decrypting, then advances that chain only after ciphertext authentication succeeds.</li>
 *   <li><b>Cross-class checksum chain.</b> Class A embeds the digest of B, B of C, C of A.
 *       Each class {@code <clinit>} calls {@link #chain(String, String)}; verification
 *       re-reads the class bytes, normalizes the embedded digests and checks the whole
 *       cycle. Stripping one {@code <clinit>} removes a required link, so the remaining
 *       classes cannot rebuild the registry on their own.</li>
 *   <li><b>Whole-JAR digest.</b> A SHA-256 over sorted ZIP entry names and bytes. The
 *       expected value is embedded as a resource and in a generated class; adding or
 *       changing any entry changes the digest and is detected by {@link #verifyJarDigest(Path)}.</li>
 * </ol>
 *
 * <p>Replay state has no production reset or rewind entry point. Test harnesses isolate their
 * state through reflection rather than shipping an attacker-callable reset API.</p>
 */
public final class StatefulDecoder {

    /** Returned instead of plaintext whenever state, order or tag validation fails. */
    public static final String POISON = "\u0000aegisj-state-poison\u0000";

    /** Digests are embedded as 64 hex characters; normalized back to this fill for hashing. */
    public static final String CHAIN_PLACEHOLDER = "0000000000000000000000000000000000000000000000000000000000000000";

    private static final long JAR_DIGEST_NAME_SEED = 0xC0FFEE1234L;

    /** Exact generated digest resource excluded from its own digest computation. */
    public static final String JAR_DIGEST_RESOURCE = digestResourceName();
    /** Exact generated installer class excluded from its own digest computation. */
    public static final String JAR_DIGEST_CLASS = digestInstallerName();

    private static String digestResourceName() {
        return "META-INF/" + neutralWord(JAR_DIGEST_NAME_SEED, "jar.digest") + ".sha256";
    }

    private static String digestInstallerName() {
        return "x" + neutralWord(JAR_DIGEST_NAME_SEED, "jar.digest.class");
    }

    /** Same mix as JarWriter.StructurePlan.word so the established layout stays stable. */
    private static String neutralWord(long seed, String salt) {
        long h = seed ^ 0x9E3779B97F4A7C15L;
        for (int i = 0; i < salt.length(); i++) {
            h ^= salt.charAt(i);
            h *= 0x100000001B3L;
        }
        h ^= h >>> 33;
        h *= 0xff51afd7ed558ccdL;
        h ^= h >>> 33;
        h *= 0xc4ceb9fe1a85ec53L;
        h ^= h >>> 33;
        return "x" + Long.toUnsignedString(h, 36);
    }

    // --- stateful decoder state -------------------------------------------

    private static final int MAX_STATEFUL_TOKEN_LENGTH = 1 << 20;
    private static final Object SEQUENCE_LOCK = new Object();
    private static final ConcurrentHashMap<String, byte[]> SEQUENCE_CHAINS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Integer> NONCES = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, String> CHAIN = new ConcurrentHashMap<>();
    private static final Set<String> PENDING_OWNERS = ConcurrentHashMap.newKeySet();
    private static volatile boolean armed;
    private static volatile boolean statefulEnabled = true;
    private static volatile long sequenceSeed = AegisRuntime.seed();
    private static volatile String expectedJarDigest;

    private StatefulDecoder() {
    }

    // --- configuration (mirrors Config.constants.statefulDecoders) --------

    /** Legacy explicit-seed overload retained for direct-pass callers and tests. */
    public static void configure(long seed, boolean stateful) {
        synchronized (SEQUENCE_LOCK) {
            if (armed) return;
            sequenceSeed = seed;
            statefulEnabled = stateful;
        }
    }

    /** Configure emitted no-seed call sites from the runtime protection seed. */
    public static void configure(boolean stateful) {
        configure(AegisRuntime.seed(), stateful);
    }

    public static boolean isStatefulEnabled() {
        return statefulEnabled;
    }

    public static long sequenceSeed() {
        return sequenceSeed;
    }

    /** Startup-only initializer; the first armed owner's chain cannot be re-armed. */
    public static void armSequence(long seed, String owner) {
        synchronized (SEQUENCE_LOCK) {
            if (armed || owner == null) return;
            sequenceSeed = seed;
            armed = true;
            activateLocked(owner);
            for (String pending : PENDING_OWNERS) activateLocked(pending);
            PENDING_OWNERS.clear();
        }
    }

    /** Runtime-seed overload used by generated code that carries no raw seed operand. */
    public static void armSequence(String owner) {
        armSequence(AegisRuntime.seed(), owner);
    }

    /** Seed another owner, remembering early initializers until the sequence is armed. */
    public static void activate(String owner) {
        synchronized (SEQUENCE_LOCK) {
            if (owner == null) return;
            if (!armed) {
                PENDING_OWNERS.add(owner);
                return;
            }
            activateLocked(owner);
        }
    }

    private static void activateLocked(String owner) {
        SEQUENCE_CHAINS.putIfAbsent(owner,
                CipherKit.statefulInitialChain(sequenceSeed, owner));
        NONCES.putIfAbsent(owner, CipherKit.statefulNonce(sequenceSeed, owner));
    }

    public static boolean isArmed() {
        return armed;
    }

    /** Current diagnostic nonce of an owner. */
    public static Integer currentNonce(String owner) {
        if (owner == null) return null;
        synchronized (SEQUENCE_LOCK) {
            return NONCES.get(owner);
        }
    }

    /** Decode only a committed, authenticated token at the owner's current chain position. */
    public static String decode(String token, String owner) {
        try {
            if (token == null || owner == null || token.length() > MAX_STATEFUL_TOKEN_LENGTH) {
                return POISON;
            }
            byte[] raw = Base64.getUrlDecoder().decode(token);
            if (raw.length < CipherKit.STATEFUL_HEADER_LENGTH
                    || raw[0] != 0x41 || raw[1] != 0x53
                    || raw[2] != CipherKit.STATEFUL_VERSION) {
                return POISON;
            }
            int mode = raw[3] & 0xFF;
            if (mode > 1) return POISON;
            byte[] expectedTag = Arrays.copyOfRange(raw, 4, 8);
            byte[] commitment = Arrays.copyOfRange(raw, 8,
                    8 + CipherKit.STATEFUL_COMMITMENT_LENGTH);
            byte[] ct = Arrays.copyOfRange(raw, CipherKit.STATEFUL_HEADER_LENGTH, raw.length);

            synchronized (SEQUENCE_LOCK) {
                boolean stateful = mode == 1;
                if (stateful != statefulEnabled) return POISON;
                long seed = sequenceSeed;
                if (!stateful) {
                    String plain = decryptAuthenticated(expectedTag, commitment, ct,
                            CipherKit.statefulInitialChain(seed, owner), owner, seed, false);
                    return plain == null ? POISON : plain;
                }
                if (!armed) return POISON;
                byte[] chain = SEQUENCE_CHAINS.get(owner);
                Integer currentNonce = NONCES.get(owner);
                if (chain == null || currentNonce == null) return POISON;
                String plain = decryptAuthenticated(expectedTag, commitment, ct,
                        chain, owner, seed, true);
                if (plain == null) return POISON;
                byte[] nextChain = CipherKit.statefulNextChain(chain, seed, owner);
                int nonce = (currentNonce + CipherKit.statefulStride(seed, owner)) & 0x7FFFFFFF;
                SEQUENCE_CHAINS.put(owner, nextChain);
                NONCES.put(owner, nonce);
                return plain;
            }
        } catch (Throwable t) {
            return POISON;
        }
    }

    private static String decryptAuthenticated(byte[] expectedTag, byte[] commitment,
                                               byte[] ciphertext, byte[] chain,
                                               String owner, long seed, boolean stateful) {
        byte[] expectedCommitment = CipherKit.statefulCommitment(
                chain, owner, seed, stateful, ciphertext);
        if (!CipherKit.constantTimeEquals(expectedCommitment, commitment)) return null;
        byte[] ks = CipherKit.statefulKeystream(chain, owner, seed, stateful, ciphertext.length);
        byte[] plain = new byte[ciphertext.length];
        for (int i = 0; i < ciphertext.length; i++) {
            plain[i] = (byte) (ciphertext[i] ^ ks[i]);
        }
        byte[] actualTag = CipherKit.statefulTag(ciphertext, chain, owner, seed, stateful);
        return CipherKit.constantTimeEquals(actualTag, expectedTag)
                ? new String(plain, StandardCharsets.UTF_8) : null;
    }

    // --- cross-class checksum chain ---------------------------------------

    /** Called by each target class's {@code <clinit>}: "I hold the digest of owner". */
    public static void chain(String owner, String digest) {
        if (owner != null && digest != null) CHAIN.put(owner, digest);
    }

    public static int chainSize() {
        return CHAIN.size();
    }

    /** Source of raw class bytes; lets the harness verify bytes it built itself. */
    @FunctionalInterface
    public interface ClassByteSource {
        byte[] bytesFor(String internalName);
    }

    /** Runtime verifier: re-reads each linked class from this class's classloader. */
    public static boolean verifyChain() {
        return verifyChain(name -> {
            String path = "/" + name + ".class";
            try (InputStream in = StatefulDecoder.class.getResourceAsStream(path)) {
                return in == null ? null : in.readAllBytes();
            } catch (IOException e) {
                return null;
            }
        });
    }

    /**
     * Verify the whole cycle. Every registered link must be present and its digest must
     * match the normalized bytes of the class it names. Missing links (a stripped
     * {@code <clinit>}) or changed class bytes both fail verification.
     */
    public static boolean verifyChain(ClassByteSource source) {
        if (CHAIN.size() < 3 || source == null) return false;
        boolean ok = true;
        for (var entry : CHAIN.entrySet()) {
            byte[] bytes = source.bytesFor(entry.getKey());
            if (bytes == null) {
                ok = false;
                continue;
            }
            byte[] normalized = normalizeChain(bytes);
            String actual = sha256Hex(CipherKit.sha256Bytes(normalized));
            if (!actual.equals(entry.getValue())) ok = false;
        }
        return ok;
    }

    /** Replace every embedded chain digest with the canonical zero fill before hashing. */
    private static byte[] normalizeChain(byte[] bytes) {
        byte[] out = bytes.clone();
        byte[] fill = CHAIN_PLACEHOLDER.getBytes(StandardCharsets.US_ASCII);
        for (String digest : CHAIN.values()) {
            byte[] needle = digest.getBytes(StandardCharsets.US_ASCII);
            if (needle.length != fill.length) continue;
            out = replaceAll(out, needle, fill);
        }
        return out;
    }

    private static byte[] replaceAll(byte[] haystack, byte[] needle, byte[] replacement) {
        byte[] work = haystack;
        int searchFrom = 0;
        while (searchFrom <= work.length - needle.length) {
            int at = indexOf(work, needle, searchFrom);
            if (at < 0) break;
            byte[] next = new byte[work.length - needle.length + replacement.length];
            System.arraycopy(work, 0, next, 0, at);
            System.arraycopy(replacement, 0, next, at, replacement.length);
            System.arraycopy(work, at + needle.length, next,
                    at + replacement.length, work.length - at - needle.length);
            work = next;
            searchFrom = at + replacement.length;
        }
        return work;
    }

    private static int indexOf(byte[] data, byte[] needle, int from) {
        outer:
        for (int i = from; i <= data.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (data[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    // --- whole-JAR digest -------------------------------------------------

    /** Install the expected digest embedded by StatefulDecoderPass.sealJar(). */
    public static void setExpectedJarDigest(String hex) {
        expectedJarDigest = hex;
    }

    public static String expectedJarDigest() {
        return expectedJarDigest;
    }

    /**
     * Double SHA-256 over the canonical JAR stream: sorted non-directory entry names encoded
     * as UTF-8, NUL, uncompressed bytes, NUL; then SHA-256 over the first 32 digest bytes.
     * Only the exact generated digest resource and installer class are excluded, keeping
     * re-sealing stable without hiding user resources or classes by filename shape.
     */
    public static String computeJarDigest(Path jar) throws IOException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("no SHA-256", e);
        }
        String resourceName = JAR_DIGEST_RESOURCE;
        String classEntryName = JAR_DIGEST_CLASS + ".class";
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            List<ZipEntry> entries = new ArrayList<>();
            var enumeration = zip.entries();
            while (enumeration.hasMoreElements()) {
                ZipEntry entry = enumeration.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();
                if (resourceName.equals(name) || classEntryName.equals(name)) continue;
                entries.add(entry);
            }
            entries.sort(Comparator.comparing(ZipEntry::getName));
            for (ZipEntry entry : entries) {
                md.update(entry.getName().getBytes(StandardCharsets.UTF_8));
                md.update((byte) 0);
                try (InputStream in = zip.getInputStream(entry)) {
                    md.update(in.readAllBytes());
                }
                md.update((byte) 0);
            }
        }
        return sha256Hex(CipherKit.sha256Bytes(md.digest()));
    }

    /** True only when the supplied digest equals the embedded one (constant-time). */
    public static boolean verifyJarDigestValue(String actual) {
        return expectedJarDigest != null && actual != null
                && CipherKit.constantTimeEquals(
                        expectedJarDigest.getBytes(StandardCharsets.US_ASCII),
                        actual.getBytes(StandardCharsets.US_ASCII));
    }

    /** Recompute the digest of {@code jar} and compare it with the embedded value. */
    public static boolean verifyJarDigest(Path jar) {
        try {
            return verifyJarDigestValue(computeJarDigest(jar));
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Runtime convenience: derive the running JAR from this class's {@code CodeSource} and
     * verify it. Returns false when the JAR is unpacked, packed behind a custom classloader
     * or otherwise unavailable — callers should use the explicit
     * {@link #verifyJarDigest(Path)} overload with that loader's bytes in those deployments.
     */
    public static boolean verifySelf() {
        try {
            var cs = StatefulDecoder.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) return false;
            Path jar = Path.of(cs.getLocation().toURI());
            if (!Files.isRegularFile(jar)) return false;
            return verifyJarDigest(jar);
        } catch (Throwable t) {
            return false;
        }
    }

    // --- helpers ----------------------------------------------------------

    /** Encode bytes as lowercase hexadecimal; this method does not hash its input. */
    private static String sha256Hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

}
