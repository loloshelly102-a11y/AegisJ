package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.StatefulDecoderPass;
import com.aegisj.rt.CipherKit;
import com.aegisj.rt.StatefulDecoder;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Base64;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;

/**
 * ITEM I proof harness (plain Java, no JUnit): stateful/order-dependent decoding, a
 * cross-class checksum chain and a whole-JAR digest. Prints PASS/FAIL per check and exits
 * nonzero on any failure. Run with:
 *
 * <pre>java -cp build/test-classes;build/classes com.aegisj.StatefulDecoderTest</pre>
 */
public final class StatefulDecoderTest implements Opcodes {

    private static final long SEED = 12345L;
    private static final String OWNER = "sid/A";
    private static final String POISON = StatefulDecoder.POISON;
    private static final String KNOWN_DOUBLE_SHA256 =
            "5f4ac1cbda637529374aed09728d41af8193ecfde498deb4cdf855b74f0bb896";

    private static int checks;
    private static int failures;
    private static Path work;

    private StatefulDecoderTest() {
    }

    public static void main(String[] args) throws Exception {
        work = Files.createTempDirectory("aegisj-item-i-");
        System.out.println("[item-i] work = " + work.toAbsolutePath());

        System.out.println("\n--- (a) stateful / order-dependent decoder ---");
        boolean publicReset = false;
        try {
            StatefulDecoder.class.getMethod("resetForTest");
            publicReset = true;
        } catch (NoSuchMethodException expected) {
        }
        check("production runtime exposes no public state-reset hook", !publicReset);
        testDirectStateful();
        Workspace ws = build(true);
        testInjectedDecodeSeq(ws);
        testMethodNameCollision();

        System.out.println("\n--- (b) cross-class checksum chain ---");
        testChain(ws);

        System.out.println("\n--- (c) whole-JAR digest ---");
        testJarDigestKnownAnswer();
        testJarDigestCoverage();
        testJarDigestExactExclusions();
        testSealedJar(ws);

        System.out.println("\n--- (d) constants.statefulDecoders output flip ---");
        testFlagFlip();

        System.out.printf("%n[item-i] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // -----------------------------------------------------------------
    // (a) stateful / order-dependent decoder
    // -----------------------------------------------------------------

    private static void testDirectStateful() throws Exception {
        resetDecoderForTest();
        check("decoder returns POISON before the startup arm",
                POISON.equals(StatefulDecoder.decode(
                        CipherKit.encodeStateful("alpha", OWNER, 0, SEED, true), OWNER)));

        StatefulDecoder.armSequence(SEED, OWNER);
        check("armSequence marks the sequence armed", StatefulDecoder.isArmed());
        check("non-sequenced owner returns POISON",
                POISON.equals(StatefulDecoder.decode(
                        CipherKit.encodeStateful("alpha", "sid/Z", 0, SEED, true), "sid/Z")));

        String t0 = CipherKit.encodeStateful("alpha", OWNER, 0, SEED, true);
        String t1 = CipherKit.encodeStateful("beta", OWNER, 1, SEED, true);
        String t2 = CipherKit.encodeStateful("gamma", OWNER, 2, SEED, true);
        byte[] raw0 = Base64.getUrlDecoder().decode(t0);
        byte[] raw1 = Base64.getUrlDecoder().decode(t1);
        byte[] initialChain = CipherKit.statefulInitialChain(SEED, OWNER);
        byte[] nextChain = CipherKit.statefulNextChain(initialChain, SEED, OWNER);
        int initialNonce = CipherKit.statefulNonce(SEED, OWNER);

        check("stateful tokens use version 2", raw0[2] == CipherKit.STATEFUL_VERSION
                && raw1[2] == CipherKit.STATEFUL_VERSION);
        check("version-2 token reserves header and 16-byte commitment",
                raw0.length == CipherKit.STATEFUL_HEADER_LENGTH + "alpha".length()
                        && CipherKit.STATEFUL_COMMITMENT_LENGTH == 16);
        check("successive ordinals have different commitments",
                !Arrays.equals(Arrays.copyOfRange(raw0, 8, 24),
                        Arrays.copyOfRange(raw1, 8, 24)));
        check("chain projection advances by the chained PRF",
                Arrays.equals(initialChain, CipherKit.statefulChainAt(SEED, OWNER, 0))
                        && Arrays.equals(nextChain, CipherKit.statefulChainAt(SEED, OWNER, 1))
                        && !Arrays.equals(initialChain, nextChain));
        check("token commitments authenticate the projected chain and ciphertext",
                Arrays.equals(CipherKit.statefulCommitment(initialChain, OWNER, SEED, true,
                                Arrays.copyOfRange(raw0, CipherKit.STATEFUL_HEADER_LENGTH, raw0.length)),
                        Arrays.copyOfRange(raw0, 8, 24))
                        && Arrays.equals(CipherKit.statefulCommitment(nextChain, OWNER, SEED, true,
                                Arrays.copyOfRange(raw1, CipherKit.STATEFUL_HEADER_LENGTH, raw1.length)),
                        Arrays.copyOfRange(raw1, 8, 24)));

        check("out-of-order call (token 1 first) yields POISON",
                POISON.equals(StatefulDecoder.decode(t1, OWNER)),
                "nonce after rejected call=" + StatefulDecoder.currentNonce(OWNER));
        check("rejected call does not advance the nonce",
                StatefulDecoder.currentNonce(OWNER) == initialNonce);

        byte[] legacy = raw0.clone();
        legacy[2] = 1;
        check("version-1 token is rejected", POISON.equals(StatefulDecoder.decode(
                Base64.getUrlEncoder().withoutPadding().encodeToString(legacy), OWNER)));
        check("legacy rejection does not advance state",
                StatefulDecoder.currentNonce(OWNER) == initialNonce);

        byte[] badCommitment = raw0.clone();
        badCommitment[8] ^= 1;
        check("tampered chain commitment yields POISON", POISON.equals(StatefulDecoder.decode(
                Base64.getUrlEncoder().withoutPadding().encodeToString(badCommitment), OWNER)));
        check("commitment rejection does not advance state",
                StatefulDecoder.currentNonce(OWNER) == initialNonce);

        byte[] badTag = raw0.clone();
        badTag[4] ^= 1;
        check("tampered ciphertext tag yields POISON", POISON.equals(StatefulDecoder.decode(
                Base64.getUrlEncoder().withoutPadding().encodeToString(badTag), OWNER)));
        check("tag rejection does not advance state",
                StatefulDecoder.currentNonce(OWNER) == initialNonce);

        byte[] forgedCiphertext = raw0.clone();
        forgedCiphertext[CipherKit.STATEFUL_HEADER_LENGTH] ^= 1;
        byte[] forgedBytes = Arrays.copyOfRange(forgedCiphertext,
                CipherKit.STATEFUL_HEADER_LENGTH, forgedCiphertext.length);
        byte[] forgedTag = CipherKit.statefulTag(forgedBytes, initialChain, OWNER, SEED, true);
        System.arraycopy(forgedTag, 0, forgedCiphertext, 4, forgedTag.length);
        check("recomputing the 32-bit tag cannot forge changed ciphertext",
                POISON.equals(StatefulDecoder.decode(Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(forgedCiphertext), OWNER)));
        check("ciphertext forgery rejection does not advance state",
                StatefulDecoder.currentNonce(OWNER) == initialNonce);
        check("truncated version-2 token yields POISON", POISON.equals(StatefulDecoder.decode(
                Base64.getUrlEncoder().withoutPadding().encodeToString(
                        Arrays.copyOf(raw0, CipherKit.STATEFUL_HEADER_LENGTH - 1)), OWNER)));
        check("valid token still decrypts after all rejected attempts",
                "alpha".equals(StatefulDecoder.decode(t0, OWNER)));
        check("in-order token 1 decrypts", "beta".equals(StatefulDecoder.decode(t1, OWNER)));
        check("in-order token 2 decrypts", "gamma".equals(StatefulDecoder.decode(t2, OWNER)));
        check("replaying token 2 yields POISON", POISON.equals(StatefulDecoder.decode(t2, OWNER)));

        resetDecoderForTest();
        StatefulDecoder.armSequence(SEED, OWNER);
        String empty = CipherKit.encodeStateful("", OWNER, 0, SEED, true);
        check("empty plaintext has a header-only ciphertext", Base64.getUrlDecoder()
                .decode(empty).length == CipherKit.STATEFUL_HEADER_LENGTH);
        check("empty plaintext decrypts exactly", "".equals(StatefulDecoder.decode(empty, OWNER)));
    }

    /** Prove the injected bytecode (not just the API) takes the correct JVM path. */
    private static void testInjectedDecodeSeq(Workspace ws) throws Exception {
        check("injected <clinit> calls armSequence/activate, configure and chain",
                injectedShape(ws));
        MethodNode seq = method(ws.classes.get(OWNER), StatefulDecoderPass.DECODE_METHOD);
        check("injected aegisjDecodeSeq(int) call site present", seq != null);
        if (seq == null) return;
        check("injected decoder method is marked synthetic", (seq.access & ACC_SYNTHETIC) != 0);
        check("injected decoder method is not part of the public API",
                (seq.access & ACC_PUBLIC) == 0, "access=" + seq.access);

        resetDecoderForTest();
        Map<String, byte[]> defs = new LinkedHashMap<>();
        for (ClassNode cn : ws.classes.values()) {
            defs.put(cn.name, serialize(cn));
        }
        ByteLoader loader = new ByteLoader(defs);
        Class<?> cls = Class.forName("sid.A", true, loader);
        // The injected decoder is package-private (a protector-generated member must not
        // enlarge the public surface of a real application class), so it is looked up as a
        // declared method rather than through the public API.
        var decode = cls.getDeclaredMethod(StatefulDecoderPass.DECODE_METHOD, int.class);
        decode.setAccessible(true);
        check("injected bytecode: ordinal 0 decrypts via JVM execution",
                "AEGISJ-STATEFUL-0".equals(decode.invoke(null, 0)));
        check("injected bytecode: ordinal 1 decrypts via JVM execution",
                "AEGISJ-STATEFUL-1".equals(decode.invoke(null, 1)));
        check("injected bytecode: ordinal 2 decrypts via JVM execution",
                "AEGISJ-STATEFUL-2".equals(decode.invoke(null, 2)));
        check("injected bytecode: out-of-order call yields POISON",
                POISON.equals(decode.invoke(null, 2)));

        testTargetInitializesBeforeArmmer(defs, "sid/B");
        testTargetInitializesBeforeArmmer(defs, "sid/C");
    }

    private static void testMethodNameCollision() throws Exception {
        Workspace workspace = new Workspace();
        for (String name : List.of(OWNER, "sid/B", "sid/C")) {
            workspace.classes.put(name, fixtureClass(name));
        }
        MethodNode userMethod = new MethodNode(ACC_PUBLIC | ACC_STATIC,
                StatefulDecoderPass.DECODE_METHOD, "(I)Ljava/lang/String;", null, null);
        userMethod.instructions.add(new InsnNode(ACONST_NULL));
        userMethod.instructions.add(new InsnNode(ARETURN));
        userMethod.maxStack = 1;
        workspace.classes.get(OWNER).methods.add(userMethod);

        boolean rejected = false;
        try {
            new StatefulDecoderPass().apply(new PassContext(
                    workspace, config(true), new RandomSource(SEED)));
        } catch (AegisException expected) {
            rejected = true;
        }
        check("a user method colliding with the injected decoder fails closed", rejected);
    }

    private static void testTargetInitializesBeforeArmmer(Map<String, byte[]> defs,
                                                           String owner) throws Exception {
        resetDecoderForTest();
        ByteLoader loader = new ByteLoader(defs);
        Class<?> target = Class.forName(owner.replace('/', '.'), true, loader);
        // The injected decoder is package private, so it is looked up as a declared method.
        var decode = target.getDeclaredMethod(StatefulDecoderPass.DECODE_METHOD, int.class);
        decode.setAccessible(true);
        check(owner + " fails closed when it initializes before the arming class",
                POISON.equals(decode.invoke(null, 0)));
        Class.forName("sid.A", true, loader);
        check(owner + " activates when the arming class initializes later",
                "AEGISJ-STATEFUL-0".equals(decode.invoke(null, 0)));
    }

    // -----------------------------------------------------------------
    // (b) cross-class checksum chain
    // -----------------------------------------------------------------

    private static void testChain(Workspace ws) throws Exception {
        StatefulDecoder.ClassByteSource source = name -> {
            ClassNode cn = ws.classes.get(name);
            return cn == null ? null : serialize(cn);
        };

        resetDecoderForTest();
        replayClinit(ws, OWNER, "sid/B"); // sid/C's <clinit> guard removed
        check("stripped scenario registers only 2 of 3 chain links",
                StatefulDecoder.chainSize() == 2, "links=" + StatefulDecoder.chainSize());
        check("removing one <clinit> guard leaves chain verification FAILING",
                !StatefulDecoder.verifyChain(source));

        resetDecoderForTest();
        replayClinit(ws, OWNER, "sid/B", "sid/C");
        check("all three guards present register a complete chain",
                StatefulDecoder.chainSize() == 3, "links=" + StatefulDecoder.chainSize());
        check("complete chain verifies against the real class bytes",
                StatefulDecoder.verifyChain(source));

        // A changed class byte is detected even when every guard is present.
        Map<String, byte[]> tampered = new LinkedHashMap<>();
        for (String name : List.of(OWNER, "sid/B", "sid/C")) {
            tampered.put(name, serialize(ws.classes.get(name)));
        }
        byte[] b = tampered.get("sid/B").clone();
        b[b.length / 2] ^= 0x40;
        tampered.put("sid/B", b);
        check("changing one class byte breaks chain verification",
                !StatefulDecoder.verifyChain(tampered::get));
    }

    // -----------------------------------------------------------------
    // (c) whole-JAR digest
    // -----------------------------------------------------------------

    private static void testJarDigestKnownAnswer() throws Exception {
        check("digest layout preserves the established seed and salts",
                "META-INF/x1gzjdzozwmne2.sha256".equals(StatefulDecoder.JAR_DIGEST_RESOURCE)
                        && "xx1uj2bzlamzn0m".equals(StatefulDecoder.JAR_DIGEST_CLASS));

        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("z.txt", utf8("omega"));
        entries.put(StatefulDecoder.JAR_DIGEST_RESOURCE, utf8("ignored-resource"));
        entries.put(StatefulDecoder.JAR_DIGEST_CLASS + ".class", new byte[]{0x42});
        entries.put("a.txt", utf8("alpha"));
        entries.put("dir/b.bin", new byte[]{0, 1, 2, (byte) 0xFF});
        Path jar = work.resolve("known-answer.jar");
        writeJarEntries(jar, entries);

        Map<String, byte[]> covered = new TreeMap<>(entries);
        covered.remove(StatefulDecoder.JAR_DIGEST_RESOURCE);
        covered.remove(StatefulDecoder.JAR_DIGEST_CLASS + ".class");
        MessageDigest single = MessageDigest.getInstance("SHA-256");
        for (var entry : covered.entrySet()) {
            single.update(entry.getKey().getBytes(StandardCharsets.UTF_8));
            single.update((byte) 0);
            single.update(entry.getValue());
            single.update((byte) 0);
        }
        String independentlyComputed = hex(sha256(single.digest()));
        String actual = StatefulDecoder.computeJarDigest(jar);
        check("tiny canonical JAR matches independently computed double SHA-256",
                independentlyComputed.equals(actual), actual);
        check("tiny canonical JAR matches the fixed double-hash known answer",
                KNOWN_DOUBLE_SHA256.equals(actual), actual);
    }

    private static void testJarDigestCoverage() throws Exception {
        List<String> coveredNames = List.of(
                "META-INF/user.sha256",
                "pkg/UserDigest.class",
                "xuser.class",
                "META-INF/aegisj-raw.sha256",
                "META-INF/aegisj-jar.sha256",
                "com/aegisj/rt/AegisJarDigest.class");
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("payload.txt", utf8("payload"));
        for (String name : coveredNames) entries.put(name, utf8("original-" + name));

        Path jar = work.resolve("coverage.jar");
        writeJarEntries(jar, entries);
        String baseline = StatefulDecoder.computeJarDigest(jar);
        for (String name : coveredNames) {
            Map<String, byte[]> changed = new LinkedHashMap<>(entries);
            changed.put(name, utf8("changed-" + name));
            writeJarEntries(jar, changed);
            check("changing covered entry changes digest: " + name,
                    !baseline.equals(StatefulDecoder.computeJarDigest(jar)));

            Map<String, byte[]> removed = new LinkedHashMap<>(entries);
            removed.remove(name);
            writeJarEntries(jar, removed);
            check("removing covered entry changes digest: " + name,
                    !baseline.equals(StatefulDecoder.computeJarDigest(jar)));

            Map<String, byte[]> renamed = new LinkedHashMap<>(entries);
            byte[] bytes = renamed.remove(name);
            renamed.put("renamed/" + name, bytes);
            writeJarEntries(jar, renamed);
            check("renaming covered entry changes digest: " + name,
                    !baseline.equals(StatefulDecoder.computeJarDigest(jar)));
        }
    }

    private static void testJarDigestExactExclusions() throws Exception {
        String resourceName = StatefulDecoder.JAR_DIGEST_RESOURCE;
        String classEntryName = StatefulDecoder.JAR_DIGEST_CLASS + ".class";
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("payload.txt", utf8("payload"));
        entries.put(resourceName, utf8("resource-one"));
        entries.put(classEntryName, new byte[]{1, 2, 3});
        Path jar = work.resolve("exact-exclusions.jar");
        writeJarEntries(jar, entries);
        String baseline = StatefulDecoder.computeJarDigest(jar);

        for (String name : List.of(resourceName, classEntryName)) {
            Map<String, byte[]> replaced = new LinkedHashMap<>(entries);
            replaced.put(name, utf8("replacement"));
            writeJarEntries(jar, replaced);
            check("replacing only exact digest artifact does not change digest: " + name,
                    baseline.equals(StatefulDecoder.computeJarDigest(jar)));

            Map<String, byte[]> removed = new LinkedHashMap<>(entries);
            removed.remove(name);
            writeJarEntries(jar, removed);
            check("removing only exact digest artifact does not change digest: " + name,
                    baseline.equals(StatefulDecoder.computeJarDigest(jar)));
        }

        entries.remove(resourceName);
        entries.remove(classEntryName);
        writeJarEntries(jar, entries);
        check("removing both exact digest artifacts does not change digest",
                baseline.equals(StatefulDecoder.computeJarDigest(jar)));
    }

    private static void testSealedJar(Workspace ws) throws Exception {
        Path jar = work.resolve("payload.jar");
        writeJar(ws, jar);
        String embedded = StatefulDecoderPass.sealJar(jar);
        String classEntryName = StatefulDecoder.JAR_DIGEST_CLASS + ".class";

        check("exact digest resource embedded in the JAR",
                hasEntry(jar, StatefulDecoder.JAR_DIGEST_RESOURCE));
        check("exact digest installer class embedded in the JAR", hasEntry(jar, classEntryName));
        byte[] resource = readEntry(jar, StatefulDecoder.JAR_DIGEST_RESOURCE);
        check("embedded resource contains the returned digest",
                resource != null && embedded.equals(new String(resource, StandardCharsets.US_ASCII)));
        byte[] installer = readEntry(jar, classEntryName);
        check("generated installer bytecode calls the digest setter",
                installer != null && installerShape(installer));

        resetDecoderForTest();
        if (installer != null) {
            Class<?> installerClass = Class.forName(
                    StatefulDecoder.JAR_DIGEST_CLASS.replace('/', '.'), true,
                    new ByteLoader(Map.of(StatefulDecoder.JAR_DIGEST_CLASS, installer)));
            check("generated installer expected() returns the embedded digest",
                    embedded.equals(installerClass.getMethod("expected").invoke(null)));
        }
        check("generated installer <clinit> installs the embedded digest",
                embedded.equals(StatefulDecoder.expectedJarDigest()));
        check("sealJar return value verifies against the final archive",
                embedded.equals(StatefulDecoder.computeJarDigest(jar)));
        check("unmodified sealed JAR verifies", StatefulDecoder.verifyJarDigest(jar));
        check("first seal leaves no temporary archive", temporaryArchiveCount(jar) == 0);

        byte[] firstSealed = Files.readAllBytes(jar);
        String resealed = StatefulDecoderPass.sealJar(jar);
        check("re-sealing returns the same digest", embedded.equals(resealed));
        check("re-sealing produces byte-identical deterministic output",
                Arrays.equals(firstSealed, Files.readAllBytes(jar)));
        check("re-sealing leaves no temporary archive", temporaryArchiveCount(jar) == 0);

        Path repack = work.resolve("repacked.jar");
        repackage(jar, repack, "META-INF/extra-resource.txt", "injected-after-seal");
        String actual = StatefulDecoder.computeJarDigest(repack);
        System.out.println("[item-i]   embedded digest = " + embedded);
        System.out.println("[item-i]   repacked digest = " + actual);
        check("repackaging with an extra resource changes the digest", !embedded.equals(actual));
        check("repackaged JAR digest mismatch is detected", !StatefulDecoder.verifyJarDigest(repack));

        StatefulDecoder.setExpectedJarDigest(actual);
        check("flipping the expected digest also flags the original JAR",
                !StatefulDecoder.verifyJarDigest(jar));
    }

    // -----------------------------------------------------------------
    // (d) flag flip observable in output bytes
    // -----------------------------------------------------------------

    private static void testFlagFlip() throws Exception {
        byte[] on = Base64.getUrlDecoder().decode(CipherKit.encodeStateful("plain", OWNER, 0, SEED, true));
        byte[] off = Base64.getUrlDecoder().decode(CipherKit.encodeStateful("plain", OWNER, 0, SEED, false));
        check("encodeStateful output bytes differ when the flag flips", !Arrays.equals(on, off));
        check("both token modes use version 2", on[2] == CipherKit.STATEFUL_VERSION
                && off[2] == CipherKit.STATEFUL_VERSION);
        check("token mode byte records the flag (1 vs 0)", on[3] == 1 && off[3] == 0,
                "on=" + on[3] + " off=" + off[3]);

        String tokenOn = CipherKit.encodeStateful("plain", OWNER, 0, SEED, true);
        String tokenOff = CipherKit.encodeStateful("plain", OWNER, 0, SEED, false);
        resetDecoderForTest();
        StatefulDecoder.configure(SEED, true);
        StatefulDecoder.armSequence(SEED, OWNER);
        check("flag ON: stateful token decrypts", "plain".equals(StatefulDecoder.decode(tokenOn, OWNER)));
        check("flag ON: stateless token is POISON", POISON.equals(StatefulDecoder.decode(tokenOff, OWNER)));
        resetDecoderForTest();
        StatefulDecoder.configure(SEED, false);
        check("flag OFF: stateless token decrypts without arming",
                "plain".equals(StatefulDecoder.decode(tokenOff, OWNER)));
        check("flag OFF: stateful token is POISON", POISON.equals(StatefulDecoder.decode(tokenOn, OWNER)));

        // The pass itself must emit different class bytes for the two flag values.
        byte[] classOn = serialize(build(true).classes.get(OWNER));
        byte[] classOff = serialize(build(false).classes.get(OWNER));
        check("StatefulDecoderPass output class bytes differ with the flag",
                !Arrays.equals(classOn, classOff));
    }

    // -----------------------------------------------------------------
    // fixture / helpers
    // -----------------------------------------------------------------

    private static void resetDecoderForTest() throws Exception {
        Field lockField = StatefulDecoder.class.getDeclaredField("SEQUENCE_LOCK");
        lockField.setAccessible(true);
        Object lock = lockField.get(null);
        synchronized (lock) {
            clearMap("SEQUENCE_CHAINS");
            clearMap("NONCES");
            clearMap("CHAIN");
            clearMap("PENDING_OWNERS");
            setField("armed", false);
            setField("statefulEnabled", true);
            setField("sequenceSeed", SEED);
            setField("expectedJarDigest", null);
        }
    }

    private static void clearMap(String name) throws Exception {
        try {
            Field field = StatefulDecoder.class.getDeclaredField(name);
            field.setAccessible(true);
            Object state = field.get(null);
            if (state instanceof Map<?, ?>) {
                ((Map<?, ?>) state).clear();
            } else if (state instanceof java.util.Collection<?>) {
                ((java.util.Collection<?>) state).clear();
            } else {
                throw new AssertionError("Unexpected decoder state type: " + name);
            }
        } catch (NoSuchFieldException ignored) {
        }
    }

    private static void setField(String name, Object value) throws Exception {
        Field field = StatefulDecoder.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(null, value);
    }

    private static Workspace build(boolean flag) throws Exception {
        Workspace ws = new Workspace();
        for (String name : List.of(OWNER, "sid/B", "sid/C")) {
            ws.classes.put(name, fixtureClass(name));
        }
        Config cfg = config(flag);
        PassContext ctx = new PassContext(ws, cfg, new RandomSource(SEED));
        StatefulDecoderPass pass = new StatefulDecoderPass();
        check("pass enabled() mirrors constants.statefulDecoders", pass.enabled(cfg) == flag);
        pass.apply(ctx);
        StatefulDecoderPass.seal(ws);
        return ws;
    }

    private static Config config(boolean flag) {
        Config cfg = new Config();
        cfg.seed = SEED;
        cfg.verbose = false;
        cfg.constants.statefulDecoders = flag;
        return cfg;
    }

    /** Local serializer so the proof does not depend on other build modules. */
    private static byte[] serialize(ClassNode cn) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    /** Write the workspace to a deterministic JAR (sorted entries, fixed timestamp). */
    private static void writeJar(Workspace ws, Path jar) throws Exception {
        Map<String, byte[]> entries = new TreeMap<>();
        for (ClassNode cn : ws.classes.values()) entries.put(cn.name + ".class", serialize(cn));
        for (var e : ws.resources.entrySet()) entries.put(e.getKey(), e.getValue());
        writeJarEntries(jar, entries);
    }

    private static void writeJarEntries(Path jar, Map<String, byte[]> entries) throws Exception {
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (var e : entries.entrySet()) {
                JarEntry entry = new JarEntry(e.getKey());
                entry.setTime(315532800000L);
                entry.setMethod(ZipEntry.DEFLATED);
                out.putNextEntry(entry);
                out.write(e.getValue());
                out.closeEntry();
            }
        }
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] utf8(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    /** Minimal application class with a default constructor and an empty &lt;clinit&gt;. */
    private static ClassNode fixtureClass(String internalName) {
        ClassNode cn = new ClassNode(ASM9);
        cn.visit(V1_8, ACC_PUBLIC | ACC_SUPER, internalName, null, "java/lang/Object", null);

        MethodVisitor ctor = cn.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(ALOAD, 0);
        ctor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        MethodVisitor clinit = cn.visitMethod(ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitInsn(RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        return cn;
    }

    /** Replay only the selected classes' &lt;clinit&gt; chain registrations, as a JVM would. */
    private static void replayClinit(Workspace ws, String... owners) {
        for (String owner : owners) {
            MethodNode clinit = method(ws.classes.get(owner), "<clinit>");
            if (clinit == null) continue;
            AbstractInsnNode[] insns = clinit.instructions.toArray();
            for (int i = 0; i < insns.length; i++) {
                if (!(insns[i] instanceof MethodInsnNode call)) continue;
                if (!"com/aegisj/rt/StatefulDecoder".equals(call.owner)
                        || !"chain".equals(call.name)) continue;
                String name = previousString(insns, i, 2);
                String digest = previousString(insns, i, 1);
                StatefulDecoder.chain(name, digest);
            }
        }
    }

    private static String previousString(AbstractInsnNode[] insns, int index, int back) {
        for (int j = index - back; j >= 0 && j > index - 8; j--) {
            if (insns[j] instanceof LdcInsnNode ldc && ldc.cst instanceof String s) return s;
        }
        return null;
    }

    private static boolean injectedShape(Workspace ws) {
        MethodNode clinit = method(ws.classes.get(OWNER), "<clinit>");
        if (clinit == null) return false;
        boolean configure = false, arm = false, chain = false;
        for (AbstractInsnNode insn : clinit.instructions) {
            if (!(insn instanceof MethodInsnNode call)) continue;
            if (!"com/aegisj/rt/StatefulDecoder".equals(call.owner)) continue;
            configure |= "configure".equals(call.name);
            arm |= "armSequence".equals(call.name) || "activate".equals(call.name);
            chain |= "chain".equals(call.name);
        }
        return configure && arm && chain;
    }

    private static MethodNode method(ClassNode cn, String name) {
        if (cn == null) return null;
        for (MethodNode m : cn.methods) {
            if (name.equals(m.name)) return m;
        }
        return null;
    }

    private static byte[] readEntry(Path jar, String name) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            if (entry == null) return null;
            try (var in = file.getInputStream(entry)) {
                return in.readAllBytes();
            }
        }
    }

    private static boolean installerShape(byte[] bytes) {
        ClassNode node = new ClassNode(ASM9);
        new ClassReader(bytes).accept(node, 0);
        if (!StatefulDecoder.JAR_DIGEST_CLASS.equals(node.name)
                || node.version != V1_8 || method(node, "expected") == null) return false;
        MethodNode clinit = method(node, "<clinit>");
        if (clinit == null) return false;
        for (AbstractInsnNode insn : clinit.instructions) {
            if (insn instanceof MethodInsnNode call
                    && call.getOpcode() == INVOKESTATIC
                    && "com/aegisj/rt/StatefulDecoder".equals(call.owner)
                    && "setExpectedJarDigest".equals(call.name)
                    && "(Ljava/lang/String;)V".equals(call.desc)) return true;
        }
        return false;
    }

    private static long temporaryArchiveCount(Path jar) throws Exception {
        String prefix = jar.getFileName().toString() + ".itemi";
        try (var files = Files.list(jar.toAbsolutePath().getParent())) {
            return files.filter(path -> {
                String name = path.getFileName().toString();
                return name.startsWith(prefix) && name.endsWith(".tmp");
            }).count();
        }
    }

    private static boolean hasEntry(Path jar, String name) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            return file.getJarEntry(name) != null;
        }
    }

    /** Copy a JAR and add one extra resource entry — the offline repackaging adversary. */
    private static void repackage(Path src, Path dst, String name, String content) throws Exception {
        try (JarFile in = new JarFile(src.toFile());
             JarOutputStream out = new JarOutputStream(Files.newOutputStream(dst))) {
            Enumeration<JarEntry> entries = in.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                JarEntry copy = new JarEntry(entry.getName());
                copy.setTime(315532800000L);
                copy.setMethod(ZipEntry.DEFLATED);
                out.putNextEntry(copy);
                out.write(in.getInputStream(entry).readAllBytes());
                out.closeEntry();
            }
            JarEntry extra = new JarEntry(name);
            extra.setTime(315532800000L);
            extra.setMethod(ZipEntry.DEFLATED);
            out.putNextEntry(extra);
            out.write(content.getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
    }

    /** Defines the generated sid.* classes while delegating com.aegisj.* to the parent. */
    private static final class ByteLoader extends ClassLoader {
        private final Map<String, byte[]> defs;

        ByteLoader(Map<String, byte[]> defs) {
            super(StatefulDecoderTest.class.getClassLoader());
            this.defs = defs;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] bytes = defs.get(name.replace('.', '/'));
            if (bytes == null) throw new ClassNotFoundException(name);
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isBlank()) {
            System.out.println("[item-i]   detail: " + detail);
        }
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }
}
