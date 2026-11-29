package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisIntegrity;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;

/**
 * Proof that the load-bearing protection sites really carry weight.
 *
 * <p>A protection call site used to be inert: deleting the invokedynamic scaffolding (and
 * its synthetic target) changed nothing, because the result of the call was discarded. The
 * accounting makes the site load-bearing instead: the synthetic target records that it ran
 * and the owning method verifies the record.</p>
 *
 * <p>The artifact-level proof is the strong one. The test rewrites the {@code ownerId}
 * constant that is handed to {@code aegisj$noteSite} and then <em>re-seals</em> the class
 * digest, exactly the way an attacker who defeated the checksum layer would have to. The
 * checksum layer therefore still passes, and only the site accounting can detect the
 * tampering - which proves that the two layers are independent.</p>
 */
public final class SiteRegistrationDefenseTest {

    private static final String INTEGRITY = "com/aegisj/rt/AegisIntegrity";
    private static final String NOTE = "aegisj$noteSite";
    private static final String VERIFY = "aegisj$verifySite";
    private static final String VERIFY_SITES = "aegisj$verifySites";
    /** The protection seed this suite pins, so the archive indices can be repaired too. */
    private static final long PROTECTION_SEED = 0x0FEDCBA987654321L;

    private static int checks;
    private static int failures;

    private SiteRegistrationDefenseTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-sites-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));

        Path jar = build(work, input, "sites");

        // ---- (1) the artifact really carries the accounting ------------------
        int notes = 0;
        int verifies = 0;
        for (ClassNode cn : classesOf(jar)) {
            for (MethodNode mn : cn.methods) {
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (!(insn instanceof MethodInsnNode call)) continue;
                    if (!INTEGRITY.equals(call.owner)) continue;
                    if (NOTE.equals(call.name)) notes++;
                    if (VERIFY.equals(call.name) || VERIFY_SITES.equals(call.name)) verifies++;
                }
            }
        }
        check("the artifact records protection sites", notes > 0, "notes=" + notes);
        check("the artifact verifies protection sites", verifies > 0, "verifies=" + verifies);

        // ---- (2) the untouched artifact runs with enforcement on -------------
        ProcessResult control = run(jar, true);
        check("the untouched artifact runs with enforcement enabled",
                control.exit == 0, "exit=" + control.exit + " output=" + control.output);
        check("the untouched artifact prints the expected line",
                control.output.contains(TestFixtures.RICH_EXPECTED), control.output);

        // ---- (3) the tampered artifact is caught -----------------------------
        Path patched = patch(work, jar, "sites-tampered.jar");
        check("the tampered artifact was produced", Files.exists(patched));

        // The re-seal worked: the checksum layer does not complain any more.
        ProcessResult tampered = run(patched, true);
        check("the tampered artifact fails", tampered.exit != 0,
                "exit=" + tampered.exit + " output=" + tampered.output);
        check("the failure names the site registration",
                tampered.output.contains("site-registration"), tampered.output);
        check("the failure is not the checksum layer",
                !tampered.output.contains("state-corruption:integrity"), tampered.output);

        // ---- (4) the runtime semantics ---------------------------------------
        runtimeTest();

        System.out.println("[sites] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[sites] FAIL");
            System.exit(1);
        }
        System.out.println("[sites] PASS");
    }

    // -----------------------------------------------------------------
    // (4) the runtime semantics
    // -----------------------------------------------------------------

    private static void runtimeTest() {
        AegisIntegrity.configureEnforcement(true);
        AegisIntegrity.setPolicy(1);
        AegisIntegrity.aegisj$noteSite(0x1122334455667788L, 7, 3);
        check("the recorded site verifies",
                AegisIntegrity.aegisj$verifySite(0x1122334455667788L, 7, 3));
        check("the aggregate count verifies",
                AegisIntegrity.aegisj$verifySites(0x1122334455667788L, 7, 1));
        boolean threw = false;
        String message = "";
        try {
            AegisIntegrity.aegisj$verifySite(0x1122334455667788L ^ 1L, 7, 3);
        } catch (IllegalStateException e) {
            threw = true;
            message = e.getMessage();
        }
        check("a wrong owner id triggers the response", threw, "message=" + message);
        check("the response names the site registration",
                message.contains("site-registration"), "message=" + message);
        AegisIntegrity.configureEnforcement(false);
        AegisIntegrity.setPolicy(0);

        // The aggregate is a lower bound: a later control-flow pass may flatten the method
        // and let further sites run before the aggregate executes. An extra site is not
        // tampering; a missing site is.
        AegisIntegrity.setPolicy(1);
        boolean supersetThrew = false;
        try {
            AegisIntegrity.aegisj$verifySites(0x1122334455667788L, 7, 1);
        } catch (IllegalStateException e) {
            supersetThrew = true;
        }
        check("the aggregate accepts a superset of the expected sites", !supersetThrew);

        AegisIntegrity.aegisj$noteSite(0x1122334455667788L, 9, 1);
        AegisIntegrity.aegisj$noteSite(0x1122334455667788L, 9, 2);
        boolean subsetThrew = false;
        String subsetMessage = "";
        try {
            AegisIntegrity.aegisj$verifySites(0x1122334455667788L, 9, 3);
        } catch (IllegalStateException e) {
            subsetThrew = true;
            subsetMessage = e.getMessage();
        }
        check("the aggregate rejects a missing site", subsetThrew,
                "message=" + subsetMessage);
        check("the missing-site response names the site registration",
                subsetMessage.contains("site-registration"), "message=" + subsetMessage);
        AegisIntegrity.configureEnforcement(false);
        AegisIntegrity.setPolicy(0);
    }

    // -----------------------------------------------------------------
    // the artifact patch
    // -----------------------------------------------------------------

    /**
     * Rewrites the owner id of every recorded site and re-seals the class digests.
     *
     * @return the path of the tampered JAR
     */
    private static Path patch(Path work, Path jar, String name) throws Exception {
        Path out = work.resolve(name);
        // Two passes: read every entry, patch what this proof patches, then repair the
        // round-5 archive indices. Repairing them is what makes the proof meaningful: the
        // archive layers are deliberately silent, so the only remaining detector is the site
        // accounting this suite is about.
        java.util.LinkedHashMap<String, byte[]> entries = new java.util.LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> enumeration = file.entries();
            while (enumeration.hasMoreElements()) {
                JarEntry entry = enumeration.nextElement();
                if (entry.isDirectory()) continue;
                try (InputStream in = file.getInputStream(entry)) {
                    entries.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        for (java.util.Map.Entry<String, byte[]> row : entries.entrySet()) {
            if (!row.getKey().endsWith(".class")) continue;
            ClassNode cn;
            byte[] bytes = row.getValue();
            try {
                cn = parse(bytes);
            } catch (Throwable unreadable) {
                continue;
            }
            if (rewriteOwnerIds(cn) == 0) continue;
            byte[] rewritten = serialize(cn);
            row.setValue(reseal(cn, bytes, rewritten));
        }
        repairArchiveIndices(entries);
        try (JarOutputStream target = new JarOutputStream(Files.newOutputStream(out))) {
            for (java.util.Map.Entry<String, byte[]> row : entries.entrySet()) {
                write(target, row.getKey(), row.getValue());
            }
        }
        return out;
    }

    /** Recomputes the round-5 byte and shape indices after a deliberate edit. */
    private static void repairArchiveIndices(java.util.Map<String, byte[]> entries) {
        String altName = findIndex(entries, ".i1");
        String shapeName = findIndex(entries, ".i2");
        if (altName == null || shapeName == null) return;
        String salt = Long.toHexString(CipherKit.mix(PROTECTION_SEED, "round5-alt-salt"));
        StringBuilder alt = new StringBuilder("# aegisj index\n");
        StringBuilder shape = new StringBuilder("# aegisj index\n");
        for (java.util.Map.Entry<String, byte[]> row : entries.entrySet()) {
            if (!row.getKey().endsWith(".class")) continue;
            alt.append(com.aegisj.rt.ClassShape.altDigest(salt, row.getKey(), row.getValue()))
                    .append(' ').append(row.getKey()).append('\n');
            shape.append(com.aegisj.rt.ClassShape.digest(row.getValue()))
                    .append(' ').append(row.getKey()).append('\n');
        }
        entries.put(altName, alt.toString().getBytes(StandardCharsets.US_ASCII));
        entries.put(shapeName, shape.toString().getBytes(StandardCharsets.US_ASCII));
    }

    private static String findIndex(java.util.Map<String, byte[]> entries, String suffix) {
        for (String name : entries.keySet()) {
            if (name.startsWith("META-INF/") && name.endsWith(suffix)) return name;
        }
        return null;
    }

    /** Changes the owner id of every {@code aegisj$noteSite} call. */
    private static int rewriteOwnerIds(ClassNode cn) {
        int patched = 0;
        for (MethodNode mn : cn.methods) {
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof MethodInsnNode call)) continue;
                if (!INTEGRITY.equals(call.owner) || !NOTE.equals(call.name)) continue;
                LdcInsnNode owner = ownerConstantOf(call);
                if (owner == null || !(owner.cst instanceof Long value)) continue;
                owner.cst = Long.valueOf(value ^ 1L);
                patched++;
            }
        }
        return patched;
    }

    /** The long constant that is pushed right before the note call. */
    private static LdcInsnNode ownerConstantOf(MethodInsnNode call) {
        List<LdcInsnNode> constants = new ArrayList<>();
        for (AbstractInsnNode insn = call.getPrevious(); insn != null; insn = insn.getPrevious()) {
            if (insn.getOpcode() < 0) continue; // labels and frames
            if (insn instanceof LdcInsnNode ldc) constants.add(ldc);
            if (constants.size() == 3) break;
        }
        // The call is fed (ownerId, methodId, siteId); the owner id is the long.
        for (LdcInsnNode ldc : constants) {
            if (ldc.cst instanceof Long) return ldc;
        }
        return null;
    }

    /**
     * Recomputes the embedded class digest so that the checksum layer stays silent.
     *
     * <p>This mirrors the build-time scheme: the digest slot is hashed with a canonical
     * fill, and the runtime reverses the fill before hashing again.</p>
     */
    private static byte[] reseal(ClassNode cn, byte[] original, byte[] rewritten)
            throws Exception {
        String byteDigest = registeredDigest(cn, cn.name);
        String nameDigest = registeredDigest(cn, cn.name + "#name");
        if (byteDigest == null || nameDigest == null) {
            System.out.println("[sites] no digest for " + cn.name
                    + " byte=" + (byteDigest != null) + " name=" + (nameDigest != null));
            return rewritten;
        }
        byte[] normalized = replaceAll(replaceAll(rewritten, byteDigest, "0".repeat(64)),
                nameDigest, "1".repeat(64));
        String fresh = sha256Hex(normalized);
        return replaceAll(rewritten, byteDigest, fresh);
    }

    /**
     * The digest that the class registers for the given registry key.
     *
     * <p>The registration call is {@code register(key, digest)}, so the digest is the
     * constant right in front of it.</p>
     */
    private static String registeredDigest(ClassNode cn, String key) {
        for (MethodNode mn : cn.methods) {
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof MethodInsnNode call)) continue;
                if (!INTEGRITY.equals(call.owner) || !"register".equals(call.name)) continue;
                if (!"(Ljava/lang/String;Ljava/lang/String;)V".equals(call.desc)) continue;
                // The two arguments are pushed in order: key, then digest. Walking
                // backwards from the call therefore yields the digest first.
                List<String> constants = new ArrayList<>();
                for (AbstractInsnNode back = call.getPrevious(); back != null;
                     back = back.getPrevious()) {
                    if (back.getOpcode() < 0) continue;
                    if (back instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                        constants.add(s);
                    }
                    if (constants.size() == 2) break;
                }
                if (constants.size() < 2) continue;
                String digest = constants.get(0);
                String registeredKey = constants.get(1);
                if (registeredKey.equals(key)) return digest;
            }
        }
        return null;
    }

    /** A non-mutating replacement: the input is copied, so the caller keeps its bytes. */
    private static byte[] replaceAll(byte[] bytes, String from, String to) {
        byte[] needle = from.getBytes(StandardCharsets.US_ASCII);
        byte[] replacement = to.getBytes(StandardCharsets.US_ASCII);
        if (needle.length != replacement.length) {
            throw new IllegalArgumentException("the replacement must keep the length");
        }
        byte[] out = bytes.clone();
        for (int i = 0; i + needle.length <= out.length; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (out[i + j] != needle[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                System.arraycopy(replacement, 0, out, i, replacement.length);
                i += needle.length - 1;
            }
        }
        return out;
    }

    private static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // -----------------------------------------------------------------
    // jar helpers
    // -----------------------------------------------------------------

    private static void write(JarOutputStream out, String name, byte[] bytes) throws Exception {
        out.putNextEntry(new ZipEntry(name));
        out.write(bytes);
        out.closeEntry();
    }

    private static ClassNode parse(byte[] bytes) {
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        new ClassReader(bytes).accept(cn, 0);
        return cn;
    }

    private static byte[] serialize(ClassNode cn) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(writer);
        return writer.toByteArray();
    }

    private static List<ClassNode> classesOf(Path jar) throws Exception {
        List<ClassNode> out = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (InputStream in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                try {
                    out.add(parse(bytes));
                } catch (Throwable unreadable) {
                    // encrypted payload entries are not class files
                }
            }
        }
        return out;
    }

    // -----------------------------------------------------------------
    // build and run
    // -----------------------------------------------------------------

    private static Path build(Path work, Path input, String label) throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x0BADC0DE5EED0002\n"
                + "protectionSeed: 0x0FEDCBA987654321\n"
                + "verbose: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = 0x0BADC0DE5EED0002L;
        cfg.protectionSeed = PROTECTION_SEED;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        // The packager is off so that the class bytes stay directly patchable; the
        // protection sites and the accounting are emitted by the same passes either way.
        cfg.packager.enabled = false;
        // The raw-byte registry covers the whole JAR; it would report the tampering
        // before the site accounting can, so it is switched off for this proof.
        cfg.integrity.rawByteChecksums = false;
        cfg.input = input;
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        AegisJ.obfuscate(cfg.input, out, cfg);
        return out;
    }

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult run(Path jar, boolean enforce) throws Exception {
        List<String> command = new ArrayList<>();
        command.add("java");
        if (enforce) command.add("-Daegisj.integrity.enforce=true");
        command.add("-jar");
        command.add(jar.toString());
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), output);
    }

    // -----------------------------------------------------------------
    // assertions
    // -----------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[sites] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
