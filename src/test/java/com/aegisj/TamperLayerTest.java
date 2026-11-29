package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisIntegrity;
import com.aegisj.rt.CipherKit;
import com.aegisj.rt.ClassShape;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Proof for the six round-5 tamper layers (pass {@code G2-tamper-seal}).
 *
 * <p>Every layer is proved in <em>both</em> directions on a real artifact:</p>
 *
 * <ul>
 *   <li><strong>clean</strong> â€” the untouched artifact runs and exits 0, so no layer produces a
 *       false positive;</li>
 *   <li><strong>tampered</strong> â€” the build uses {@code responsePolicy: CRASH}, so a detected
 *       tamper halts the JVM with exit code 7. A canary that is <em>deleted</em> fails with a
 *       link error instead, which is also fail-closed;</li>
 *   <li><strong>independent</strong> â€” two cases repair the byte and shape indices after the
 *       edit (simulating an attacker who has defeated layers 1 and 2). The remaining guard is
 *       what fires, which is the only way to prove the layers do not collapse into one.</li>
 * </ul>
 *
 * <p>The index contents are also recomputed in this test from {@link ClassShape} and compared
 * with what the artifact carries, so the layers are checked against their own mathematics
 * rather than against a flag.</p>
 */
public final class TamperLayerTest {

    private static int checks;
    private static int failures;

    private static final long PROTECTION_SEED = 0x2F7B19C4A6D30E55L;
    private static final long BUILD_SEED = 0x51C7A9E3D0B4F268L;

    private TamperLayerTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-tamper-layers-");
        System.out.println("[tamper] work = " + work.toAbsolutePath());
        Path input = TestFixtures.richJar(work);

        String plain = runPlain(input);
        check("the plaintext fixture runs", TestFixtures.RICH_EXPECTED.equals(plain),
                "output=" + plain);

        Path jar = work.resolve("fortified.jar");
        Path mapping = work.resolve("fortified.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the fortified build succeeds", failure == null, describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        Map<String, byte[]> entries = readJar(jar);
        List<String> altIndices = namesStarting(entries, "META-INF/", ".i1");
        List<String> shapeIndices = namesStarting(entries, "META-INF/", ".i2");
        List<String> resourceIndices = namesStarting(entries, "META-INF/", ".i3");
        check("L1 the archive carries an alternative byte index", altIndices.size() == 1,
                "found=" + altIndices);
        check("L2 the archive carries a structural shape index", shapeIndices.size() == 1,
                "found=" + shapeIndices);
        check("L4 the archive carries a normalised resource digest",
                resourceIndices.size() == 1, "found=" + resourceIndices);
        if (altIndices.isEmpty() || shapeIndices.isEmpty()) {
            summary();
            return;
        }
        String altName = altIndices.get(0);
        String shapeName = shapeIndices.get(0);
        Map<String, String> alt = parseIndex(entries.get(altName));
        Map<String, String> shape = parseIndex(entries.get(shapeName));

        int classEntries = 0;
        for (String name : entries.keySet()) if (name.endsWith(".class")) classEntries++;
        check("L1 the byte index covers every class entry", alt.size() >= classEntries,
                "indexed=" + alt.size() + " classes=" + classEntries);
        check("L2 the shape index covers every class entry", shape.size() >= classEntries,
                "indexed=" + shape.size() + " classes=" + classEntries);

        // Every index value must equal the value the shipped algorithm computes.
        String salt = Long.toHexString(CipherKit.mix(PROTECTION_SEED, "round5-alt-salt"));
        int altMatches = 0;
        int shapeMatches = 0;
        int compared = 0;
        for (Map.Entry<String, String> row : alt.entrySet()) {
            byte[] bytes = entries.get(row.getKey());
            if (bytes == null) continue;
            compared++;
            if (ClassShape.altDigest(salt, row.getKey(), bytes).equals(row.getValue())) altMatches++;
            String expectedShape = shape.get(row.getKey());
            if (expectedShape != null && ClassShape.digest(bytes).equals(expectedShape)) {
                shapeMatches++;
            }
        }
        check("L1 every entry matches the alternative digest", compared > 0 && altMatches == compared,
                "matched=" + altMatches + "/" + compared);
        check("L2 every entry matches the structural shape digest",
                compared > 0 && shapeMatches == compared,
                "matched=" + shapeMatches + "/" + compared);

        // The two layers are different functions of the same bytes: trailing bytes change the
        // byte digest and leave the parsed shape untouched.
        byte[] sample = null;
        for (Map.Entry<String, byte[]> row : entries.entrySet()) {
            if (row.getKey().endsWith(".class")) {
                sample = row.getValue();
                break;
            }
        }
        check("L1/L2 a sample class was found", sample != null);
        if (sample != null) {
            byte[] padded = java.util.Arrays.copyOf(sample, sample.length + 3);
            check("L1/L2 the shape digest ignores trailing bytes",
                    ClassShape.digest(sample).equals(ClassShape.digest(padded)),
                    "shape differs for a pure byte append");
            check("L1 the byte digest does not ignore trailing bytes",
                    !ClassShape.altDigest(salt, "x", sample)
                            .equals(ClassShape.altDigest(salt, "x", padded)));
            byte[] withMethod = addMethod(sample);
            check("L2 the shape digest notices an added method",
                    !ClassShape.digest(sample).equals(ClassShape.digest(withMethod)));
        }

        // -------------------------------------------------------------
        // Clean artifact: every layer is silent.
        // -------------------------------------------------------------
        Run clean = runJar(jar);
        check("the untouched artifact runs to completion", clean.exit == 0
                        && TestFixtures.RICH_EXPECTED.equals(clean.output),
                "exit=" + clean.exit + " out=" + clean.raw);

        // -------------------------------------------------------------
        // (1) byte layer: one byte changed in the middle of a class.
        // -------------------------------------------------------------
        Path byteTampered = work.resolve("tamper-byte.jar");
        Map<String, byte[]> copy = new LinkedHashMap<>(entries);
        String victim = firstClass(entries);
        byte[] mutated = copy.get(victim).clone();
        int middle = mutated.length / 2;
        mutated[middle] = (byte) (mutated[middle] ^ 0x5A);
        copy.put(victim, mutated);
        writeJar(byteTampered, copy);
        Run byteRun = runJar(byteTampered);
        check("L1 a single changed byte in a class is rejected", byteRun.exit == 7,
                "exit=" + byteRun.exit + " out=" + byteRun.raw);

        // -------------------------------------------------------------
        // (2) manifest layer: an attribute is added (the app still runs otherwise).
        // -------------------------------------------------------------
        Path manifestTampered = work.resolve("tamper-manifest.jar");
        copy = new LinkedHashMap<>(entries);
        String manifestName = "META-INF/MANIFEST.MF";
        String manifest = new String(copy.get(manifestName), StandardCharsets.UTF_8);
        // Keep the manifest valid: strip the terminating blank line, add an attribute, and
        // terminate the (single) section again.
        String base = manifest.replaceAll("(\\r?\\n)+$", "");
        copy.put(manifestName, (base + "\r\nX-Aegisj-Probe: 1\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8));
        writeJar(manifestTampered, copy);
        Run manifestRun = runJar(manifestTampered);
        check("L4 an added manifest attribute is rejected", manifestRun.exit == 7,
                "exit=" + manifestRun.exit + " out=" + manifestRun.raw);

        // -------------------------------------------------------------
        // (3) resource layer: a text resource is edited.
        // -------------------------------------------------------------
        Path resourceTampered = work.resolve("tamper-resource.jar");
        copy = new LinkedHashMap<>(entries);
        String textVictim = firstText(entries);
        if (textVictim == null) {
            // No text resource survived the build: adding one changes the same index.
            textVictim = "META-INF/notes.txt";
            copy.put(textVictim, "probe\n".getBytes(StandardCharsets.UTF_8));
        } else {
            String text = new String(copy.get(textVictim), StandardCharsets.UTF_8);
            copy.put(textVictim, (text + "\nprobe\n").getBytes(StandardCharsets.UTF_8));
        }
        check("L4 a text resource is available to edit", textVictim != null, "none");
        writeJar(resourceTampered, copy);
        Run resourceRun = runJar(resourceTampered);
        check("L4 an edited text resource is rejected", resourceRun.exit == 7,
                "exit=" + resourceRun.exit + " out=" + resourceRun.raw);

        // -------------------------------------------------------------
        // (4) completeness: a class entry that is not in the index.
        // -------------------------------------------------------------
        Path addedClass = work.resolve("tamper-added.jar");
        copy = new LinkedHashMap<>(entries);
        copy.put("probe/Added.class", entries.get(firstClass(entries)));
        writeJar(addedClass, copy);
        Run addedRun = runJar(addedClass);
        check("L1 an unindexed class entry is rejected", addedRun.exit == 7,
                "exit=" + addedRun.exit + " out=" + addedRun.raw);

        // -------------------------------------------------------------
        // (5) canary tripwire: the method is deleted and the indices repaired, so
        //     only the call site can notice.
        // -------------------------------------------------------------
        CanarySite site = findCanary(entries);
        check("L6 the injected canary method is present", site != null,
                "no method with an XOR-returned int");
        if (site != null) {
            Path deleted = work.resolve("tamper-canary-deleted.jar");
            copy = new LinkedHashMap<>(entries);
            byte[] host = copy.get(site.entry);
            copy.put(site.entry, removeMethod(host, site.name, site.desc));
            repairIndices(copy, salt);
            writeJar(deleted, copy);
            Run deletedRun = runJar(deleted);
            check("L6 deleting the canary method fails closed at startup",
                    deletedRun.exit != 0,
                    "exit=" + deletedRun.exit + " out=" + deletedRun.raw);
            check("L6 the failure is the missing canary link",
                    deletedRun.raw.contains("NoSuchMethodError")
                            || deletedRun.raw.contains("NoSuchMethod"),
                    "out=" + deletedRun.raw);

            Path weakened = work.resolve("tamper-canary-value.jar");
            copy = new LinkedHashMap<>(entries);
            copy.put(site.entry, changeCanaryValue(copy.get(site.entry), site.name, site.desc));
            repairIndices(copy, salt);
            writeJar(weakened, copy);
            Run weakenedRun = runJar(weakened);
            check("L6 changing the canary body is rejected even with repaired indices",
                    weakenedRun.exit == 7,
                    "exit=" + weakenedRun.exit + " out=" + weakenedRun.raw);

            // And the byte/shape layers still notice the same edit when it is NOT repaired.
            Path unrepaired = work.resolve("tamper-canary-unrepaired.jar");
            copy = new LinkedHashMap<>(entries);
            copy.put(site.entry, removeMethod(host, site.name, site.desc));
            writeJar(unrepaired, copy);
            Run unrepairedRun = runJar(unrepaired);
            check("L1/L2 the same class edit is rejected by the archive layers",
                    unrepairedRun.exit == 7,
                    "exit=" + unrepairedRun.exit + " out=" + unrepairedRun.raw);
        }

        // -------------------------------------------------------------
        // (6) no false positive: a re-zipped artifact with identical content.
        // -------------------------------------------------------------
        Path repacked = work.resolve("repacked.jar");
        writeJarUncompressed(repacked, entries);
        Run repackedRun = runJar(repacked);
        check("re-zipping the same content is not treated as tampering",
                repackedRun.exit == 0 && TestFixtures.RICH_EXPECTED.equals(repackedRun.output),
                "exit=" + repackedRun.exit + " out=" + repackedRun.raw);

        // -------------------------------------------------------------
        // (3) decoder self-check and (5) loader attestation, in process.
        // -------------------------------------------------------------
        AegisIntegrity.resetSelfCheck();
        check("L3 the decoder self-check is silent when it is not configured",
                AegisIntegrity.decoderSelfCheck());
        check("L3 the decoder self-check is memoised after the first call",
                AegisIntegrity.decoderSelfCheck());

        ClassLoader self = TamperLayerTest.class.getClassLoader();
        check("L5 the running loader is accepted",
                "system".equals(AegisIntegrity.loaderStatus(self, self, null)),
                AegisIntegrity.loaderStatus(self, self, null));
        java.net.URLClassLoader child = new java.net.URLClassLoader(new java.net.URL[0], self);
        try {
            check("L5 a class shadowed by the parent loader is rejected",
                    AegisIntegrity.loaderStatus(child, self, "java/lang/String")
                            .startsWith("shadowed:"));
            check("L5 an isolated payload loader is accepted",
                    "isolated".equals(AegisIntegrity.loaderStatus(child, self,
                            "aegisj/not/Present")));
        } finally {
            child.close();
        }

        // -------------------------------------------------------------
        // (6) canary predicate and (7) counter escalation.
        // -------------------------------------------------------------
        AegisIntegrity.canary(424242);
        check("L6 the canary accepts the build value", AegisIntegrity.canaryCheck(424242));
        check("L6 the canary rejects a different value", !AegisIntegrity.canaryCheck(424243));
        check("L6 the mismatch is recorded", AegisIntegrity.isTampered());

        AegisIntegrity.resetTicks();
        AegisIntegrity.tick();
        check("L7 the execution counter advances", AegisIntegrity.ticks() == 1,
                "ticks=" + AegisIntegrity.ticks());
        check("L7 a stalled counter fails the progress check",
                !AegisIntegrity.attestProgress(5));
        AegisIntegrity.resetTicks();
        for (int i = 0; i < 64; i++) AegisIntegrity.tick();
        check("L7 sampling escalates on the 64th tick",
                AegisIntegrity.escalations() >= 1,
                "escalations=" + AegisIntegrity.escalations());

        summary();
    }

    // -----------------------------------------------------------------
    // artifact helpers
    // -----------------------------------------------------------------

    private record Run(int exit, String output, String raw) {
    }

    private record CanarySite(String entry, String name, String desc) {
    }

    private static String firstClass(Map<String, byte[]> entries) {
        for (String name : entries.keySet()) {
            if (name.endsWith(".class")) return name;
        }
        throw new IllegalStateException("no class entry");
    }

    private static String firstText(Map<String, byte[]> entries) {
        for (String name : entries.keySet()) {
            if (ClassShape.isTextResource(name) && !name.equalsIgnoreCase("META-INF/MANIFEST.MF")) {
                return name;
            }
        }
        return null;
    }

    private static List<String> namesStarting(Map<String, byte[]> entries, String prefix,
                                              String suffix) {
        List<String> out = new ArrayList<>();
        for (String name : entries.keySet()) {
            if (name.startsWith(prefix) && name.endsWith(suffix)) out.add(name);
        }
        return out;
    }

    private static Map<String, String> parseIndex(byte[] bytes) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String line : new String(bytes, StandardCharsets.US_ASCII).split("\\R")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int space = line.indexOf(' ');
            if (space <= 0) continue;
            out.put(line.substring(space + 1).trim(), line.substring(0, space));
        }
        return out;
    }

    /** Recomputes the two class indices after a deliberate edit (defeated-attacker scenario). */
    private static void repairIndices(Map<String, byte[]> entries, String salt) {
        String altName = namesStarting(entries, "META-INF/", ".i1").get(0);
        String shapeName = namesStarting(entries, "META-INF/", ".i2").get(0);
        StringBuilder alt = new StringBuilder("# aegisj index\n");
        StringBuilder shape = new StringBuilder("# aegisj index\n");
        for (Map.Entry<String, byte[]> row : entries.entrySet()) {
            if (!row.getKey().endsWith(".class")) continue;
            alt.append(ClassShape.altDigest(salt, row.getKey(), row.getValue()))
                    .append(' ').append(row.getKey()).append('\n');
            shape.append(ClassShape.digest(row.getValue()))
                    .append(' ').append(row.getKey()).append('\n');
        }
        entries.put(altName, alt.toString().getBytes(StandardCharsets.US_ASCII));
        entries.put(shapeName, shape.toString().getBytes(StandardCharsets.US_ASCII));
    }

    private static CanarySite findCanary(Map<String, byte[]> entries) {
        for (Map.Entry<String, byte[]> row : entries.entrySet()) {
            if (!row.getKey().endsWith(".class")) continue;
            ClassNode cn = new ClassNode();
            new ClassReader(row.getValue()).accept(cn, ClassReader.SKIP_FRAMES);
            for (MethodNode mn : cn.methods) {
                if (!"()I".equals(mn.desc)) continue;
                List<AbstractInsnNode> body = new ArrayList<>();
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                     insn = insn.getNext()) {
                    if (insn.getOpcode() < 0) continue; // labels and frames
                    body.add(insn);
                }
                if (body.size() == 4
                        && body.get(0) instanceof LdcInsnNode a && a.cst instanceof Integer
                        && body.get(1) instanceof LdcInsnNode b && b.cst instanceof Integer
                        && body.get(2).getOpcode() == Opcodes.IXOR
                        && body.get(3).getOpcode() == Opcodes.IRETURN) {
                    return new CanarySite(row.getKey(), mn.name, mn.desc);
                }
            }
        }
        return null;
    }

    private static byte[] removeMethod(byte[] classBytes, String name, String desc) {
        ClassNode cn = new ClassNode();
        new ClassReader(classBytes).accept(cn, 0);
        cn.methods.removeIf(mn -> mn.name.equals(name) && mn.desc.equals(desc));
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static byte[] changeCanaryValue(byte[] classBytes, String name, String desc) {
        ClassNode cn = new ClassNode();
        new ClassReader(classBytes).accept(cn, 0);
        for (MethodNode mn : cn.methods) {
            if (!mn.name.equals(name) || !mn.desc.equals(desc)) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Integer value) {
                    ldc.cst = Integer.valueOf(value.intValue() ^ 0x01010101);
                    break;
                }
            }
        }
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static byte[] addMethod(byte[] classBytes) {
        ClassNode cn = new ClassNode();
        new ClassReader(classBytes).accept(cn, 0);
        MethodNode extra = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "probeExtra", "()I", null, null);
        extra.instructions.add(new InsnNode(Opcodes.ICONST_0));
        extra.instructions.add(new InsnNode(Opcodes.IRETURN));
        extra.maxStack = 1;
        extra.maxLocals = 0;
        cn.methods.add(extra);
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static Map<String, byte[]> readJar(Path jar) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            var enumeration = zip.entries();
            while (enumeration.hasMoreElements()) {
                ZipEntry entry = enumeration.nextElement();
                if (entry.isDirectory()) continue;
                try (InputStream in = zip.getInputStream(entry)) {
                    out.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        return out;
    }

    private static void writeJar(Path jar, Map<String, byte[]> entries) throws IOException {
        writeJar(jar, entries, ZipEntry.DEFLATED);
    }

    private static void writeJarUncompressed(Path jar, Map<String, byte[]> entries)
            throws IOException {
        writeJar(jar, entries, ZipEntry.STORED);
    }

    private static void writeJar(Path jar, Map<String, byte[]> entries, int method)
            throws IOException {
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(jar))) {
            for (Map.Entry<String, byte[]> row : entries.entrySet()) {
                ZipEntry entry = new ZipEntry(row.getKey());
                entry.setMethod(method);
                if (method == ZipEntry.STORED) {
                    entry.setSize(row.getValue().length);
                    entry.setCompressedSize(row.getValue().length);
                    java.util.zip.CRC32 crc = new java.util.zip.CRC32();
                    crc.update(row.getValue());
                    entry.setCrc(crc.getValue());
                }
                entry.setTime(315532800000L);
                out.putNextEntry(entry);
                out.write(row.getValue());
                out.closeEntry();
            }
        }
    }

    private static Run runJar(Path jar) throws Exception {
        List<String> command = new ArrayList<>(TestFixtures.javaJarCommand(jar));
        command.add(1, "-Daegisj.integrity.debug=true");
        return run(new ProcessBuilder(command));
    }

    private static String runPlain(Path jar) throws Exception {
        Run run = run(new ProcessBuilder("java", "-cp", jar.toString(), "sample.Rich"));
        return run.output;
    }

    private static Run run(ProcessBuilder pb) throws Exception {
        pb.redirectErrorStream(true);
        pb.environment().remove(TestFixtures.SECRET_VARIABLE);
        Process process = pb.start();
        String raw = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                .replace("\r\n", "\n").trim();
        int exit = process.waitFor();
        StringBuilder visible = new StringBuilder();
        for (String line : raw.split("\\n")) {
            if (line.startsWith("[aegisj-integrity]")) continue;
            visible.append(line).append('\n');
        }
        return new Run(exit, visible.toString().trim(), raw);
    }

    // -----------------------------------------------------------------
    // build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path output, Path mapping) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = BUILD_SEED;
        cfg.verbose = false;
        cfg.applyProfile();
        cfg.analysis.backend = Config.AnalysisBackend.LEGACY;
        cfg.packager.enabled = false;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.keyDispatch.enabled = false;
        cfg.keyedCff.enabled = false;
        cfg.verify.enabled = false;
        cfg.bait.enabled = false;
        cfg.controlFlow.timeWasters = false;
        cfg.bait.decoyCallGraph = false;
        cfg.integrity.enabled = true;
        cfg.integrity.byteLayerIndex = true;
        cfg.integrity.shapeIndex = true;
        cfg.integrity.resourceIndex = true;
        cfg.integrity.decoderSelfCheck = true;
        cfg.integrity.loaderAttestation = true;
        cfg.integrity.canaryTripwire = true;
        cfg.integrity.counterEscalation = true;
        // CRASH turns a detected tamper into exit code 7, which is observable from a test.
        cfg.integrity.responsePolicy = Config.ResponsePolicy.CRASH;
        cfg.protectionSeed = PROTECTION_SEED;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = mapping;
        cfg.canaryFile = work.resolve("fortified.canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException e) {
            return e;
        } catch (RuntimeException e) {
            return new AegisException(String.valueOf(e), e);
        }
    }

    private static String describe(AegisException failure) {
        if (failure == null) return "";
        String message = failure.getMessage();
        return message == null ? failure.toString() : message;
    }

    private static void summary() {
        System.out.println("[tamper] " + checks + " checks, " + failures + " failures");
        if (failures != 0) System.exit(1);
        System.out.println("PASS");
    }

    private static void check(String label, boolean ok) {
        check(label, ok, "");
    }

    private static void check(String label, boolean ok, String detail) {
        checks++;
        if (ok) {
            System.out.println("[PASS] " + label);
            return;
        }
        failures++;
        System.out.println("[FAIL] " + label + (detail == null || detail.isEmpty()
                ? "" : " (" + detail + ")"));
    }
}
