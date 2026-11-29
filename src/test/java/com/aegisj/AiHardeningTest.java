package com.aegisj;

import com.aegisj.AegisJ;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.module.AiHardeningPass;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * Plain-Java proof for the anti-AI hardening work. No JUnit: prints PASS/FAIL per check
 * and exits with a nonzero status if any check fails.
 *
 * <p>Builds a fixture with 48 renameable methods, obfuscates it with {@link Profile#HARD},
 * then asserts: (a) confusable Unicode identifiers, (b) at least four structurally distinct
 * always-false predicate shapes in the output bytecode, (c) misleading literals in
 * unreachable/decoy code plus a decoy source map, (d) the JAR still runs correctly. It also
 * checks that the full symbol mapping is NOT shipped inside the JAR unless explicitly
 * opted in with {@code renamer.embedStackTraceMapping}.</p>
 */
public final class AiHardeningTest {

    private static final String SAMPLE = "sample/Sample";
    private static final Set<String> BAIT = Set.of(AiHardeningPass.baitStrings());

    private static int checks;
    private static int failures;

    private AiHardeningTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-ai-hardening-");
        Path fixture = fixtureJar(work.resolve("fixture"));
        Path outDir = Files.createDirectories(work.resolve("out"));
        System.out.println("[ai-test] fixture = " + fixture);

        // --- default HARD build ------------------------------------------------
        Path jar = outDir.resolve("hardened.jar");
        Path mapping = outDir.resolve("mapping.txt");
        Config config = config(work, jar, mapping);
        AegisJ.obfuscate(fixture, jar, config);

        Map<String, ClassNode> classes = readClasses(jar);
        System.out.println("[ai-test] output = " + jar + ", classes = " + classes.size());

        Mappings maps = parseMapping(mapping);
        checkIdentifiers(classes, maps);
        Set<String> shapes = checkPredicateDiversity(classes);
        checkBaitAndDecoys(classes, jar);
        checkRuntime(jar, maps);
        checkMappingResource(jar, false);

        // --- opt-in embedding of the full mapping -------------------------------
        Path embedJar = outDir.resolve("embedded-mapping.jar");
        Config embed = config(work, embedJar, outDir.resolve("embedded-mapping.txt"));
        embed.renamer.embedStackTraceMapping = true;
        AegisJ.obfuscate(fixture, embedJar, embed);
        checkMappingResource(embedJar, true);

        System.out.printf("%n[ai-test] %d checks, %d failures; predicate shapes = %s%n",
                checks, failures, shapes);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // ---------------------------------------------------------------------
    // checks
    // ---------------------------------------------------------------------

    /** (a) Confusable Unicode identifiers in at least 30% of generated method names. */
    private static void checkIdentifiers(Map<String, ClassNode> classes, Mappings maps) {
        String newOwner = maps.classes.getOrDefault(SAMPLE, SAMPLE);
        ClassNode cn = classes.get(newOwner);
        check("renamed fixture class present in output JAR", cn != null,
                "expected " + newOwner);
        if (cn == null) return;

        int total = 0;
        int confusable = 0;
        for (MethodNode mn : cn.methods) {
            if (mn.name.startsWith("<") || mn.name.equals("main")) continue;
            total++;
            if (hasNonAscii(mn.name)) confusable++;
        }
        double ratio = total == 0 ? 0.0 : (double) confusable / total;
        check("identifier set contains confusable Unicode names (>=30% of methods)",
                confusable > 0 && ratio >= 0.30,
                "confusable=" + confusable + "/" + total + " ratio=" + String.format(Locale.ROOT, "%.2f", ratio));

        long mappingConfusables = maps.methods.values().stream().filter(AiHardeningTest::hasNonAscii).count();
        check("symbol mapping records Unicode method renames", mappingConfusables >= 3,
                "unicodeMappings=" + mappingConfusables);

        boolean zeroWidth = false;
        boolean misleading = false;
        for (ClassNode node : classes.values()) {
            for (MethodNode mn : node.methods) {
                zeroWidth |= containsZeroWidth(mn.name);
                misleading |= mn.name.equals("toString") || mn.name.equals("hashCode")
                        || mn.name.equals("equals");
            }
            for (var f : node.fields) zeroWidth |= containsZeroWidth(f.name);
        }
        check("zero-width/confusable characters embedded in JVM identifiers", zeroWidth);
        check("misleading Object-like method names present", misleading);
    }

    /** (b) At least four distinct always-false predicate shapes in real bytecode. */
    private static Set<String> checkPredicateDiversity(Map<String, ClassNode> classes) {
        Set<String> shapes = new HashSet<>();
        for (ClassNode cn : classes.values()) {
            for (MethodNode mn : cn.methods) {
                AbstractInsnNode[] insns = mn.instructions.toArray();
                for (int i = 0; i < insns.length; i++) {
                    int op = insns[i].getOpcode();

                    // E: algebraic (k*k - k) & 1 == 0 -> IFNE never taken.
                    if (op == Opcodes.DUP && after(insns, i, Opcodes.IMUL)
                            && hasOpInRange(insns, i + 2, i + 4, Opcodes.ISUB)
                            && hasOpInRange(insns, i + 3, i + 7, Opcodes.IAND)
                            && hasNeverTakenIfInRange(insns, i + 5, i + 9)) {
                        shapes.add("algebraic");
                    }

                    // E: GETSTATIC int field written twice in <clinit> -> IFGT never taken.
                    if (insns[i] instanceof FieldInsnNode f
                            && f.getOpcode() == Opcodes.GETSTATIC && "I".equals(f.desc)
                            && i + 1 < insns.length && insns[i + 1].getOpcode() == Opcodes.IFGT
                            && writtenTwiceInClinit(cn, f)) shapes.add("double-written-field");

                    // E: identical interned literals -> IF_ACMPNE never taken.
                    if (insns[i] instanceof LdcInsnNode a && a.cst instanceof String sa
                            && i + 2 < insns.length && insns[i + 1] instanceof LdcInsnNode b
                            && sa.equals(b.cst)
                            && isNeverTakenRefIf(insns[i + 2].getOpcode())) {
                        shapes.add("identical-interned");
                    }

                    // E: nested arithmetic/Boolean circuit.
                    if (op == Opcodes.ISHL
                            && hasOpInRange(insns, i + 1, i + 4, Opcodes.IXOR)
                            && hasOpInRange(insns, i + 10, i + 18, Opcodes.IUSHR)
                            && hasOpInRange(insns, i + 5, i + 18, Opcodes.IOR)
                            && hasNeverTakenIfInRange(insns, i + 15, i + 22)) {
                        shapes.add("arithmetic-circuit");
                    }

                    // Ai: identical long constants -> LCMP -> IFNE never taken.
                    if (insns[i] instanceof LdcInsnNode a && a.cst instanceof Long la
                            && i + 3 < insns.length && insns[i + 1] instanceof LdcInsnNode b
                            && la.equals(b.cst) && insns[i + 2].getOpcode() == Opcodes.LCMP
                            && isNeverTakenIf(insns[i + 3])) shapes.add("long-cmp");

                    // Ai: distinct interned literals -> IF_ACMPEQ never taken.
                    if (insns[i] instanceof LdcInsnNode a && a.cst instanceof String sa
                            && i + 2 < insns.length && insns[i + 1] instanceof LdcInsnNode b
                            && b.cst instanceof String sb && !sa.equals(sb)
                            && insns[i + 2].getOpcode() == Opcodes.IF_ACMPEQ) {
                        shapes.add("distinct-interned");
                    }

                    // Ai: constant 0 fed to LOOKUPSWITCH whose keys never include 0.
                    if (op == Opcodes.ICONST_0 && i + 1 < insns.length
                            && insns[i + 1] instanceof LookupSwitchInsnNode sw
                            && !sw.keys.isEmpty()
                            && sw.keys.stream().noneMatch(k -> k == 0)) {
                        shapes.add("lookupswitch");
                    }

                    // Ai: two equal constants -> IF_ICMPNE never taken.
                    if (op == Opcodes.IF_ICMPNE && i >= 2) {
                        Integer x = intConstant(insns[i - 2]);
                        Integer y = intConstant(insns[i - 1]);
                        if (x != null && x.equals(y)) shapes.add("int-icmp");
                    }
                }
            }
        }
        check("at least 4 distinct opaque-predicate shapes in output bytecode",
                shapes.size() >= 4, "found=" + shapes);
        check("opaque predicates avoid identity-hash uniqueness assumptions",
                classes.values().stream().noneMatch(AiHardeningTest::hasDistinctIdentityHashAssumption));
        return shapes;
    }

    /** (c) Bait literals in unreachable/decoy code, misleading helpers, decoy source map. */
    private static void checkBaitAndDecoys(Map<String, ClassNode> classes, Path jar) throws IOException {
        ClassNode decoy = classes.get(AiHardeningPass.DECOY_CLASS);
        check("decoy AegisRuntime-shaped class emitted", decoy != null);
        if (decoy != null) {
            check("decoy uses valid-but-different toString/hashCode/equals signatures",
                    hasMethod(decoy, "toString", "(I)Ljava/lang/String;")
                            && hasMethod(decoy, "hashCode", "(J)J")
                            && hasMethod(decoy, "equals", "(Ljava/lang/Object;I)Z"));

            MethodNode baitMethod = method(decoy, "toString", "(I)Ljava/lang/String;");
            check("bait literals live in unreachable decoy code",
                    baitMethod != null && baitStringsInUnreachableCode(baitMethod));

            int baitInDecoys = countBaitLdc(decoy);
            check("all bait strings present in decoy bytecode", baitInDecoys >= BAIT.size(),
                    "baitLdcCount=" + baitInDecoys);
        }

        int baitInRealClasses = 0;
        for (ClassNode cn : classes.values()) {
            if (cn.name != null && cn.name.equals(AiHardeningPass.DECOY_CLASS)) continue;
            baitInRealClasses += countBaitLdc(cn);
        }
        check("bait strings also present in unreachable landing pads of real methods",
                baitInRealClasses >= BAIT.size(), "baitLdcCount=" + baitInRealClasses);

        byte[] mapBytes = resource(jar, AiHardeningPass.SOURCE_MAP);
        String text = mapBytes == null ? "" : new String(mapBytes, StandardCharsets.UTF_8);
        check("decoy source-map resource emitted with fake names",
                text.contains("\"version\": 3") && text.contains("AesKeySchedule.java")
                        && text.contains("AES key") && text.contains("decrypt"),
                "bytes=" + (mapBytes == null ? 0 : mapBytes.length));
    }

    /** (d) Protected JAR must still execute the fixture correctly. */
    private static void checkRuntime(Path jar, Mappings maps) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            String owner = maps.classes.getOrDefault(SAMPLE, SAMPLE).replace('/', '.');
            Class<?> sample = loader.loadClass(owner);
            String license = maps.methods.getOrDefault(SAMPLE + "#checkLicense", "checkLicense");
            String handshake = maps.methods.getOrDefault(SAMPLE + "#secretHandshake", "secretHandshake");

            boolean good = (boolean) sample.getMethod(license, String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (boolean) sample.getMethod(license, String.class)
                    .invoke(null, "WRONG-KEY");
            String payload = (String) sample.getMethod(handshake).invoke(null);
            check("output JAR runs: valid license accepted", good);
            check("output JAR runs: invalid license rejected", !bad);
            check("output JAR runs: reflective payload survives",
                    "reflective-payload".equals(payload));
        } catch (Throwable t) {
            fail("output JAR runtime execution", t);
            check("output JAR runs: valid license accepted", false);
            check("output JAR runs: invalid license rejected", false);
            check("output JAR runs: reflective payload survives", false);
        }
    }

    /** The full symbol table must not ship inside the protected JAR by default. */
    private static void checkMappingResource(Path jar, boolean embedded) throws IOException {
        boolean present = resource(jar, "aegisj-mapping.txt") != null;
        if (embedded) {
            check("aegisj-mapping.txt embedded when embedStackTraceMapping=true", present);
        } else {
            check("aegisj-mapping.txt absent by default (no in-JAR de-obfuscation table)", !present);
        }
    }

    // ---------------------------------------------------------------------
    // bytecode helpers
    // ---------------------------------------------------------------------

    private static boolean hasDistinctIdentityHashAssumption(ClassNode cn) {
        for (MethodNode method : cn.methods) {
            AbstractInsnNode[] insns = method.instructions.toArray();
            for (int i = 0; i + 4 < insns.length; i++) {
                if (!(insns[i] instanceof LdcInsnNode left) || !(left.cst instanceof String leftValue)
                        || !isIdentityHash(insns[i + 1])
                        || !(insns[i + 2] instanceof LdcInsnNode right)
                        || !(right.cst instanceof String rightValue)
                        || leftValue.equals(rightValue)
                        || !isIdentityHash(insns[i + 3])
                        || insns[i + 4].getOpcode() != Opcodes.IF_ICMPEQ) {
                    continue;
                }
                return true;
            }
        }
        return false;
    }

    private static boolean isIdentityHash(AbstractInsnNode insn) {
        return insn instanceof MethodInsnNode method
                && method.getOpcode() == Opcodes.INVOKESTATIC
                && method.owner.equals("java/lang/System")
                && method.name.equals("identityHashCode")
                && method.desc.equals("(Ljava/lang/Object;)I");
    }

    private static boolean writtenTwiceInClinit(ClassNode cn, FieldInsnNode field) {
        for (MethodNode mn : cn.methods) {
            if (!mn.name.equals("<clinit>")) continue;
            int writes = 0;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof FieldInsnNode f && f.getOpcode() == Opcodes.PUTSTATIC
                        && f.owner.equals(field.owner) && f.name.equals(field.name)) {
                    writes++;
                }
            }
            return writes >= 2;
        }
        return false;
    }

    private static boolean baitStringsInUnreachableCode(MethodNode mn) {
        AbstractInsnNode[] insns = mn.instructions.toArray();
        Map<LabelNode, Integer> labelIndex = new HashMap<>();
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] instanceof LabelNode l) labelIndex.putIfAbsent(l, i);
        }
        boolean found = false;
        for (int i = 0; i < insns.length; i++) {
            if (!(insns[i] instanceof LdcInsnNode ldc) || !BAIT.contains(ldc.cst)) continue;
            for (int j = 0; j < i; j++) {
                LabelNode target = null;
                if (insns[j] instanceof JumpInsnNode jump && jump.getOpcode() != Opcodes.GOTO) {
                    target = jump.label;
                } else if (insns[j] instanceof LookupSwitchInsnNode sw) {
                    for (LabelNode l : sw.labels) if (labelIndex.getOrDefault(l, -1) <= i) target = l;
                    if (target == null) target = sw.dflt;
                }
                if (target != null && labelIndex.getOrDefault(target, Integer.MAX_VALUE) <= i
                        && labelIndex.get(target) > j) {
                    found = true;
                }
            }
        }
        return found;
    }

    private static int countBaitLdc(ClassNode cn) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof LdcInsnNode ldc && BAIT.contains(ldc.cst)) count++;
            }
        }
        return count;
    }

    private static boolean hasMethod(ClassNode cn, String name, String desc) {
        return cn.methods.stream().anyMatch(m -> m.name.equals(name) && m.desc.equals(desc));
    }

    private static MethodNode method(ClassNode cn, String name, String desc) {
        return cn.methods.stream()
                .filter(m -> m.name.equals(name) && m.desc.equals(desc))
                .findFirst().orElse(null);
    }

    private static boolean after(AbstractInsnNode[] insns, int i, int opcode) {
        return after(insns, i, opcode, 1);
    }

    private static boolean after(AbstractInsnNode[] insns, int i, int opcode, int delta) {
        int at = i + delta;
        return at < insns.length && insns[at].getOpcode() == opcode;
    }

    private static boolean hasOpInRange(AbstractInsnNode[] insns, int from, int to, int opcode) {
        for (int i = Math.max(0, from); i <= Math.min(insns.length - 1, to); i++) {
            if (insns[i].getOpcode() == opcode) return true;
        }
        return false;
    }

    private static boolean hasNeverTakenIfInRange(AbstractInsnNode[] insns, int from, int to) {
        for (int i = Math.max(0, from); i <= Math.min(insns.length - 1, to); i++) {
            if (isNeverTakenIf(insns[i])) return true;
        }
        return false;
    }

    private static boolean isNeverTakenIf(AbstractInsnNode node) {
        if (node == null) return false;
        int op = node.getOpcode();
        return op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFLT
                || op == Opcodes.IFGE || op == Opcodes.IFGT || op == Opcodes.IFLE;
    }

    private static boolean isNeverTakenRefIf(int op) {
        return op == Opcodes.IF_ACMPEQ || op == Opcodes.IF_ACMPNE;
    }

    private static Integer intConstant(AbstractInsnNode node) {
        int op = node.getOpcode();
        if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) return op - Opcodes.ICONST_0;
        if (node instanceof IntInsnNode i
                && (i.getOpcode() == Opcodes.BIPUSH || i.getOpcode() == Opcodes.SIPUSH)) {
            return i.operand;
        }
        if (node instanceof LdcInsnNode ldc && ldc.cst instanceof Integer value) return value;
        return null;
    }

    private static boolean hasNonAscii(String name) {
        if (name == null) return false;
        return name.codePoints().anyMatch(cp -> cp > 0x7F);
    }

    private static boolean containsZeroWidth(String name) {
        if (name == null) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '\u200B' || c == '\u200C' || c == '\u200D' || c == '\uFEFF') return true;
        }
        return false;
    }

    // ---------------------------------------------------------------------
    // fixture / IO
    // ---------------------------------------------------------------------

    private static Config config(Path work, Path output, Path mapping) throws Exception {
        Path yaml = work.resolve("ai-" + output.getFileName() + ".yml");
        Files.writeString(yaml, "profile: HARD\n"
                + "seed: 4242\n"
                + "verbose: false\n"
                + "emitMapping: true\n"
                // LEGACY avoids Soot's "main class has no main method" requirement; the
                // fixture is deliberately free of main()/reflection so the renamer can
                // actually rename its methods.
                + "analysis:\n"
                + "  backend: LEGACY\n"
                + "controlFlow:\n"
                + "  antiLlmPatterns: true\n"
                // Keep this proof isolated from the separately-owned semantic-bait pass.
                + "bait:\n"
                + "  semanticBait: false\n"
                + "verify:\n"
                + "  enabled: true\n"
                + "  runExternalTools: false\n"
                + "  simulateTamper: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.input = work.resolve("fixture/sample.jar");
        cfg.output = output;
        cfg.mappingFile = mapping;
        cfg.canaryFile = work.resolve("ai-canary-" + output.getFileName() + ".txt");
        cfg.applyProfile();
        return cfg;
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path srcDir = Files.createDirectories(work.resolve("src/sample"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        StringBuilder source = new StringBuilder();
        source.append("package sample;\n")
                .append("public final class Sample {\n")
                .append("  private static final String EXPECTED = \"AEGISJ-LICENSE-OK\";\n")
                .append("  public static boolean checkLicense(String key) {\n")
                .append("    return key != null && key.equals(EXPECTED) && sum() == 3;\n")
                .append("  }\n")
                .append("  public static int sum() { return m0() + m1() + m2(); }\n");
        for (int i = 0; i < 48; i++) {
            source.append("  public static int m").append(i).append("() { return ")
                    .append(i).append("; }\n");
        }
        // Deliberately NO main() and no reflective getDeclaredMethod(): either one marks
        // the whole class as an analysis entry point and freezes every name, which would
        // make the renaming assertions vacuous. The test invokes the methods itself.
        source.append("  public static String secretHandshake() { return \"reflective-payload\"; }\n")
                .append("}\n");

        Path sourceFile = srcDir.resolve("Sample.java");
        Files.writeString(sourceFile, source.toString(), StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK required (no system compiler)");
        int result = compiler.run(null, null, null,
                "--release", "21", "-d", classesDir.toString(), sourceFile.toString());
        if (result != 0) throw new IllegalStateException("fixture compilation failed: " + result);

        List<Path> classFiles;
        try (Stream<Path> paths = Files.walk(classesDir)) {
            classFiles = paths.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".class"))
                    .sorted(Comparator.comparing(Path::toString)).toList();
        }
        Path jar = work.resolve("sample.jar");
        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            out.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            out.write(("Manifest-Version: 1.0\r\nMain-Class: sample.Sample\r\n\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
            for (Path classFile : classFiles) {
                String name = classesDir.relativize(classFile).toString().replace('\\', '/');
                out.putNextEntry(new JarEntry(name));
                out.write(Files.readAllBytes(classFile));
                out.closeEntry();
            }
        }
        return jar;
    }

    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node,
                        ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                result.put(node.name, node);
            }
        }
        return result;
    }

    private static byte[] resource(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            if (entry == null) return null;
            try (var in = file.getInputStream(entry)) {
                return in.readAllBytes();
            }
        }
    }

    private static final class Mappings {
        final Map<String, String> classes = new HashMap<>();
        final Map<String, String> methods = new HashMap<>();
    }

    private static Mappings parseMapping(Path file) throws IOException {
        Mappings result = new Mappings();
        if (!Files.isRegularFile(file)) return result;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.startsWith("CLASS ")) {
                putMapping(result.classes, line.substring(6));
            } else if (line.startsWith("METHOD ")) {
                putMapping(result.methods, line.substring(7));
            }
        }
        return result;
    }

    private static void putMapping(Map<String, String> map, String body) {
        String[] parts = body.split(" -> ", 2);
        if (parts.length == 2) map.put(parts[0], parts[1]);
    }

    // ---------------------------------------------------------------------
    // reporting
    // ---------------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null && !detail.isEmpty()) {
            System.out.println("        detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static void fail(String description, Throwable t) {
        System.out.println("        caused by: " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(5, trace.length); i++) {
            System.out.println("        at " + trace[i]);
        }
    }
}
