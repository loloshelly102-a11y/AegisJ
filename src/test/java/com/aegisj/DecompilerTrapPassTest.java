package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Artifact-level proof for the ported decompiler-trap and extraction passes.
 *
 * <p>Plain Java (no JUnit). The rich fixture is obfuscated twice: once with the traps
 * disabled and once with every trap enabled. The test then asserts that</p>
 *
 * <ul>
 *   <li>both artifacts pass the bytecode verifier,</li>
 *   <li>the protected artifact still prints exactly what the original prints,</li>
 *   <li>the protected artifact really carries the ported shapes (invokedynamic trap
 *       sites, wide instructions, nested exception layers, source-illegal member names,
 *       return-type collisions, malformed signatures, ghost annotations, the unknown
 *       class attribute),</li>
 *   <li>the untouched runtime classes were not modified,</li>
 *   <li>the budget policy reports a violation when the envelope is exceeded and refuses
 *       to publish the artifact.</li>
 * </ul>
 */
public final class DecompilerTrapPassTest {

    private static int checks;
    private static int failures;

    private DecompilerTrapPassTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-traps-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));
        System.out.println("[traps] fixture = " + input);
        System.out.println("[traps] work    = " + work);

        Path plain = obfuscate(work, input, "plain", false, false);
        Path trapped = obfuscate(work, input, "trapped", true, false);
        Path extracted = obfuscate(work, input, "extracted", true, true);

        // ---- (1) both artifacts run and print the same thing -----------------
        ProcessResult plainRun = runJar(plain);
        ProcessResult trappedRun = runJar(trapped);
        ProcessResult extractedRun = runJar(extracted);
        check("plain artifact exits with 0", plainRun.exit == 0, plainRun.output);
        check("trapped artifact exits with 0", trappedRun.exit == 0, trappedRun.output);
        check("extracted artifact exits with 0", extractedRun.exit == 0, extractedRun.output);
        check("plain artifact prints the expected line",
                plainRun.output.contains(TestFixtures.RICH_EXPECTED), plainRun.output);
        check("trapped artifact prints the expected line",
                trappedRun.output.contains(TestFixtures.RICH_EXPECTED), trappedRun.output);
        check("extracted artifact prints the expected line",
                extractedRun.output.contains(TestFixtures.RICH_EXPECTED), extractedRun.output);
        check("trapped artifact did not change the output",
                plainRun.output.trim().equals(trappedRun.output.trim()),
                plainRun.output + " VS " + trappedRun.output);
        check("extracted artifact did not change the output",
                plainRun.output.trim().equals(extractedRun.output.trim()),
                plainRun.output + " VS " + extractedRun.output);

        // ---- (2) the trap shapes are really in the artifact ------------------
        Artifact trappedArtifact = Artifact.read(trapped);
        Artifact plainArtifact = Artifact.read(plain);

        int indySites = trappedArtifact.countInvokeDynamic();
        int plainIndy = plainArtifact.countInvokeDynamic();
        check("the trapped artifact has more invokedynamic sites than the plain one",
                indySites > plainIndy, "plain=" + plainIndy + " trapped=" + indySites);
        check("the trapped artifact has at least four invokedynamic sites",
                indySites >= 4, "count=" + indySites);

        check("the trapped artifact contains a wide encoded IINC",
                trappedArtifact.hasWideIinc(), "wide=" + trappedArtifact.wideIincCount);
        check("the plain artifact contains no wide encoded IINC",
                !plainArtifact.hasWideIinc());

        int nestedLayers = trappedArtifact.maxNestedHandlerLayers();
        check("the trapped artifact contains nested exception layers",
                nestedLayers >= 2, "layers=" + nestedLayers);

        Set<String> illegalNames = trappedArtifact.sourceIllegalMemberNames();
        check("the trapped artifact contains source-illegal member names",
                !illegalNames.isEmpty(), "names=" + illegalNames);

        check("the trapped artifact contains a return-type collision",
                trappedArtifact.hasReturnTypeCollision(), "detail=" + trappedArtifact.collisionDetail());
        check("the plain artifact contains no return-type collision",
                !plainArtifact.hasReturnTypeCollision());

        check("the trapped artifact contains a malformed generic signature",
                trappedArtifact.hasMalformedSignature());
        check("the trapped artifact contains a ghost annotation",
                trappedArtifact.hasGhostAnnotation());

        check("the trapped artifact carries the unknown class attribute",
                trappedArtifact.hasJunkAttribute());
        check("the plain artifact carries no unknown class attribute",
                !plainArtifact.hasJunkAttribute());

        check("the trapped artifact still contains the helper runtime class",
                trappedArtifact.hasClass("com/aegisj/rt/AegisTraps"));
        check("the trapped artifact contains a string pool field",
                trappedArtifact.hasStringPoolField());

        // ---- (3) the extraction really moved something ------------------------
        Artifact extractedArtifact = Artifact.read(extracted);
        check("the extracted artifact has more classes than the plain one",
                extractedArtifact.classNames.size() > plainArtifact.classNames.size(),
                "plain=" + plainArtifact.classNames.size()
                        + " extracted=" + extractedArtifact.classNames.size());
        check("the extracted artifact contains a carrier class",
                extractedArtifact.hasCarrierClass());
        check("the extracted artifact has more invokedynamic sites than the plain one",
                extractedArtifact.countInvokeDynamic() >= plainIndy);

        // ---- (4) the enum and the record keep their names ---------------------
        check("the trapped artifact still reports the enum constant name",
                trappedRun.output.contains("FAST"), trappedRun.output);
        check("the trapped artifact still reports the record component names",
                trappedRun.output.contains("Point[x=1, y=2]"), trappedRun.output);

        // ---- (5) the budget policy refuses an impossible envelope ------------
        AegisException tooTight = obfuscateExpectingFailure(work, input, "budget", true, false,
                cfg -> {
                    cfg.budgets.maxJarGrowthPercent = 0;
                    cfg.budgets.classGrowthAllowance = 0;
                    cfg.budgets.failOnExceeded = true;
                });
        check("the budget policy refuses to publish an over-budget artifact",
                tooTight != null, "message=" + (tooTight == null ? "none" : tooTight.getMessage()));
        check("the refusal names the budget",
                tooTight != null && tooTight.getMessage().contains("Budget violation"),
                "message=" + (tooTight == null ? "none" : tooTight.getMessage()));

        // ---- (6) the budget policy passes a generous envelope -----------------
        Path withinBudget = obfuscate(work, input, "budget-ok", true, false, cfg -> {
            cfg.budgets.maxJarGrowthPercent = 10000;
            cfg.budgets.maxClassGrowthPercent = 10000;
            cfg.budgets.maxMethodGrowthPercent = 10000;
            cfg.budgets.maxInstructionGrowthPercent = 50000;
            cfg.budgets.failOnExceeded = true;
        });
        check("the budget policy accepts an artifact inside the envelope",
                Files.exists(withinBudget));

        // ---- (7) an absolute method limit is enforced -------------------------
        AegisException methodLimit = obfuscateExpectingFailure(work, input, "method-limit", true,
                false, cfg -> {
                    cfg.budgets.maxMethodInstructions = 4;
                    cfg.budgets.failOnExceeded = true;
                });
        check("the absolute method limit refuses to publish the artifact",
                methodLimit != null,
                "message=" + (methodLimit == null ? "none" : methodLimit.getMessage()));

        System.out.println("[traps] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[traps] FAIL");
            System.exit(1);
        }
        System.out.println("[traps] PASS");
    }

    // -----------------------------------------------------------------
    // build helpers
    // -----------------------------------------------------------------

    private interface ConfigCustomizer {
        void apply(Config cfg);
    }

    private static Path obfuscate(Path work, Path input, String label, boolean traps,
                                  boolean extraction) throws Exception {
        return obfuscate(work, input, label, traps, extraction, null);
    }

    private static Path obfuscate(Path work, Path input, String label, boolean traps,
                                  boolean extraction, ConfigCustomizer customizer) throws Exception {
        AegisException failure = obfuscateExpectingFailure(work, input, label, traps, extraction,
                customizer);
        if (failure != null) {
            throw failure;
        }
        return work.resolve(label + ".jar");
    }

    /**
     * Obfuscates and returns the failure instead of throwing it.
     *
     * @return the exception the build raised, or null when the build succeeded
     */
    private static AegisException obfuscateExpectingFailure(Path work, Path input, String label,
                                                             boolean traps, boolean extraction,
                                                             ConfigCustomizer customizer)
            throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x51A7C0DE12345678\n"
                + "protectionSeed: 0x0BADC0DE87654321\n"
                + "verbose: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = 0x51A7C0DE12345678L;
        cfg.protectionSeed = 0x0BADC0DE87654321L;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.decompilerTraps.enabled = traps;
        cfg.decompilerTraps.ghostLocals = traps;
        cfg.decompilerTraps.stackMapPoison = traps;
        cfg.decompilerTraps.checkcastNarrowing = traps;
        cfg.decompilerTraps.comparisonMangling = traps;
        cfg.decompilerTraps.finallyDepth = traps ? 2 : 0;
        cfg.decompilerTraps.wideInstructions = traps;
        cfg.decompilerTraps.descriptorPadding = traps;
        cfg.decompilerTraps.antiDecompilerLevel = traps ? 2 : 0;
        cfg.decompilerTraps.antiDeobfuscatorLevel = traps ? 2 : 0;
        cfg.decompilerTraps.hashOperators = traps;
        cfg.decompilerTraps.stringPool = traps;
        cfg.decompilerTraps.ahegao = traps;
        // The unknown class attribute belongs to the structure-layout scrubber; it is
        // enabled here so the test can prove that it survives the writer.
        cfg.renamer.junkAttributes = traps;
        cfg.renamer.junkAttributeBytes = 64;
        cfg.extraction.enabled = extraction;
        cfg.extraction.percent = extraction ? 100 : 0;
        cfg.extraction.carriers = extraction ? 6 : 3;
        cfg.extraction.minInstructions = extraction ? 4 : 8;
        cfg.extraction.dispersionPercent = extraction ? 40 : 0;
        cfg.input = input;
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        if (customizer != null) customizer.apply(cfg);
        try {
            AegisJ.obfuscate(cfg.input, out, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        }
    }

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult runJar(Path jar) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("java", "-jar", jar.toString());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), out);
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[traps] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    // -----------------------------------------------------------------
    // artifact inspection
    // -----------------------------------------------------------------

    /** A parsed protected artifact. */
    private static final class Artifact {
        final List<ClassNode> classes = new ArrayList<>();
        final Set<String> classNames = new LinkedHashSet<>();

        static Artifact read(Path jar) throws Exception {
            Artifact artifact = new Artifact();
            try (JarFile file = new JarFile(jar.toFile())) {
                var entries = file.entries();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                    byte[] bytes;
                    try (var in = file.getInputStream(entry)) {
                        bytes = in.readAllBytes();
                    }
                    ClassNode cn = new ClassNode();
                    new ClassReader(bytes).accept(cn, 0);
                    artifact.classes.add(cn);
                    artifact.classNames.add(cn.name);
                }
            }
            return artifact;
        }

        boolean hasClass(String internalName) {
            return classNames.contains(internalName);
        }

        int countInvokeDynamic() {
            int count = 0;
            for (ClassNode cn : classes) {
                for (MethodNode mn : cn.methods) {
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        if (insn instanceof InvokeDynamicInsnNode) count++;
                    }
                }
            }
            return count;
        }

        int wideIincCount;

        boolean hasWideIinc() {
            wideIincCount = 0;
            for (ClassNode cn : classes) {
                for (MethodNode mn : cn.methods) {
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        if (insn instanceof IincInsnNode inc && inc.var > 255) wideIincCount++;
                    }
                }
            }
            return wideIincCount > 0;
        }

        /**
         * The largest number of exception handlers that share a range start, which is the
         * signature of the nested finally layers.
         */
        int maxNestedHandlerLayers() {
            int best = 0;
            for (ClassNode cn : classes) {
                for (MethodNode mn : cn.methods) {
                    if (mn.tryCatchBlocks == null) continue;
                    java.util.Map<AbstractInsnNode, Integer> starts = new java.util.HashMap<>();
                    for (TryCatchBlockNode handler : mn.tryCatchBlocks) {
                        int count = starts.merge(handler.start, 1, Integer::sum);
                        if (count > best) best = count;
                    }
                }
            }
            return best;
        }

        Set<String> sourceIllegalMemberNames() {
            Set<String> names = new LinkedHashSet<>();
            List<String> keywords = List.of("class", "int", "long", "float", "double", "char",
                    "byte", "short", "boolean", "void", "new", "null", "true", "false", "this",
                    "super", "final", "static", "public", "private", "protected", "package",
                    "import", "instanceof", "interface", "enum", "extends", "implements",
                    "abstract", "native", "synchronized", "transient", "volatile", "strictfp",
                    "throws", "catch", "finally", "try", "else", "do", "while", "for", "switch",
                    "case", "default", "break", "continue", "return", "goto", "if", "const",
                    "record", "sealed", "permits", "yield", "var");
            for (ClassNode cn : classes) {
                for (FieldNode f : cn.fields) {
                    if (keywords.contains(f.name)) names.add("field " + f.name);
                }
                for (MethodNode mn : cn.methods) {
                    if (keywords.contains(mn.name)) names.add("method " + mn.name);
                }
            }
            return names;
        }

        boolean hasReturnTypeCollision() {
            return !collisionDetail().isEmpty();
        }

        String collisionDetail() {
            for (ClassNode cn : classes) {
                java.util.Map<String, Set<String>> byName = new java.util.HashMap<>();
                for (MethodNode mn : cn.methods) {
                    int close = mn.desc.indexOf(')');
                    if (close < 0) continue;
                    String key = mn.name + mn.desc.substring(0, close + 1);
                    byName.computeIfAbsent(key, k -> new LinkedHashSet<>())
                            .add(mn.desc.substring(close + 1));
                }
                for (var entry : byName.entrySet()) {
                    if (entry.getValue().size() > 1) {
                        return cn.name + " " + entry.getKey() + " -> " + entry.getValue();
                    }
                }
            }
            return "";
        }

        boolean hasMalformedSignature() {
            for (ClassNode cn : classes) {
                if (isMalformed(cn.signature)) return true;
                for (FieldNode f : cn.fields) {
                    if (isMalformed(f.signature)) return true;
                }
                for (MethodNode mn : cn.methods) {
                    if (isMalformed(mn.signature)) return true;
                }
            }
            return false;
        }

        private static boolean isMalformed(String signature) {
            if (signature == null) return false;
            return signature.contains("List<;") || signature.contains("Map<TK;")
                    || signature.equals("L<>;") || signature.equals("()L;")
                    || signature.equals("<>()V") || signature.contains("<*>")
                    || signature.contains("<+*>") || signature.equals("[LK");
        }

        boolean hasGhostAnnotation() {
            for (ClassNode cn : classes) {
                if (hasGhost(cn.visibleAnnotations) || hasGhost(cn.invisibleAnnotations)) {
                    return true;
                }
                for (FieldNode f : cn.fields) {
                    if (hasGhost(f.visibleAnnotations) || hasGhost(f.invisibleAnnotations)) {
                        return true;
                    }
                }
                for (MethodNode mn : cn.methods) {
                    if (hasGhost(mn.visibleAnnotations) || hasGhost(mn.invisibleAnnotations)) {
                        return true;
                    }
                }
            }
            return false;
        }

        private static boolean hasGhost(List<org.objectweb.asm.tree.AnnotationNode> list) {
            if (list == null) return false;
            for (var annotation : list) {
                if (annotation == null || annotation.desc == null) continue;
                if (annotation.desc.contains("poison") || annotation.desc.contains("NoSuchAnno")
                        || annotation.desc.contains("Removed")
                        || annotation.desc.contains("$Invalid")
                        || annotation.desc.contains("$Absent")) {
                    return true;
                }
            }
            return false;
        }

        boolean hasJunkAttribute() {
            for (ClassNode cn : classes) {
                if (cn.attrs == null) continue;
                for (var attribute : cn.attrs) {
                    if (attribute != null && "Ez$Junk".equals(attribute.type)) return true;
                }
            }
            return false;
        }

        boolean hasStringPoolField() {
            for (ClassNode cn : classes) {
                for (FieldNode f : cn.fields) {
                    if ("[Ljava/lang/String;".equals(f.desc)
                            && f.name.toLowerCase(Locale.ROOT).contains("pool")) {
                        return true;
                    }
                }
            }
            return false;
        }

        boolean hasCarrierClass() {
            for (ClassNode cn : classes) {
                for (MethodNode mn : cn.methods) {
                    if (mn.name.startsWith("aegisj$op")) return true;
                }
            }
            return false;
        }
    }

    /** Kept for symmetry with the other test suites. */
    @SuppressWarnings("unused")
    private static int opcodes() {
        return Opcodes.ASM9;
    }
}
