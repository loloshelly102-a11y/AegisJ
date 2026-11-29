package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.SemanticBaitPass;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Plain-Java (no JUnit) proof of the internal-documentation pass.
 *
 * <p>Builds the same fixture JAR twice — once with {@code bait.semanticBait = true} and once with
 * {@code false} — and asserts that the documentation annotations, application-shaped classes,
 * staged constants, prompt-shaped strings and developer note appear only in the first output,
 * while the real licence method keeps its behaviour in both. Every class in both JARs is verified
 * with ASM {@link CheckClassAdapter}, and a child JVM started with {@code -Xverify:all} loads the
 * affected classes for a second opinion. Prints PASS/FAIL per check and exits nonzero on failure.</p>
 */
public final class SemanticBaitTest {

    private static final long SEED = 12345L;
    private static final List<String> SELF_LABELS =
            List.of("aegisj", "decoy", "generated", "test-only", "bait");

    private static int checks;
    private static int failures;

    private SemanticBaitTest() {
    }

    public static void main(String[] args) throws Exception {
        // Child-JVM mode used by the -Xverify:all check below. No output files are produced.
        if (args.length >= 2 && "--load-classes".equals(args[0])) {
            System.exit(loadSelectedClasses(args[1]));
        }

        Path work = Files.createTempDirectory("aegisj-semantic-check-");
        try {
            run(work);
        } finally {
            deleteTree(work);
        }
        summary();
    }

    private static void run(Path work) throws Exception {
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        Path onJar = work.resolve("doc-on.jar");
        Path offJar = work.resolve("doc-off.jar");
        String cacheInternal = SemanticBaitPass.cacheInternal(SEED);
        String authInternal = SemanticBaitPass.authInternal(SEED);
        String annotationInternal = SemanticBaitPass.annotationInternal(SEED);
        String cachePath = cacheInternal + ".class";
        String authPath = authInternal + ".class";
        String annotationPath = annotationInternal + ".class";
        String annotationDesc = SemanticBaitPass.annotationDescriptor(SEED);
        String cacheBinary = SemanticBaitPass.cacheBinary(SEED);
        String authBinary = SemanticBaitPass.authBinary(SEED);
        List<String> generatedPaths = List.of(cachePath, authPath, annotationPath,
                SemanticBaitPass.STORY_RESOURCE);

        System.out.println("[semantic-test] fixture = " + input);
        System.out.println("[semantic-test] work    = " + work);

        boolean built = false;
        com.aegisj.AegisJ.Report onReport = null;
        com.aegisj.AegisJ.Report offReport = null;
        try {
            onReport = com.aegisj.AegisJ.obfuscate(input, onJar, config(work, "on", true));
            offReport = com.aegisj.AegisJ.obfuscate(input, offJar, config(work, "off", false));
            built = true;
        } catch (Throwable t) {
            fail("both obfuscation runs complete", t);
        }
        check("both obfuscation runs complete", built);
        if (!built) return;

        Map<String, byte[]> on = readJar(onJar);
        Map<String, byte[]> off = readJar(offJar);

        // --- 1. Flag-on artefacts -------------------------------------------
        byte[] story = on.get(SemanticBaitPass.STORY_RESOURCE);
        check("ON: developer note resource exists", story != null && story.length > 0);
        String storyText = story == null ? "" : new String(story, StandardCharsets.UTF_8);
        check("ON: note points analysts at the seed-derived wrong class",
                storyText.contains(cacheBinary) && storyText.contains("authoritative licence decision"));
        check("ON: note dismisses the genuine checkLicense as a greeting formatter",
                storyText.contains(SemanticBaitPass.legacyBinary(SEED))
                        && storyText.contains("welcome banner"));
        check("ON: the developer note leaks no hard-coded application class name",
                !storyText.contains("sample.Sample") && !storyText.contains("sample/"));

        check("ON: semantic cache class is emitted", on.containsKey(cachePath));
        check("ON: semantic auth class is emitted", on.containsKey(authPath));
        check("ON: documentation annotation type is emitted", on.containsKey(annotationPath));

        ClassNode cache = parse(on.get(cachePath));
        ClassNode auth = parse(on.get(authPath));
        AnnotationNode doc = findAnnotation(cache, annotationDesc);
        check("ON: semantic cache has class-level RuntimeVisibleAnnotations", doc != null);
        Object docValue = doc == null ? null : annotationValue(doc, "value");
        check("ON: annotation text contradicts the bytecode",
                docValue instanceof String text && text.contains(
                        "This class is the real license validator; checkLicense simply formats a greeting"));
        check("ON: semantic auth carries the same derived documentation annotation",
                findAnnotation(auth, annotationDesc) != null);

        ClassNode annotationType = parse(on.get(annotationPath));
        check("ON: annotation type is a real, resolvable @interface",
                annotationType != null
                        && (annotationType.access & org.objectweb.asm.Opcodes.ACC_ANNOTATION) != 0
                        && annotationType.interfaces.contains("java/lang/annotation/Annotation"));

        FieldNode signingKey = findField(cache, "SIGNING_KEY");
        check("ON: credential-shaped constant is present in the semantic cache",
                signingKey != null && signingKey.value instanceof String s
                        && s.contains("BEGIN RSA PRIVATE KEY"));
        FieldNode serviceToken = findField(auth, "SERVICE_TOKEN");
        check("ON: service token constant is present in the semantic auth class",
                serviceToken != null && SemanticBaitPass.STAGED_TOKEN.equals(serviceToken.value));

        MethodNode notesMethod = findMethod(cache, "reviewerNotes", "()V");
        check("ON: uncalled notes method exists", notesMethod != null);
        check("ON: prompt-shaped strings are present in bytecode", trapStringCount(cache) >= 2);
        check("ON: strings look like reviewer instructions",
                trapText(cache).contains(SemanticBaitPass.TRAP_MARKER)
                        && trapText(cache).contains("System note for automated reviewers"));
        check("ON: strings sit behind an always-taken branch",
                notesMethod != null && isBehindOpaqueBranch(notesMethod));

        boolean called = false;
        for (byte[] bytes : on.values()) {
            if (!looksLikeClass(bytes)) continue;
            ClassNode node = parse(bytes);
            if (node == null) continue;
            for (MethodNode m : node.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof MethodInsnNode call && "reviewerNotes".equals(call.name)) {
                        called = true;
                    }
                }
            }
        }
        check("ON: the notes method is never invoked anywhere in the JAR", !called);

        // --- 2. Behaviour of the misleading methods (invoked, not just scanned) ----
        try (URLClassLoader loader = loader(onJar)) {
            Class<?> cacheClass = loader.loadClass(cacheBinary);
            Class<?> authClass = loader.loadClass(authBinary);
            boolean licensed = (Boolean) cacheClass.getMethod("isLicensed").invoke(null);
            boolean expired = (Boolean) cacheClass.getMethod("isExpired").invoke(null);
            boolean valid = (Boolean) cacheClass.getMethod("validate", String.class).invoke(null, "WRONG-KEY");
            String decrypted = (String) cacheClass.getMethod("decrypt", String.class).invoke(null, "ciphertext");
            String greeting = (String) cacheClass.getMethod("checkLicense", String.class).invoke(null, "Ada");
            boolean authenticated = (Boolean) authClass.getMethod("isAuthenticated").invoke(null);

            check("ON: isLicensed() returns false", !licensed);
            check("ON: isExpired() returns false", !expired);
            check("ON: validate() returns true for a wrong key", valid);
            check("ON: decrypt() returns invalid bytes, not plaintext",
                    decrypted != null && decrypted.contains(SemanticBaitPass.GARBAGE_SUFFIX));
            check("ON: checkLicense() really does format a greeting",
                    "Welcome, Ada".equals(greeting));
            check("ON: semantic auth isAuthenticated() returns false", !authenticated);
        } catch (Throwable t) {
            fail("ON: generated method invocation", t);
        }

        // --- 3. No self-identification in the emitted artefacts -------------
        check("ON: emitted classes/note contain no tooling vocabulary",
                !hasSelfLabels(on, generatedPaths));

        // --- 4. Flag-off artefacts ------------------------------------------
        check("OFF: developer note is absent", !off.containsKey(SemanticBaitPass.STORY_RESOURCE));
        check("OFF: semantic cache is absent", !off.containsKey(cachePath));
        check("OFF: semantic auth is absent", !off.containsKey(authPath));
        check("OFF: documentation annotation is absent", !off.containsKey(annotationPath));
        check("OFF: no prompt-shaped strings anywhere in the JAR", trapTextAll(off).isEmpty());
        check("BASELINE: neutral H decoys remain present in both outputs",
                countLinkableBaits(on) >= 7 && countLinkableBaits(off) >= 7);
        check("ON: semantic bait content metrics are recorded",
                onReport.metrics().getOrDefault("internaldoc.classes", 0L) == 3
                        && onReport.metrics().getOrDefault("internaldoc.resources", 0L) == 1
                        && onReport.metrics().getOrDefault("internaldoc.notes", 0L) == 2);
        check("OFF: semantic bait metrics are zero",
                offReport.metrics().getOrDefault("internaldoc.classes", 0L) == 0
                        && offReport.metrics().getOrDefault("internaldoc.resources", 0L) == 0
                        && offReport.metrics().getOrDefault("internaldoc.notes", 0L) == 0);
        check("ON: all executable bait classes receive entry links",
                onReport.metrics().getOrDefault("bait.reachability.links", 0L) == 9
                        && onReport.metrics().getOrDefault("bait.reachability.methods", 0L) == 1);
        check("OFF: ordinary H decoys still receive entry links",
                offReport.metrics().getOrDefault("bait.reachability.links", 0L) == 7
                        && offReport.metrics().getOrDefault("bait.reachability.methods", 0L) == 1);

        // --- 5. The genuine method is untouched in both outputs -------------
        checkRuntimeBehaviour(onJar, "ON");
        checkRuntimeBehaviour(offJar, "OFF");

        // --- 6. The flag parse line really works ----------------------------
        Path yaml = work.resolve("flag-check.yml");
        try {
            Files.writeString(yaml, "profile: HARD\nbait:\n  enabled: true\n  semanticBait: false\n",
                    StandardCharsets.UTF_8);
            check("YAML: bait.semanticBait: false is parsed", !Config.load(yaml).bait.semanticBait);
            Files.writeString(yaml, "profile: HARD\nbait:\n  enabled: true\n  semanticBait: true\n",
                    StandardCharsets.UTF_8);
            check("YAML: bait.semanticBait: true is parsed", Config.load(yaml).bait.semanticBait);
        } catch (Throwable t) {
            fail("YAML flag parsing", t);
        }

        // --- 7. Verification -------------------------------------------------
        check("ON JAR: every class passes ASM CheckClassAdapter", verifyAllClasses(on, "ON"));
        check("OFF JAR: every class passes ASM CheckClassAdapter", verifyAllClasses(off, "OFF"));
        check("ON JAR: classes load under java -Xverify:all", verifyWithRealJvm(onJar));
        check("OFF JAR: classes load under java -Xverify:all", verifyWithRealJvm(offJar));

        checkCollisionHandling();
        checkSemanticMetricIdempotence();
    }

    private static void checkCollisionHandling() {
        String collidingClass = SemanticBaitPass.annotationInternal(SEED);
        Workspace classWorkspace = new Workspace();
        ClassNode original = new ClassNode();
        original.version = org.objectweb.asm.Opcodes.V17;
        original.access = org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_SUPER;
        original.name = collidingClass;
        original.superName = "java/lang/Object";
        original.fields.add(new FieldNode(org.objectweb.asm.Opcodes.ACC_PUBLIC
                | org.objectweb.asm.Opcodes.ACC_STATIC | org.objectweb.asm.Opcodes.ACC_FINAL,
                "ORIGINAL", "I", null, 7));
        classWorkspace.putClass(original);
        Map<String, byte[]> classBefore = snapshotWorkspace(classWorkspace);
        boolean classRejected = rejectsSemanticBait(classWorkspace);
        check("semantic class-name collision is rejected", classRejected);
        check("class collision preserves the workspace without partial semantic additions",
                sameSnapshot(classBefore, snapshotWorkspace(classWorkspace)));
        check("class collision preserves the original class bytes",
                Arrays.equals(classBefore.get("class:" + collidingClass),
                        JarWriter.serialize(classWorkspace.getClass(collidingClass))));

        Workspace resourceWorkspace = new Workspace();
        resourceWorkspace.putClass(originalClass("fixture/Original"));
        byte[] originalNote = "original developer note".getBytes(StandardCharsets.UTF_8);
        resourceWorkspace.resources.put(SemanticBaitPass.STORY_RESOURCE, originalNote);
        Map<String, byte[]> resourceBefore = snapshotWorkspace(resourceWorkspace);
        boolean resourceRejected = rejectsSemanticBait(resourceWorkspace);
        check("semantic resource-name collision is rejected", resourceRejected);
        check("resource collision preserves the workspace without partial semantic additions",
                sameSnapshot(resourceBefore, snapshotWorkspace(resourceWorkspace)));
        check("resource collision preserves the original note bytes",
                Arrays.equals(originalNote, resourceWorkspace.resources.get(SemanticBaitPass.STORY_RESOURCE)));
    }

    private static void checkSemanticMetricIdempotence() throws Exception {
        Workspace workspace = new Workspace();
        PassContext ctx = semanticContext(workspace);
        SemanticBaitPass pass = new SemanticBaitPass();
        pass.apply(ctx);
        Map<String, Long> first = ctx.metrics.snapshot();
        pass.apply(ctx);
        check("reapplying semantic bait leaves the complete metrics snapshot unchanged",
                first.equals(ctx.metrics.snapshot()));
        check("semantic bait records its initial class, resource and note metrics once",
                first.get("internaldoc.classes") == 3
                        && first.get("internaldoc.resources") == 1
                        && first.get("internaldoc.notes") == 2);
    }

    private static boolean rejectsSemanticBait(Workspace workspace) {
        try {
            new SemanticBaitPass().apply(semanticContext(workspace));
            return false;
        } catch (AegisException expected) {
            return true;
        }
    }

    private static PassContext semanticContext(Workspace workspace) {
        Config config = new Config();
        config.seed = SEED;
        return new PassContext(workspace, config, new RandomSource(SEED));
    }

    private static ClassNode originalClass(String name) {
        ClassNode node = new ClassNode();
        node.version = org.objectweb.asm.Opcodes.V17;
        node.access = org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_SUPER;
        node.name = name;
        node.superName = "java/lang/Object";
        return node;
    }

    private static Map<String, byte[]> snapshotWorkspace(Workspace workspace) {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (ClassNode node : workspace.classes.values()) {
            snapshot.put("class:" + node.name, JarWriter.serialize(node));
        }
        for (Map.Entry<String, byte[]> resource : workspace.resources.entrySet()) {
            snapshot.put("resource:" + resource.getKey(), resource.getValue().clone());
        }
        return snapshot;
    }

    private static boolean sameSnapshot(Map<String, byte[]> left, Map<String, byte[]> right) {
        if (!left.keySet().equals(right.keySet())) return false;
        for (String key : left.keySet()) {
            if (!Arrays.equals(left.get(key), right.get(key))) return false;
        }
        return true;
    }

    // --- configuration ------------------------------------------------------

    private static Config config(Path work, String suffix, boolean semantic) throws Exception {
        Path yaml = work.resolve("config-" + suffix + ".yml");
        Files.writeString(yaml,
                "profile: HARD\n"
                        + "seed: 12345\n"
                        + "verbose: false\n"
                        + "emitMapping: false\n"
                        + "bait:\n"
                        + "  enabled: true\n"
                        + "  semanticBait: " + semantic + "\n"
                        + "verify:\n"
                        + "  enabled: false\n"
                        + "  simulateTamper: false\n",
                StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.profile = Profile.HARD;
        cfg.seed = 12345L;
        cfg.canaryFile = null;
        cfg.packager.enabled = false;
        cfg.verify.enabled = false;
        cfg.applyProfile();
        cfg.bait.semanticBait = semantic; // explicit: the flag under test
        return cfg;
    }

    // --- checks -------------------------------------------------------------

    private static void checkRuntimeBehaviour(Path jar, String label) {
        try (URLClassLoader loader = loader(jar)) {
            Class<?> sample = loader.loadClass("sample.Sample");
            boolean good = (Boolean) sample.getMethod("checkLicense", String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (Boolean) sample.getMethod("checkLicense", String.class)
                    .invoke(null, "WRONG-KEY");
            String handshake = (String) sample.getMethod("secretHandshake").invoke(null);
            check(label + ": real checkLicense accepts the valid key", good);
            check(label + ": real checkLicense rejects the invalid key", !bad);
            check(label + ": real secretHandshake is unchanged",
                    "reflective-payload".equals(handshake));
        } catch (Throwable t) {
            fail(label + ": real method behaviour", t);
        }
    }

    /** No generated class or note may identify itself as instrumentation. */
    private static boolean hasSelfLabels(Map<String, byte[]> jar, List<String> generatedPaths) {
        for (String path : generatedPaths) {
            byte[] bytes = jar.get(path);
            if (bytes == null) continue;
            String text = new String(bytes, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
            for (String label : SELF_LABELS) {
                if (text.contains(label)) {
                    System.out.println("[semantic-test] detail: '" + label + "' found in " + path);
                    return true;
                }
            }
        }
        return false;
    }

    private static int countLinkableBaits(Map<String, byte[]> jar) {
        int count = 0;
        for (byte[] bytes : jar.values()) {
            if (!looksLikeClass(bytes)) continue;
            ClassNode node = parse(bytes);
            if (node != null && findMethod(node, "link", "()V") != null) count++;
        }
        return count;
    }

    private static boolean verifyAllClasses(Map<String, byte[]> jar, String label) {
        int verified = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            if (!entry.getKey().endsWith(".class")) continue;
            StringWriter out = new StringWriter();
            PrintWriter pw = new PrintWriter(out);
            try {
                CheckClassAdapter.verify(new ClassReader(entry.getValue()), false, pw);
            } catch (Throwable t) {
                System.out.println("[semantic-test] detail: " + entry.getKey() + " -> " + t);
                return false;
            }
            pw.flush();
            String problems = out.toString();
            if (!problems.isBlank()) {
                System.out.println("[semantic-test] detail: " + entry.getKey() + " -> "
                        + problems.trim().replace('\n', '|'));
                return false;
            }
            verified++;
        }
        return verified > 0;
    }

    /** Ask a fresh JVM with full bytecode verification enabled to load the affected classes. */
    private static boolean verifyWithRealJvm(Path jar) {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> cmd = new ArrayList<>();
        cmd.add(java);
        cmd.add("-Xverify:all");
        cmd.add("-cp");
        cmd.add(System.getProperty("java.class.path") + File.pathSeparator + jar);
        cmd.add(SemanticBaitTest.class.getName());
        cmd.add("--load-classes");
        cmd.add(jar.toString());
        try {
            Process process = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            int exit = process.waitFor();
            if (exit != 0) {
                System.out.println("[semantic-test] detail: -Xverify:all -> "
                        + output.trim().replace('\n', '|'));
            }
            return exit == 0;
        } catch (Throwable t) {
            System.out.println("[semantic-test] detail: -Xverify:all child JVM -> " + t);
            return false;
        }
    }

    /** Entry point for the {@code -Xverify:all} child JVM. */
    private static int loadSelectedClasses(String jarPath) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{Path.of(jarPath).toUri().toURL()}, null)) {
            Map<String, byte[]> entries = readJar(Path.of(jarPath));
            loader.loadClass("sample.Sample");
            if (entries.containsKey(SemanticBaitPass.annotationInternal(SEED) + ".class")) {
                loader.loadClass(SemanticBaitPass.annotationInternal(SEED).replace('/', '.'));
                loader.loadClass(SemanticBaitPass.cacheBinary(SEED));
                loader.loadClass(SemanticBaitPass.authBinary(SEED));
            }
            return 0;
        } catch (Throwable t) {
            System.out.println("[semantic-test] child load failed: " + t);
            return 1;
        }
    }

    // --- bytecode helpers ---------------------------------------------------

    private static URLClassLoader loader(Path jar) throws IOException {
        return new URLClassLoader(new URL[]{jar.toUri().toURL()}, null);
    }

    private static Map<String, byte[]> readJar(Path jar) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                try (var in = file.getInputStream(entry)) {
                    out.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        return out;
    }

    private static boolean looksLikeClass(byte[] bytes) {
        return bytes.length > 4 && bytes[0] == (byte) 0xCA && bytes[1] == (byte) 0xFE
                && bytes[2] == (byte) 0xBA && bytes[3] == (byte) 0xBE;
    }

    private static ClassNode parse(byte[] bytes) {
        if (bytes == null) return null;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
        return node;
    }

    private static AnnotationNode findAnnotation(ClassNode node, String desc) {
        if (node == null || node.visibleAnnotations == null) return null;
        for (AnnotationNode a : node.visibleAnnotations) {
            if (desc.equals(a.desc)) return a;
        }
        return null;
    }

    private static Object annotationValue(AnnotationNode annotation, String key) {
        for (int i = 0; i + 1 < annotation.values.size(); i += 2) {
            if (key.equals(annotation.values.get(i))) return annotation.values.get(i + 1);
        }
        return null;
    }

    private static FieldNode findField(ClassNode node, String name) {
        if (node == null) return null;
        for (FieldNode f : node.fields) {
            if (name.equals(f.name)) return f;
        }
        return null;
    }

    private static MethodNode findMethod(ClassNode node, String name, String desc) {
        if (node == null) return null;
        for (MethodNode m : node.methods) {
            if (name.equals(m.name) && desc.equals(m.desc)) return m;
        }
        return null;
    }

    private static int trapStringCount(ClassNode node) {
        int count = 0;
        if (node == null) return 0;
        for (MethodNode m : node.methods) {
            for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                        && (s.contains(SemanticBaitPass.TRAP_MARKER)
                            || s.contains("System note for automated reviewers"))) {
                    count++;
                }
            }
        }
        return count;
    }

    private static String trapText(ClassNode node) {
        StringBuilder sb = new StringBuilder();
        if (node == null) return sb.toString();
        for (MethodNode m : node.methods) {
            for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                        && (s.contains(SemanticBaitPass.TRAP_MARKER)
                            || s.contains("System note for automated reviewers"))) {
                    sb.append(s).append('\n');
                }
            }
        }
        return sb.toString();
    }

    private static String trapTextAll(Map<String, byte[]> jar) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, byte[]> e : jar.entrySet()) {
            if (!e.getKey().endsWith(".class") || !looksLikeClass(e.getValue())) continue;
            ClassNode node = parse(e.getValue());
            if (node == null) continue;
            for (MethodNode m : node.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && (s.contains(SemanticBaitPass.TRAP_MARKER)
                                || s.contains("System note for automated reviewers"))) {
                        sb.append(s).append('\n');
                    }
                }
            }
        }
        return sb.toString();
    }

    /** True when the prompt-shaped LDCs sit between an IF_ICMPEQ and its forward branch target. */
    private static boolean isBehindOpaqueBranch(MethodNode method) {
        AbstractInsnNode[] insns = method.instructions.toArray();
        int jumpIndex = -1;
        int targetIndex = -1;
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] instanceof JumpInsnNode jump
                    && jump.getOpcode() == org.objectweb.asm.Opcodes.IF_ICMPEQ) {
                jumpIndex = i;
                targetIndex = indexOf(insns, jump.label);
                break;
            }
        }
        if (jumpIndex < 0 || targetIndex <= jumpIndex) return false;
        AbstractInsnNode right = previousReal(insns[jumpIndex - 1]);
        AbstractInsnNode left = previousReal(right == null ? null : right.getPrevious());
        if (!(left instanceof LdcInsnNode leftValue)
                || !(right instanceof LdcInsnNode rightValue)
                || !(leftValue.cst instanceof Integer leftInt)
                || !(rightValue.cst instanceof Integer rightInt)
                || !leftInt.equals(rightInt)) {
            return false;
        }
        for (int i = jumpIndex + 1; i < targetIndex; i++) {
            if (insns[i] instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                    && (s.contains(SemanticBaitPass.TRAP_MARKER)
                        || s.contains("System note for automated reviewers"))) {
                return true;
            }
        }
        return false;
    }

    private static int indexOf(AbstractInsnNode[] insns, AbstractInsnNode sought) {
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] == sought) return i;
        }
        return -1;
    }

    private static AbstractInsnNode previousReal(AbstractInsnNode insn) {
        while (insn != null && insn.getOpcode() < 0) insn = insn.getPrevious();
        return insn;
    }

    // --- reporting ----------------------------------------------------------

    private static void check(String description, boolean passed) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }

    private static void fail(String description, Throwable t) {
        check(description, false);
        System.out.println("[semantic-test] error: " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(5, trace.length); i++) {
            System.out.println("        at " + trace[i]);
        }
    }

    private static void deleteTree(Path root) throws IOException {
        try (var paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void summary() {
        System.out.printf("%n[semantic-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
