package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.HBaitDecoyGenerator;
import com.aegisj.module.SemanticBaitPass;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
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
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/** Focused plain-Java proof of neutral bait naming and verifier-safe entry reachability. */
public final class BaitReachabilityTest {

    private static final String APP = "fixture/App";
    private static final String APP_BINARY = "fixture.App";
    private static final String MAIN_DESC = "([Ljava/lang/String;)V";
    private static final long SEED_A = 0x123456789ABCDEFL;
    private static final long SEED_B = 0x0FEDCBA987654321L;
    private static final List<String> FORBIDDEN_NAME_TOKENS = List.of(
            "aegisj", "acme", "decoy", "license", "key", "decrypt", "native", "config", "cipher");
    private static final List<String> LEGACY_NAMES = List.of(
            "com/aegisj/decoy/", "com.aegisj.decoy.", "com/acme/internal/", "com.acme.internal.",
            "LicenseValidator", "SecretKey", "Decryptor", "NativeBridge", "StringCipher",
            "FallbackLongDecrypter", "DocNote", "SessionCache", "AuthHelper");

    private static int checks;
    private static int failures;

    private BaitReachabilityTest() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 3 && "--load-classes".equals(args[0])) {
            System.exit(loadClasses(args[1], Arrays.copyOfRange(args, 2, args.length)));
        }

        Path work = Files.createTempDirectory("aegisj-bait-reachability-");
        System.out.println("[bait-reachability-test] work = " + work);
        try {
            run(work);
        } finally {
            deleteTree(work);
        }
        summary();
    }

    private static void run(Path work) throws Exception {
        Fixture a = generate(work, "a", SEED_A, true);
        Fixture sameSeed = generate(work, "same", SEED_A, true);
        Fixture otherSeed = generate(work, "other", SEED_B, true);
        Fixture negativeSeed = generate(work, "negative", Long.MIN_VALUE, true);

        check("same seed yields identical generated names", a.generated.equals(sameSeed.generated));
        check("different seeds yield disjoint generated names",
                Collections.disjoint(a.generated, otherSeed.generated));
        check("semantic names are stable and seed-derived",
                SemanticBaitPass.cacheInternal(SEED_A).equals(SemanticBaitPass.cacheInternal(SEED_A))
                        && !SemanticBaitPass.cacheInternal(SEED_A)
                        .equals(SemanticBaitPass.cacheInternal(SEED_B))
                        && !SemanticBaitPass.authInternal(SEED_A)
                        .equals(SemanticBaitPass.authInternal(SEED_B))
                        && !SemanticBaitPass.annotationInternal(SEED_A)
                        .equals(SemanticBaitPass.annotationInternal(SEED_B)));
        check("all generated names are valid neutral JVM names", a.generated.stream()
                .allMatch(BaitReachabilityTest::isNeutralName));
        check("negative seeds still yield valid neutral JVM names", negativeSeed.generated.stream()
                .allMatch(BaitReachabilityTest::isNeutralName));
        check("all optional and ordinary H decoys plus semantic bait are generated",
                a.generated.size() == 11 && a.hDecoys.size() == 8);
        check("generated classes and resources contain no legacy fixed names", !hasLegacyNames(a));
        check("service and lure resources use the derived neutral names",
                resourcesUseDerivedNames(a, otherSeed));
        check("story and annotation descriptor use the derived semantic names",
                storyUsesDerivedNames(a.workspace, SEED_A)
                        && annotationUsesDerivedName(a.workspace, SEED_A));

        Map<String, byte[]> beforeRepeat = snapshot(a.workspace);
        Map<String, Long> metricsBeforeRepeat = a.ctx.metrics.snapshot();
        new HBaitDecoyGenerator().apply(a.ctx);
        Map<String, byte[]> afterRepeat = snapshot(a.workspace);
        check("reapplying H is byte-for-byte idempotent", sameBytes(beforeRepeat, afterRepeat));
        check("reapplying H leaves the complete metrics snapshot unchanged",
                metricsBeforeRepeat.equals(a.ctx.metrics.snapshot()));
        check("reapplying H does not duplicate entry links",
                a.ctx.metrics.get("bait.reachability.links") == 10
                        && a.ctx.metrics.get("bait.reachability.methods") == 1);
        JarWriter.write(a.workspace, a.linkedJar, a.ctx.config);

        MethodNode main = findMethod(a.workspace.getClass(APP), "main", MAIN_DESC);
        Map<String, Integer> references = directLinkReferences(main);
        check("every generated H decoy has a direct main MethodInsnNode reference",
                a.hDecoys.stream().allMatch(name -> references.getOrDefault(name, 0) >= 1));
        check("both executable semantic bait classes have direct main references",
                SemanticBaitPass.reachabilityTargets(SEED_A).stream()
                        .allMatch(name -> references.getOrDefault(name, 0) >= 1));
        check("entry dead block is statically never taken and stack-balanced",
                isNeverTakenEmptyStackBlock(main, references.size()));
        check("modified application and every generated class pass CheckClassAdapter.verify",
                verifyWorkspaceClasses(a.workspace));
        check("initial bait and reachability metrics are recorded",
                a.metrics.get("bait.classes") == 8
                        && a.metrics.get("bait.reachability.links") == 10
                        && a.metrics.get("bait.reachability.methods") == 1
                        && a.metrics.get("internaldoc.classes") == 3);

        checkRuntimeSmoke(a);
        check("application and all generated classes load under java -Xverify:all",
                verifyWithRealJvm(a.linkedJar, a.generated));

        Fixture noMain = generate(work, "no-main", SEED_A, false);
        byte[] unchanged = rawSerialize(noMain.workspace.getClass(APP));
        check("no application main leaves the arbitrary class byte-for-byte unchanged",
                Arrays.equals(noMain.originalApp, unchanged));
        check("no application main records a skip metric without links",
                noMain.metrics.getOrDefault("bait.reachability.skipped", 0L) == 1
                        && noMain.metrics.getOrDefault("bait.reachability.links", 0L) == 0
                        && noMain.metrics.getOrDefault("bait.reachability.methods", 0L) == 0);
    }

    private static Fixture generate(Path work, String label, long seed, boolean withMain) throws Exception {
        ClassNode app = application(withMain);
        byte[] original = rawSerialize(app);
        Workspace ws = new Workspace();
        ws.putClass(app);
        ws.manifestAttributes.put("Main-Class", APP_BINARY);
        Config cfg = config(seed);
        PassContext ctx = new PassContext(ws, cfg, new RandomSource(seed));

        Path baselineJar = work.resolve("baseline-" + label + ".jar");
        writeSimpleJar(baselineJar, original);
        new HBaitDecoyGenerator().apply(ctx);

        Set<String> generated = new TreeSet<>(ws.classes.keySet());
        generated.remove(APP);
        Set<String> semantic = new TreeSet<>(SemanticBaitPass.reachabilityTargets(seed));
        semantic.add(SemanticBaitPass.annotationInternal(seed));
        Set<String> hDecoys = new TreeSet<>(generated);
        hDecoys.removeAll(semantic);

        Path linkedJar = work.resolve("linked-" + label + ".jar");
        JarWriter.write(ws, linkedJar, cfg);
        return new Fixture(ws, ctx, baselineJar, linkedJar, original, generated, hDecoys,
                ctx.metrics.snapshot());
    }

    private static Config config(long seed) {
        Config cfg = new Config();
        cfg.seed = seed;
        cfg.bait.enabled = true;
        cfg.bait.decoyClasses = true;
        cfg.bait.canary = false;
        cfg.bait.fakeChangelog = true;
        cfg.bait.serviceDecoys = true;
        cfg.bait.lureCount = 12;
        cfg.bait.beacon = true;
        cfg.bait.poisonedFallback = true;
        cfg.bait.semanticBait = true;
        cfg.packager.enabled = false;
        cfg.controlFlow.uncommonObfuscation = false;
        cfg.verify.enabled = false;
        cfg.verbose = false;
        return cfg;
    }

    private static ClassNode application(boolean withMain) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, APP, null,
                "java/lang/Object", null);
        MethodVisitor ctor = writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        MethodVisitor answer = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "answer", "()I", null, null);
        answer.visitCode();
        answer.visitIntInsn(Opcodes.BIPUSH, 42);
        answer.visitInsn(Opcodes.IRETURN);
        answer.visitMaxs(0, 0);
        answer.visitEnd();

        if (withMain) {
            MethodVisitor main = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                    "main", MAIN_DESC, null, null);
            main.visitCode();
            Label nonEmpty = new Label();
            Label done = new Label();
            main.visitVarInsn(Opcodes.ALOAD, 0);
            main.visitInsn(Opcodes.ARRAYLENGTH);
            main.visitJumpInsn(Opcodes.IFNE, nonEmpty);
            main.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
            main.visitLdcInsn("empty");
            main.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println",
                    "(Ljava/lang/String;)V", false);
            main.visitJumpInsn(Opcodes.GOTO, done);
            main.visitLabel(nonEmpty);
            main.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
            main.visitLdcInsn("first=");
            main.visitVarInsn(Opcodes.ALOAD, 0);
            main.visitInsn(Opcodes.ICONST_0);
            main.visitInsn(Opcodes.AALOAD);
            main.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "concat",
                    "(Ljava/lang/String;)Ljava/lang/String;", false);
            main.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println",
                    "(Ljava/lang/String;)V", false);
            main.visitLabel(done);
            main.visitInsn(Opcodes.RETURN);
            main.visitMaxs(0, 0);
            main.visitEnd();
        }
        writer.visitEnd();

        ClassNode node = new ClassNode();
        new ClassReader(writer.toByteArray()).accept(node, ClassReader.EXPAND_FRAMES);
        return node;
    }

    private static boolean isNeutralName(String internal) {
        if (!internal.matches("p/s[0-9a-f]+/c[0-9a-f]+_[0-9a-f]+")) return false;
        String lower = internal.toLowerCase(Locale.ROOT);
        return FORBIDDEN_NAME_TOKENS.stream().noneMatch(lower::contains);
    }

    private static boolean hasLegacyNames(Fixture fixture) {
        for (String name : fixture.generated) {
            if (containsLegacy(name) || containsLegacy(classBytes(fixture.workspace, name))) return true;
        }
        for (Map.Entry<String, byte[]> entry : fixture.workspace.resources.entrySet()) {
            if (containsLegacy(entry.getKey()) || containsLegacy(entry.getValue())) return true;
        }
        return false;
    }

    private static boolean containsLegacy(String text) {
        return LEGACY_NAMES.stream().anyMatch(text::contains);
    }

    private static boolean containsLegacy(byte[] bytes) {
        return containsLegacy(new String(bytes, StandardCharsets.ISO_8859_1));
    }

    private static boolean storyUsesDerivedNames(Workspace ws, long seed) {
        byte[] story = ws.resources.get(SemanticBaitPass.STORY_RESOURCE);
        if (story == null) return false;
        String text = new String(story, StandardCharsets.UTF_8);
        return text.contains(SemanticBaitPass.cacheBinary(seed))
                && text.contains(SemanticBaitPass.authBinary(seed));
    }

    private static boolean annotationUsesDerivedName(Workspace ws, long seed) {
        ClassNode cache = ws.getClass(SemanticBaitPass.cacheInternal(seed));
        if (cache == null || cache.visibleAnnotations == null) return false;
        return cache.visibleAnnotations.stream()
                .anyMatch(annotation -> SemanticBaitPass.annotationDescriptor(seed).equals(annotation.desc));
    }

    private static boolean resourcesUseDerivedNames(Fixture fixture, Fixture otherSeed) {
        Set<String> lureNames = lureNames(fixture.workspace);
        Set<String> otherLureNames = lureNames(otherSeed.workspace);
        if (lureNames == null || otherLureNames == null
                || lureNames.size() != 24 || !Collections.disjoint(lureNames, otherLureNames)) {
            return false;
        }

        int serviceFiles = 0;
        for (Map.Entry<String, byte[]> entry : fixture.workspace.resources.entrySet()) {
            if (!entry.getKey().startsWith("META-INF/services/")) continue;
            serviceFiles++;
            String internal = entry.getKey().substring("META-INF/services/".length()).replace('.', '/');
            if (!fixture.generated.contains(internal)) return false;
            for (String provider : new String(entry.getValue(), StandardCharsets.UTF_8).lines()
                    .filter(line -> !line.isBlank() && !line.startsWith("#")).toList()) {
                if (!fixture.generated.contains(provider.replace('.', '/'))) return false;
            }
        }
        return serviceFiles == 2;
    }

    private static Set<String> lureNames(Workspace workspace) {
        byte[] lures = workspace.resources.get("META-INF/aegisj-lures.txt");
        if (lures == null) return null;
        Set<String> names = new HashSet<>();
        for (String line : new String(lures, StandardCharsets.UTF_8).lines()
                .filter(candidate -> !candidate.isBlank() && !candidate.startsWith("#")).toList()) {
            String[] pair = line.split(" -> ", -1);
            if (pair.length != 2) return null;
            for (String name : pair) {
                if (!isNeutralName(name) || !names.add(name)) return null;
            }
        }
        return names;
    }

    private static Map<String, Integer> directLinkReferences(MethodNode main) {
        Map<String, Integer> result = new LinkedHashMap<>();
        if (main == null) return result;
        for (AbstractInsnNode insn = main.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof MethodInsnNode call
                    && call.getOpcode() == Opcodes.INVOKESTATIC
                    && "link".equals(call.name) && "()V".equals(call.desc)) {
                result.merge(call.owner, 1, Integer::sum);
            }
        }
        return result;
    }

    private static boolean isNeverTakenEmptyStackBlock(MethodNode main, int expectedLinks) {
        if (main == null) return false;
        AbstractInsnNode first = nextReal(main.instructions.getFirst());
        if (first == null || first.getOpcode() != Opcodes.ICONST_0) return false;
        AbstractInsnNode second = nextReal(first.getNext());
        if (!(second instanceof JumpInsnNode branch) || branch.getOpcode() != Opcodes.IFNE) return false;
        AbstractInsnNode third = nextReal(branch.getNext());
        if (!(third instanceof JumpInsnNode skip) || skip.getOpcode() != Opcodes.GOTO) return false;

        LabelNode merge = skip.label;
        AbstractInsnNode cursor = branch.label.getNext();
        AbstractInsnNode deadExit = null;
        int links = 0;
        while (cursor != null && cursor != merge) {
            if (cursor.getOpcode() < 0) {
                cursor = cursor.getNext();
                continue;
            }
            if (cursor instanceof MethodInsnNode call
                    && call.getOpcode() == Opcodes.INVOKESTATIC
                    && "link".equals(call.name) && "()V".equals(call.desc)) {
                links++;
                cursor = cursor.getNext();
                continue;
            }
            if (cursor instanceof JumpInsnNode exit
                    && exit.getOpcode() == Opcodes.GOTO && exit.label == merge) {
                deadExit = exit;
                cursor = cursor.getNext();
                continue;
            }
            return false;
        }
        if (cursor != merge || deadExit == null || links != expectedLinks) return false;
        return nextReal(merge.getNext()) != null;
    }

    private static AbstractInsnNode nextReal(AbstractInsnNode insn) {
        while (insn != null && insn.getOpcode() < 0) insn = insn.getNext();
        return insn;
    }

    private static boolean verifyWorkspaceClasses(Workspace ws) {
        for (ClassNode node : ws.classes.values()) {
            byte[] bytes = classBytes(ws, node.name);
            StringWriter out = new StringWriter();
            PrintWriter printer = new PrintWriter(out);
            try {
                CheckClassAdapter.verify(new ClassReader(bytes), false, printer);
            } catch (Throwable t) {
                System.out.println("[bait-reachability-test] detail: " + node.name + " -> " + t);
                return false;
            }
            printer.flush();
            if (!out.toString().isBlank()) {
                System.out.println("[bait-reachability-test] detail: " + node.name + " -> "
                        + out.toString().trim().replace('\n', '|'));
                return false;
            }
        }
        return true;
    }

    private static void checkRuntimeSmoke(Fixture fixture) throws Exception {
        List<String> empty = List.of();
        List<String> populated = List.of("alpha", "ignored");
        for (List<String> input : List.of(empty, populated)) {
            ProcessResult baseline = runJava(fixture.baselineJar, input);
            ProcessResult linked = runJava(fixture.linkedJar, input);
            boolean same = baseline.exit == 0 && linked.exit == 0
                    && baseline.output.equals(linked.output);
            check("main behaviour unchanged for " + input, same);
            if (!same) {
                System.out.println("[bait-reachability-test] detail: baseline=" + baseline
                        + ", linked=" + linked);
            }
        }
    }

    private static ProcessResult runJava(Path jar, List<String> args) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> command = new ArrayList<>(List.of(java, "-Xverify:all", "-cp", jar.toString(), APP_BINARY));
        command.addAll(args);
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
        return new ProcessResult(process.waitFor(), output);
    }

    private static boolean verifyWithRealJvm(Path jar, Set<String> generated) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> command = new ArrayList<>();
        command.add(java);
        command.add("-Xverify:all");
        command.add("-cp");
        command.add(System.getProperty("java.class.path") + File.pathSeparator + jar);
        command.add(BaitReachabilityTest.class.getName());
        command.add("--load-classes");
        command.add(jar.toString());
        generated.stream().map(name -> name.replace('/', '.')).sorted().forEach(command::add);
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = process.waitFor();
        if (exit != 0) {
            System.out.println("[bait-reachability-test] detail: -Xverify:all -> "
                    + output.trim().replace('\n', '|'));
        }
        return exit == 0;
    }

    private static int loadClasses(String jarPath, String[] classNames) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{Path.of(jarPath).toUri().toURL()}, null)) {
            loader.loadClass(APP_BINARY);
            for (String name : classNames) Class.forName(name, true, loader);
            return 0;
        } catch (Throwable t) {
            System.out.println("[bait-reachability-test] child load failed: " + t);
            return 1;
        }
    }

    private static Map<String, byte[]> snapshot(Workspace ws) {
        Map<String, byte[]> result = new LinkedHashMap<>();
        for (ClassNode node : ws.classes.values()) result.put(node.name + ".class", classBytes(ws, node.name));
        for (Map.Entry<String, byte[]> entry : ws.resources.entrySet()) {
            result.put("resource:" + entry.getKey(), entry.getValue().clone());
        }
        for (Map.Entry<String, String> entry : ws.manifestAttributes.entrySet()) {
            result.put("manifest:" + entry.getKey(), entry.getValue().getBytes(StandardCharsets.UTF_8));
        }
        return result;
    }

    private static boolean sameBytes(Map<String, byte[]> left, Map<String, byte[]> right) {
        if (!left.keySet().equals(right.keySet())) return false;
        for (String key : left.keySet()) {
            if (!Arrays.equals(left.get(key), right.get(key))) return false;
        }
        return true;
    }

    private static byte[] classBytes(Workspace ws, String name) {
        return JarWriter.serialize(ws.getClass(name), ws);
    }

    private static byte[] rawSerialize(ClassNode node) {
        ClassWriter writer = new ClassWriter(0);
        node.accept(writer);
        return writer.toByteArray();
    }

    private static MethodNode findMethod(ClassNode node, String name, String desc) {
        if (node == null) return null;
        for (MethodNode method : node.methods) {
            if (name.equals(method.name) && desc.equals(method.desc)) return method;
        }
        return null;
    }

    private static void writeSimpleJar(Path jar, byte[] appBytes) throws IOException {
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new JarEntry(APP + ".class"));
            out.write(appBytes);
            out.closeEntry();
        }
    }

    private static void deleteTree(Path root) throws IOException {
        try (Stream<Path> paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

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
        System.out.println("[bait-reachability-test] error: " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(5, trace.length); i++) {
            System.out.println("        at " + trace[i]);
        }
    }

    private static void summary() {
        System.out.printf("%n[bait-reachability-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private record Fixture(Workspace workspace, PassContext ctx, Path baselineJar, Path linkedJar,
                           byte[] originalApp, Set<String> generated, Set<String> hDecoys,
                           Map<String, Long> metrics) {
    }

    private record ProcessResult(int exit, String output) {
    }
}
