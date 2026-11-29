package com.aegisj;

import com.aegisj.annotations.AnnotationPass;
import com.aegisj.analysis.AnalysisPass;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarIngestor;
import com.aegisj.ingest.JarWriter;
import com.aegisj.module.ARenamer;
import com.aegisj.module.BTrimmer;
import com.aegisj.module.CConstantEncryptor;
import com.aegisj.module.FVirtualizer;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.JarFile;
import java.util.stream.Stream;

/**
 * Plain-Java proof that ITEM D annotations change the obfuscation pipeline.
 *
 * <p>The pass order is assembled explicitly here rather than through the manager, so
 * the test is independent of when another agent wires {@link AnnotationPass} into it.
 * Each assertion is deliberately paired with an unannotated sibling: if the annotation pass
 * were ignored, the annotated member would be renamed/trimmed/left in cleartext just like the
 * sibling and the test would fail.</p>
 */
public final class AnnotationPipelineTest {

    private static final String METHOD_SECRET = "ANNOTATED_METHOD_SECRET_9f2c1d";
    private static final String FIELD_SECRET = "ANNOTATED_FIELD_SECRET_7a1c";
    private static final String SIBLING_SECRET = "UNANNOTATED_SIBLING_4b8e2a";

    private static int checks;
    private static int failures;

    private static final String KEEP_ALIVE_SOURCE = """
            package fixture;
            import java.lang.annotation.*;
            @Retention(RetentionPolicy.CLASS)
            @Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD})
            public @interface KeepAlive {}
            """;

    private static final String FROZEN_SOURCE = """
            package fixture;
            import com.aegisj.annotations.NoObfuscate;
            @NoObfuscate
            public final class Frozen {
                public static String frozenClassMethod() { return "frozen-value"; }
                private static String frozenPrivate() { return "frozen-private-value"; }
            }
            """;

    private static final String ANNOTATED_SOURCE = """
            package fixture;
            import com.aegisj.annotations.*;
            public final class Annotated {
                @EncryptString
                public static String encryptedMethod() { return "ANNOTATED_METHOD_SECRET_9f2c1d"; }

                public static String plainSibling() { return "UNANNOTATED_SIBLING_4b8e2a"; }

                @EncryptString
                private static final String ENCRYPTED_FIELD = "ANNOTATED_FIELD_SECRET_7a1c";

                @NoObfuscate
                public static int keepMethodName() { return 1; }

                public static int renameMe() { return 2; }

                @NoObfuscate
                private static int keepPrivateMethod() { return 3; }

                private static int removePrivateMethod() { return 4; }

                @KeepAlive
                private static int keepByCustomAnnotation() { return 5; }

                @Decoy
                private static int decoyHook() { return 6; }

                @Decoy
                private static final String DECOY_SECRET = "decoy-only";

                @Virtualize
                public static int virtualizedXor(int a, int b) { return a ^ b; }
            }
            """;

    private AnnotationPipelineTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-annotation-test-");
        Path input = fixtureJar(work);
        Path output = work.resolve("annotated-out.jar");
        System.out.println("[annotation-test] fixture = " + input);

        Config cfg = new Config();
        cfg.profile = Profile.BALANCED;
        cfg.seed = 12345L;
        cfg.verbose = false;
        cfg.emitMapping = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve("mapping.txt");
        cfg.applyProfile(); // BALANCED disables the virtualizer; @Virtualize must re-enable it
        cfg.constants.encryptStrings = false; // @EncryptString must work as an opt-in
        cfg.constants.integerLongMbaBlending = false; // keep the VM target liftable
        cfg.verify.enabled = false;
        cfg.bait.enabled = false;
        cfg.integrity.enabled = false;
        cfg.packager.enabled = false;
        cfg.reflection.enabled = false;
        cfg.controlFlow.enabled = false;
        check("config has no YAML virtualizer.methods entry", cfg.virtualizer.methods.isEmpty());
        check("profile leaves virtualizer disabled", !cfg.virtualizer.enabled);

        PassContext ctx = new PassContext(JarIngestor.ingest(input), cfg, new RandomSource(cfg.seed));
        // Annotation pass first, then the relevant transformation passes in pipeline order.
        List<Pass> pipeline = List.of(
                new AnnotationPass(),
                new AnalysisPass(),
                new BTrimmer(),
                new ARenamer(),
                new CConstantEncryptor(),
                new FVirtualizer());
        for (Pass pass : pipeline) {
            if (pass.enabled(cfg)) pass.apply(ctx);
        }
        JarWriter.write(ctx.workspace, output, cfg);
        check("output JAR was written", Files.isRegularFile(output) && Files.size(output) > 0);

        Map<String, ClassNode> out = readClasses(output);

        // --- 1. NoObfuscate (class + method level) and exemptions -----------------
        ClassNode frozen = out.get("fixture/Frozen");
        check("class-level @NoObfuscate preserves the class name", frozen != null);
        check("class-level @NoObfuscate preserves its methods", frozen != null
                && hasMethod(frozen, "frozenClassMethod") && hasMethod(frozen, "frozenPrivate"));
        check("method-level @NoObfuscate preserves the method name",
                hasMethodAnywhere(out, "keepMethodName"));
        check("unannotated sibling method is renamed", !hasMethodAnywhere(out, "renameMe"));
        check("@NoObfuscate private method survives trimming",
                hasMethodAnywhere(out, "keepPrivateMethod"));
        check("unannotated private sibling is trimmed",
                !hasMethodAnywhere(out, "removePrivateMethod"));
        check("*Keep* annotation is honoured as an exemption",
                hasMethodAnywhere(out, "keepByCustomAnnotation"));

        // --- 2. Virtualize --------------------------------------------------------
        check("@Virtualize enabled the virtualizer without YAML methods", cfg.virtualizer.enabled);
        check("@Virtualize registered owner#name target",
                ctx.annotatedVirtualize.contains("fixture/Annotated#virtualizedXor"));
        check("@Virtualize method invokes com/aegisj/rt/AegisVM.run",
                hasVmRun(out, "(II)I"));
        check("virtualizer metric recorded", ctx.metrics.get("virtualizer.methods") >= 1);

        // --- 3. EncryptString -----------------------------------------------------
        check("@EncryptString registered the method in PassContext",
                ctx.annotatedEncryptString.contains("fixture/Annotated#encryptedMethod"));
        check("@EncryptString replaced the method's string literal",
                !containsPlainLdc(out, METHOD_SECRET));
        check("unannotated sibling literal is left untouched",
                containsPlainLdc(out, SIBLING_SECRET));
        check("@EncryptString registered the field in PassContext",
                ctx.annotatedEncryptString.contains("fixture/Annotated#ENCRYPTED_FIELD"));
        String encryptedOwner = ctx.nameMapping.getOrDefault("fixture/Annotated", "fixture/Annotated");
        String encryptedField = ctx.fieldMapping.get("fixture/Annotated#ENCRYPTED_FIELD");
        check("@EncryptString encrypted the static final field value",
                encryptedField != null && hasField(out.get(encryptedOwner), encryptedField)
                        && !containsFieldValue(out, FIELD_SECRET));

        // --- 4. Decoy -------------------------------------------------------------
        check("@Decoy method survives trimming and renaming",
                hasMethodAnywhere(out, "decoyHook"));
        check("@Decoy field survives trimming and renaming",
                hasFieldAnywhere(out, "DECOY_SECRET"));

        // --- 5. Context sets ------------------------------------------------------
        check("class-level NoObfuscate recorded in ctx", ctx.annotatedNoObfuscate.contains("fixture/Frozen"));
        check("method-level NoObfuscate recorded in ctx",
                ctx.annotatedNoObfuscate.contains("fixture/Annotated#keepMethodName"));
        check("decoy recorded in ctx", ctx.annotatedDecoy.contains("fixture/Annotated#decoyHook"));
        check("excludedClasses updated from annotations", cfg.excludedClasses.contains("fixture/Frozen"));
        check("excludedMembers updated from annotations",
                cfg.excludedMembers.contains("fixture/Annotated.keepMethodName"));

        System.out.printf("%n[annotation-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // --- fixture construction -----------------------------------------------------

    private static Path fixtureJar(Path work) throws Exception {
        Path sources = Files.createDirectories(work.resolve("src/fixture"));
        Path classes = Files.createDirectories(work.resolve("classes"));
        Files.writeString(sources.resolve("KeepAlive.java"), KEEP_ALIVE_SOURCE, StandardCharsets.UTF_8);
        Files.writeString(sources.resolve("Frozen.java"), FROZEN_SOURCE, StandardCharsets.UTF_8);
        Files.writeString(sources.resolve("Annotated.java"), ANNOTATED_SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required to compile the fixture");
        }
        List<String> sourceFiles = List.of(
                sources.resolve("KeepAlive.java").toString(),
                sources.resolve("Frozen.java").toString(),
                sources.resolve("Annotated.java").toString());
        List<String> argv = new ArrayList<>(List.of(
                "--release", "21",
                "-encoding", "UTF-8",
                "-cp", System.getProperty("java.class.path"),
                "-d", classes.toString()));
        argv.addAll(sourceFiles);
        int result = compiler.run(null, null, null, argv.toArray(new String[0]));
        if (result != 0) {
            throw new IllegalStateException("Fixture compilation failed with exit code " + result);
        }

        List<Path> classFiles;
        try (Stream<Path> paths = Files.walk(classes)) {
            classFiles = paths.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".class"))
                    .sorted(Comparator.comparing(Path::toString))
                    .toList();
        }
        Path jar = work.resolve("annotated-input.jar");
        try (OutputStream out = Files.newOutputStream(jar);
             JarOutputStream jout = new JarOutputStream(out)) {
            for (Path classFile : classFiles) {
                String name = classes.relativize(classFile).toString().replace('\\', '/');
                jout.putNextEntry(new JarEntry(name));
                jout.write(Files.readAllBytes(classFile));
                jout.closeEntry();
            }
        }
        return jar;
    }

    // --- ASM readers --------------------------------------------------------------

    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")
                        || entry.getName().startsWith("META-INF/")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode cn = new ClassNode();
                new ClassReader(bytes).accept(cn, ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
                result.put(cn.name, cn);
            }
        }
        return result;
    }

    private static boolean hasMethod(ClassNode cn, String name) {
        if (cn == null || cn.methods == null) return false;
        for (MethodNode mn : cn.methods) {
            if (mn.name.equals(name)) return true;
        }
        return false;
    }

    private static boolean hasMethodAnywhere(Map<String, ClassNode> classes, String name) {
        for (ClassNode cn : classes.values()) {
            if (hasMethod(cn, name)) return true;
        }
        return false;
    }

    private static boolean hasField(ClassNode cn, String name) {
        if (cn == null || cn.fields == null) return false;
        for (FieldNode fn : cn.fields) {
            if (fn.name.equals(name)) return true;
        }
        return false;
    }

    private static boolean hasFieldAnywhere(Map<String, ClassNode> classes, String name) {
        for (ClassNode cn : classes.values()) {
            if (hasField(cn, name)) return true;
        }
        return false;
    }

    private static boolean containsPlainLdc(Map<String, ClassNode> classes, String literal) {
        for (ClassNode cn : classes.values()) {
            for (MethodNode mn : cn.methods) {
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String text
                            && text.equals(literal)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean containsFieldValue(Map<String, ClassNode> classes, String literal) {
        for (ClassNode cn : classes.values()) {
            for (FieldNode fn : cn.fields) {
                if (fn.value instanceof String text && text.equals(literal)) return true;
            }
        }
        return false;
    }

    /** True when some method with the given descriptor calls AegisVM.run. */
    private static boolean hasVmRun(Map<String, ClassNode> classes, String desc) {
        for (ClassNode cn : classes.values()) {
            for (MethodNode mn : cn.methods) {
                if (!mn.desc.equals(desc)) continue;
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof MethodInsnNode call
                            && call.getOpcode() == Opcodes.INVOKESTATIC
                            && "com/aegisj/rt/AegisVM".equals(call.owner)
                            && "run".equals(call.name)) {
                        return true;
                    }
                }
            }
        }
        return false;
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
}
