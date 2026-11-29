package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.util.CodeSizeEstimator;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof for the byte-exact code-size estimator (P55).
 *
 * <p>The JVM limits the {@code Code} attribute to 65&nbsp;535 <em>bytes</em>, but the
 * protection passes used to budget in <em>instructions</em>. A single {@code tableswitch}
 * is one instruction and several kilobytes, so a method could pass the instruction budget
 * and still be unloadable.</p>
 *
 * <p>The test has three parts:</p>
 * <ol>
 *   <li><strong>exactness</strong> — every instruction form is laid out and the estimate is
 *       compared with the real {@code code_length} of the serialized class;</li>
 *   <li><strong>the upper bound</strong> — the short {@code ldc} form is a lower bound, the
 *       upper bound is never below the real length;</li>
 *   <li><strong>the guard</strong> — a class whose method already fills the byte budget is
 *       built end to end, and the artifact still loads.</li>
 * </ol>
 */
public final class CodeSizeBudgetTest {

    private static int checks;
    private static int failures;

    private CodeSizeBudgetTest() {
    }

    public static void main(String[] args) throws Exception {
        checkInstructionForms();
        checkUpperBound();
        checkGuard(Files.createTempDirectory("aegisj-size-"));
        summary();
    }

    // -----------------------------------------------------------------
    // 1. exactness across the instruction set
    // -----------------------------------------------------------------

    private static void checkInstructionForms() {
        ClassNode owner = owner("size/Forms");
        addMethod(owner, "constants", constants());
        addMethod(owner, "wideLocals", wideLocals());
        addMethod(owner, "branches", branches());
        addMethod(owner, "switches", switches());
        addMethod(owner, "objects", objects());
        addMethod(owner, "fields", fields());
        addMethod(owner, "indy", indy(owner));
        addMethod(owner, "wideBranch", wideBranch());

        Map<String, Integer> exact = CodeSizeEstimator.exactCodeLengths(serialize(owner));
        check("the serializer produced a code length for every method",
                exact.size() == owner.methods.size(), "exact=" + exact.keySet());

        for (MethodNode method : owner.methods) {
            Integer real = exact.get(method.name + method.desc);
            int estimate = CodeSizeEstimator.estimate(method);
            check("P55 the estimate is byte-exact for " + method.name,
                    real != null && real == estimate,
                    "estimate=" + estimate + " real=" + real);
        }
    }

    private static MethodNode constants() {
        MethodNode m = method("constants", "()V");
        InsnList code = m.instructions;
        code.add(new InsnNode(Opcodes.ICONST_0));
        code.add(new VarInsnNode(Opcodes.ISTORE, 1));
        code.add(new IntInsnNode(Opcodes.BIPUSH, 100));
        code.add(new VarInsnNode(Opcodes.ISTORE, 1));
        code.add(new IntInsnNode(Opcodes.SIPUSH, 1000));
        code.add(new VarInsnNode(Opcodes.ISTORE, 1));
        code.add(new LdcInsnNode(123456789));
        code.add(new VarInsnNode(Opcodes.ISTORE, 1));
        code.add(new LdcInsnNode(1234567890123L));
        code.add(new VarInsnNode(Opcodes.LSTORE, 2));
        code.add(new LdcInsnNode(1.5d));
        code.add(new VarInsnNode(Opcodes.DSTORE, 4));
        code.add(new LdcInsnNode("hello"));
        code.add(new VarInsnNode(Opcodes.ASTORE, 6));
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxLocals = 7;
        m.maxStack = 2;
        return m;
    }

    private static MethodNode wideLocals() {
        MethodNode m = method("wideLocals", "()V");
        InsnList code = m.instructions;
        code.add(new InsnNode(Opcodes.ICONST_0));
        code.add(new VarInsnNode(Opcodes.ISTORE, 300));
        code.add(new VarInsnNode(Opcodes.ILOAD, 300));
        code.add(new VarInsnNode(Opcodes.ISTORE, 301));
        code.add(new org.objectweb.asm.tree.IincInsnNode(300, 1000));   // wide, var and incr
        code.add(new org.objectweb.asm.tree.IincInsnNode(300, 5));      // wide, var
        code.add(new org.objectweb.asm.tree.IincInsnNode(10, 1000));    // wide, incr
        code.add(new InsnNode(Opcodes.ICONST_0));
        code.add(new VarInsnNode(Opcodes.ISTORE, 10));
        code.add(new org.objectweb.asm.tree.IincInsnNode(10, 3));       // narrow
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxLocals = 302;
        m.maxStack = 1;
        return m;
    }

    private static MethodNode branches() {
        MethodNode m = method("branches", "()V");
        InsnList code = m.instructions;
        LabelNode first = new LabelNode();
        LabelNode second = new LabelNode();
        LabelNode third = new LabelNode();
        code.add(new InsnNode(Opcodes.ICONST_0));
        code.add(new JumpInsnNode(Opcodes.IFEQ, first));
        code.add(new JumpInsnNode(Opcodes.GOTO, second));
        code.add(first);
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new JumpInsnNode(Opcodes.IFNE, second));
        code.add(second);
        code.add(new InsnNode(Opcodes.ACONST_NULL));
        code.add(new JumpInsnNode(Opcodes.IFNULL, third));
        code.add(new InsnNode(Opcodes.ACONST_NULL));
        code.add(new JumpInsnNode(Opcodes.IFNONNULL, third));
        code.add(third);
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 1;
        return m;
    }

    private static MethodNode switches() {
        MethodNode m = method("switches", "()V");
        InsnList code = m.instructions;
        // Four switches at different offsets so every padding value (0..3) is exercised.
        for (int i = 0; i < 4; i++) {
            LabelNode end = new LabelNode();
            code.add(new InsnNode(Opcodes.ICONST_0));
            List<LabelNode> targets = new ArrayList<>();
            for (int t = 0; t <= 3 + i; t++) targets.add(end);
            code.add(new TableSwitchInsnNode(0, 2 + i, end, targets.toArray(new LabelNode[0])));
            code.add(end);
        }
        LabelNode end = new LabelNode();
        code.add(new InsnNode(Opcodes.ICONST_0));
        List<Integer> keys = List.of(-5, 0, 7, 1000);
        List<LabelNode> targets = new ArrayList<>();
        for (int i = 0; i < keys.size(); i++) targets.add(end);
        code.add(new LookupSwitchInsnNode(end, keys.stream().mapToInt(Integer::intValue).toArray(),
                targets.toArray(new LabelNode[0])));
        code.add(end);
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 1;
        return m;
    }

    private static MethodNode objects() {
        MethodNode m = method("objects", "()V");
        InsnList code = m.instructions;
        code.add(new InsnNode(Opcodes.ACONST_NULL));
        code.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
        code.add(new InsnNode(Opcodes.POP));
        code.add(new InsnNode(Opcodes.ACONST_NULL));
        code.add(new TypeInsnNode(Opcodes.INSTANCEOF, "java/lang/String"));
        code.add(new InsnNode(Opcodes.POP));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        code.add(new InsnNode(Opcodes.POP));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        code.add(new InsnNode(Opcodes.POP));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new MultiANewArrayInsnNode("[[I", 2));
        code.add(new InsnNode(Opcodes.POP));
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 2;
        return m;
    }

    private static MethodNode fields() {
        MethodNode m = method("fields", "()V");
        InsnList code = m.instructions;
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "size/Forms", "bsm",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                        + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;", false));
        code.add(new InsnNode(Opcodes.POP));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, "size/Forms", "count", "I"));
        code.add(new VarInsnNode(Opcodes.ISTORE, 0));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, "size/Forms", "count", "I"));
        code.add(new MethodInsnNode(Opcodes.INVOKEINTERFACE, "java/lang/Runnable", "run", "()V", true));
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 1;
        m.maxLocals = 1;
        return m;
    }

    private static MethodNode indy(ClassNode owner) {
        MethodNode m = method("indy", "()V");
        m.instructions.add(new InvokeDynamicInsnNode("x", "()V",
                new Handle(Opcodes.H_INVOKESTATIC, owner.name, "bsm",
                        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                                + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;", false)));
        m.instructions.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 1;
        return m;
    }

    /** A {@code goto} whose target is more than 32 767 bytes away must become {@code goto_w}. */
    private static MethodNode wideBranch() {
        MethodNode m = method("wideBranch", "()V");
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        m.instructions.add(start);
        m.instructions.add(new JumpInsnNode(Opcodes.GOTO, end));
        for (int i = 0; i < 20_000; i++) {
            m.instructions.add(new InsnNode(Opcodes.NOP));
        }
        m.instructions.add(end);
        m.instructions.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 0;
        return m;
    }

    // -----------------------------------------------------------------
    // 2. the upper bound never understates
    // -----------------------------------------------------------------

    private static void checkUpperBound() {
        ClassNode owner = owner("size/Bound");
        addMethod(owner, "many", manyConstants());
        Map<String, Integer> exact = CodeSizeEstimator.exactCodeLengths(serialize(owner));
        MethodNode method = owner.methods.get(owner.methods.size() - 1);
        Integer real = exact.get(method.name + method.desc);
        int shortForm = CodeSizeEstimator.estimate(method);
        int upper = CodeSizeEstimator.estimateUpperBound(method);
        check("P55 the short form is never larger than the real length",
                real != null && shortForm <= real, "estimate=" + shortForm + " real=" + real);
        check("P55 the upper bound is never smaller than the real length",
                real != null && upper >= real, "upper=" + upper + " real=" + real);
        check("P55 the short form underestimates a large constant pool",
                real != null && shortForm < real, "estimate=" + shortForm + " real=" + real);
    }

    /**
     * A method with enough distinct constants to push the constant pool past 255 entries, so
     * that at least some {@code ldc} instructions use the three-byte form.
     */
    private static MethodNode manyConstants() {
        MethodNode m = method("many", "()V");
        for (int i = 0; i < 400; i++) {
            m.instructions.add(new LdcInsnNode("constant-" + i + "-paddingsuffix"));
            m.instructions.add(new InsnNode(Opcodes.POP));
        }
        // Plus a few hundred distinct integers so the pool grows well past 255.
        for (int i = 0; i < 200; i++) {
            m.instructions.add(new LdcInsnNode(1_000_000 + i));
            m.instructions.add(new InsnNode(Opcodes.POP));
        }
        m.instructions.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 1;
        return m;
    }

    // -----------------------------------------------------------------
    // 3. the guard: an over-budget method is left alone and still loads
    // -----------------------------------------------------------------

    private static void checkGuard(Path work) throws Exception {
        Path input = hugeFixture(work);
        Path output = work.resolve("protected.jar");
        AegisException failure = build(work, input);
        check("P55 the build of an over-budget method succeeds",
                failure == null, failure == null ? "" : describe(failure));
        if (failure != null) return;

        Map<String, Integer> before = codeLengths(input, "size/Huge");
        String mapped = mappedClass(work.resolve("mapping.txt"), "size/Huge");
        check("P55 the protected class was renamed", mapped != null, "mapped=" + mapped);
        if (mapped == null) return;
        Map<String, Integer> after = codeLengths(output, mapped);

        int hugeBefore = max(before);
        int hugeAfter = max(after);
        System.out.println("[size] huge before=" + hugeBefore + " after=" + hugeAfter);
        check("P55 the over-budget method is still present",
                hugeBefore > 60_000 && hugeAfter > 60_000,
                "before=" + hugeBefore + " after=" + hugeAfter);
        check("P55 the over-budget method was not grown",
                hugeAfter <= hugeBefore, "before=" + hugeBefore + " after=" + hugeAfter);
        check("P55 the over-budget method still fits the JVM limit",
                hugeAfter <= CodeSizeEstimator.JVM_CODE_LIMIT, "after=" + hugeAfter);
        check("P55 the other methods in the same class were still transformed",
                total(after) > total(before),
                "before=" + total(before) + " after=" + total(after));

        // The artifact must load. A method that was grown past the limit fails here with
        // "ClassFormatError: Code length exceeds limit of 65535 bytes".
        check("P55 the artifact loads", loads(output, mapped));
    }

    /** A method that is already within a few dozen bytes of the JVM limit. */
    private static MethodNode huge() {
        MethodNode m = method("huge", "()V");
        InsnList code = m.instructions;
        // Each tableswitch costs 1 + padding + 12 + 4 * entries bytes.
        int entries = 1000;
        int worstCaseSwitch = 1 + 3 + 12 + 4 * entries;
        while (CodeSizeEstimator.estimate(m) + worstCaseSwitch + 1 <= 65_480) {
            LabelNode end = new LabelNode();
            code.add(new InsnNode(Opcodes.ICONST_0));
            LabelNode[] targets = new LabelNode[entries];
            java.util.Arrays.fill(targets, end);
            code.add(new TableSwitchInsnNode(0, entries - 1, end, targets));
            code.add(end);
        }
        code.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 1;
        return m;
    }

    private static Path hugeFixture(Path work) throws Exception {
        ClassNode owner = owner("size/Huge");
        addMethod(owner, "huge", huge());
        MethodNode small = method("small", "()I");
        small.instructions.add(new LdcInsnNode(7));
        small.instructions.add(new InsnNode(Opcodes.IRETURN));
        small.maxStack = 1;
        addMethod(owner, "small", small);
        addMethod(owner, "main", mainMethod());
        owner.fields.add(new org.objectweb.asm.tree.FieldNode(Opcodes.ACC_PUBLIC
                | Opcodes.ACC_STATIC, "count", "I", null, 0));

        Path jar = work.resolve("huge.jar");
        try (var out = new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new JarEntry("size/Huge.class"));
            out.write(serialize(owner));
            out.closeEntry();
        }
        return jar;
    }

    private static MethodNode mainMethod() {
        MethodNode m = method("main", "([Ljava/lang/String;)V");
        m.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out",
                "Ljava/io/PrintStream;"));
        m.instructions.add(new LdcInsnNode("huge-ok"));
        m.instructions.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream",
                "println", "(Ljava/lang/String;)V", false));
        m.instructions.add(new InsnNode(Opcodes.RETURN));
        m.maxStack = 2;
        m.maxLocals = 1;
        return m;
    }

    private static AegisException build(Path work, Path input) {
        Path yaml = work.resolve("config.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7A55D0F2B7C1931\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: false\n"
                    + "  statefulDecoders: false\n"
                    + "packager:\n"
                    + "  enabled: false\n"
                    + "verify:\n"
                    + "  enabled: false\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            return new AegisException("cannot write the config", e);
        }
        Config cfg;
        try {
            cfg = Config.load(yaml);
        } catch (AegisException e) {
            return e;
        }
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = work.resolve("protected.jar");
        cfg.mappingFile = work.resolve("mapping.txt");
        cfg.canaryFile = work.resolve("canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    // -----------------------------------------------------------------
    // helpers
    // -----------------------------------------------------------------

    private static ClassNode owner(String name) {
        ClassNode cn = new ClassNode();
        cn.version = Opcodes.V17;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = name;
        cn.superName = "java/lang/Object";
        // A bootstrap method so INVOKEDYNAMIC serializes.
        MethodNode bsm = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "bsm",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                        + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;", null, null);
        bsm.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
        bsm.instructions.add(new InsnNode(Opcodes.ARETURN));
        cn.methods.add(bsm);
        return cn;
    }

    private static MethodNode method(String name, String descriptor) {
        return new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, name, descriptor, null, null);
    }

    private static void addMethod(ClassNode owner, String name, MethodNode method) {
        owner.methods.add(method);
    }

    private static byte[] serialize(ClassNode owner) {
        ClassWriter writer = new ClassWriter(0);
        owner.accept(writer);
        return writer.toByteArray();
    }

    private static Map<String, Integer> codeLengths(Path jar, String internalName) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(internalName + ".class");
            if (entry == null) return Map.of();
            return CodeSizeEstimator.exactCodeLengths(file.getInputStream(entry).readAllBytes());
        }
    }

    private static int max(Map<String, Integer> lengths) {
        int max = 0;
        for (int value : lengths.values()) max = Math.max(max, value);
        return max;
    }

    private static int total(Map<String, Integer> lengths) {
        int total = 0;
        for (int value : lengths.values()) total += value;
        return total;
    }

    private static String mappedClass(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) return null;
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return null;
    }

    private static boolean loads(Path jar, String internalName) {
        if (internalName == null) return false;
        try {
            // The main class may have been renamed, so the class is loaded by name and the
            // load is what proves the Code attributes are still legal.
            Path classes = Files.createTempDirectory("aegisj-load-");
            String program = "public class Probe { public static void main(String[] a) "
                    + "throws Exception { Class.forName(\"" + internalName.replace('/', '.')
                    + "\"); System.out.println(\"huge-ok\"); } }";
            Path source = classes.resolve("Probe.java");
            Files.writeString(source, program, StandardCharsets.UTF_8);
            int compiled = javax.tools.ToolProvider.getSystemJavaCompiler()
                    .run(null, null, null, "-d", classes.toString(), source.toString());
            if (compiled != 0) return false;
            ProcessBuilder loader = new ProcessBuilder("java", "-cp",
                    classes + java.io.File.pathSeparator + jar, "Probe");
            loader.redirectErrorStream(true);
            Process process = loader.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out.contains("huge-ok");
        } catch (Exception e) {
            System.out.println("[size] load failed: " + e);
            return false;
        }
    }

    private static String describe(Throwable failure) {
        StringBuilder sb = new StringBuilder(failure.getClass().getName());
        sb.append(": ").append(failure.getMessage());
        Throwable cause = failure.getCause();
        int depth = 0;
        while (cause != null && depth++ < 6) {
            sb.append(" <- ").append(cause.getClass().getName())
                    .append(": ").append(cause.getMessage());
            cause = cause.getCause();
        }
        return sb.toString();
    }

    private static void check(String what, boolean ok, String detail) {
        checks++;
        if (ok) {
            System.out.println("[PASS] " + what);
        } else {
            failures++;
            System.out.println("[FAIL] " + what + (detail == null || detail.isEmpty()
                    ? "" : " -- " + detail));
        }
    }

    private static void check(String what, boolean ok) {
        check(what, ok, "");
    }

    private static void summary() {
        System.out.println("[size] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[size] FAIL");
            System.exit(1);
        }
        System.out.println("[size] PASS");
    }
}
