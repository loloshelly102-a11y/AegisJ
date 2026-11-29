package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import javax.tools.ToolProvider;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * Proof for the opt-in SSA local slot splitter.
 *
 * <p>The fixture is generated with ASM on purpose: slot 1 is written as an {@code int} on
 * one branch and as a reference on the other. That is legal bytecode (the slot is not read
 * after the merge), but it is exactly the shape {@code ControlFlowFlattener} declines. The
 * splitter gives the reference its own slot; the off/on builds are compared at the bytecode
 * level and at runtime.</p>
 */
public final class SsaSlotSplittingTest {

    private static int checks;
    private static int failures;

    private SsaSlotSplittingTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-ssa-");
        Path input = fixtureJar(work);

        String plain = run(input, "ssa.Sample");
        check("the plaintext fixture runs", "ok".equals(plain), "output=" + plain);

        Path off = work.resolve("off.jar");
        AegisException offFailure = build(work, input, off, false, false, "off");
        check("the splitter-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }
        ClassNode offClass = readClass(off, mappedClass(work.resolve("off-mapping.txt"),
                "ssa/Sample"));
        List<Integer> offStores = storeSlots(offClass);
        check("the fixture really reuses one slot for both types", offStores.size() >= 2
                        && offStores.get(0).equals(offStores.get(offStores.size() - 1)),
                "slots=" + offStores);

        Path on = work.resolve("on.jar");
        AegisException onFailure = build(work, input, on, true, false, "on");
        check("the splitter-on build succeeds", onFailure == null,
                onFailure == null ? "" : describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }
        ClassNode onClass = readClass(on, mappedClass(work.resolve("on-mapping.txt"),
                "ssa/Sample"));
        List<Integer> onStores = storeSlots(onClass);
        check("the splitter gives the second type its own slot", onStores.size() >= 2
                        && !onStores.get(0).equals(onStores.get(onStores.size() - 1)),
                "slots=" + onStores);
        check("the split method still has the same descriptor",
                onClass != null && onClass.methods.stream()
                        .anyMatch(m -> "(Z)Ljava/lang/String;".equals(m.desc)), "");
        check("the split class passes CheckClassAdapter", verifies(on), "");

        Path cff = work.resolve("cff.jar");
        AegisException cffFailure = build(work, input, cff, true, true, "cff");
        check("the splitter + flattener build succeeds", cffFailure == null,
                cffFailure == null ? "" : describe(cffFailure));
        if (cffFailure == null) {
            ClassNode cffClass = readClass(cff, mappedClass(work.resolve("cff-mapping.txt"),
                    "ssa/Sample"));
            check("the split method is now accepted by the flattener",
                    hasSwitch(cffClass), "methods=" + methodShapes(cffClass));
        }

        String protectedOut = run(on, mappedClass(work.resolve("on-mapping.txt"), "ssa/Sample"));
        check("the split artifact behaves exactly like the plaintext build",
                "ok".equals(protectedOut), "output=" + protectedOut);

        summary();
    }

    private static boolean verifies(Path jar) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                StringWriter writer = new StringWriter();
                CheckClassAdapter.verify(new ClassReader(bytes), false,
                        new PrintWriter(writer));
                if (writer.toString().contains("AnalyzerException")
                        || writer.toString().contains("Error")) return false;
            }
        }
        return true;
    }

    private static boolean hasSwitch(ClassNode cn) {        if (cn == null) return false;
        for (MethodNode mn : cn.methods) {
            if (!"(Z)Ljava/lang/String;".equals(mn.desc)) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (insn.getOpcode() == Opcodes.TABLESWITCH
                        || insn.getOpcode() == Opcodes.LOOKUPSWITCH) return true;
            }
        }
        return false;
    }

    private static List<String> methodShapes(ClassNode cn) {
        List<String> out = new ArrayList<>();
        if (cn == null) return out;
        for (MethodNode mn : cn.methods) out.add(mn.name + mn.desc);
        return out;
    }

    private static List<Integer> storeSlots(ClassNode cn) {
        List<Integer> out = new ArrayList<>();
        if (cn == null) return out;
        for (MethodNode mn : cn.methods) {
            if (!"(Z)Ljava/lang/String;".equals(mn.desc)) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (!(insn instanceof VarInsnNode var)) continue;
                if (var.getOpcode() == Opcodes.ISTORE || var.getOpcode() == Opcodes.ASTORE) {
                    out.add(var.var);
                }
            }
        }
        return out;
    }

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(internalName + ".class");
            if (entry == null) return null;
            byte[] bytes;
            try (var in = file.getInputStream(entry)) {
                bytes = in.readAllBytes();
            }
            ClassNode node = new ClassNode(Opcodes.ASM9);
            new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
            return node;
        }
    }

    private static String mappedClass(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) return original;
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return original;
    }

    private static AegisException build(Path work, Path input, Path output,
                                        boolean ssa, boolean cff, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DEAA33CC55\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "ssa:\n"
                    + "  enabled: " + ssa + "\n"
                    + "entryPoints:\n"
                    + "  - ssa.Sample\n"
                    + "keyedCff:\n"
                    + "  enabled: " + cff + "\n"
                    + "bait:\n"
                    + "  enabled: false\n"
                    + "  lureCount: 0\n"
                    + "  decoyClasses: false\n"
                    + "  decoyCallGraph: false\n"
                    + "  mirrorClasses: false\n"
                    + "decompilerTraps:\n"
                    + "  enabled: false\n"
                    + "extraction:\n"
                    + "  enabled: false\n"
                    + "controlFlow:\n"
                    + "  timeWasters: false\n"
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
        cfg.ssa.enabled = ssa;
        cfg.keyedCff.enabled = cff;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path jar = work.resolve("ssa.jar");
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
                "ssa/Sample", null, "java/lang/Object", null);

        MethodVisitor f = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "f", "(Z)Ljava/lang/String;", null, null);
        f.visitCode();
        Label other = new Label();
        Label merge = new Label();
        f.visitVarInsn(Opcodes.ILOAD, 0);
        f.visitJumpInsn(Opcodes.IFEQ, other);
        f.visitInsn(Opcodes.ICONST_1);
        f.visitVarInsn(Opcodes.ISTORE, 1);
        f.visitJumpInsn(Opcodes.GOTO, merge);
        f.visitLabel(other);
        f.visitLdcInsn("s");
        f.visitVarInsn(Opcodes.ASTORE, 1);
        f.visitLabel(merge);
        f.visitLdcInsn("ok");
        f.visitInsn(Opcodes.ARETURN);
        f.visitMaxs(0, 0);
        f.visitEnd();

        MethodVisitor main = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "main", "([Ljava/lang/String;)V", null, null);
        main.visitCode();
        main.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out",
                "Ljava/io/PrintStream;");
        main.visitInsn(Opcodes.ICONST_1);
        main.visitMethodInsn(Opcodes.INVOKESTATIC, "ssa/Sample", "f",
                "(Z)Ljava/lang/String;", false);
        main.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println",
                "(Ljava/lang/String;)V", false);
        main.visitInsn(Opcodes.RETURN);
        main.visitMaxs(0, 0);
        main.visitEnd();
        cw.visitEnd();

        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new JarEntry("ssa/Sample.class"));
            out.write(cw.toByteArray());
            out.closeEntry();
        }
        return jar;
    }

    private static String run(Path jar, String mainClass) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(), mainClass);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return output.trim();
        } catch (Exception e) {
            return null;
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

    private static void summary() {
        System.out.println("[ssa] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[ssa] FAIL");
            System.exit(1);
        }
        System.out.println("[ssa] PASS");
    }
}
