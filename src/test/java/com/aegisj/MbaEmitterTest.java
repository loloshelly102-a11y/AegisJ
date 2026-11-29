package com.aegisj;

import com.aegisj.module.MbaEmitter;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

public final class MbaEmitterTest implements Opcodes {

    private static int checks;
    private static int failures;

    private MbaEmitterTest() {
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("aegisj-mba-emitter-");
        try {
            ClassNode node = new ClassNode();
            node.version = V21;
            node.access = ACC_PUBLIC | ACC_SUPER;
            node.name = "fixture/MbaFixture";
            node.superName = "java/lang/Object";
            for (int shape = 0; shape < 3; shape++) {
                addMethod(node, "addInt" + shape, "(II)I", false, shape);
                addMethod(node, "addLong" + shape, "(JJ)J", true, shape);
            }

            ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            node.accept(writer);
            byte[] bytecode = writer.toByteArray();
            Path jar = dir.resolve("fixture.jar");
            try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
                out.putNextEntry(new JarEntry("fixture/MbaFixture.class"));
                out.write(bytecode);
                out.closeEntry();
            }

            try (URLClassLoader loader = new URLClassLoader(
                    new URL[]{jar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
                StringWriter report = new StringWriter();
                CheckClassAdapter.verify(new ClassReader(bytecode), loader, false,
                        new PrintWriter(report));
                check("all MBA identities verify", report.toString().isBlank(), report.toString());

                Class<?> fixture = loader.loadClass("fixture.MbaFixture");
                checkBoundaries(fixture);
                checkRandomInputs(fixture);
            }
            check("no uniform MBA helper calls remain", node.methods.stream()
                    .noneMatch(MbaEmitterTest::callsMbaHelper));
            Set<String> shapes = new HashSet<>();
            for (MethodNode method : node.methods) {
                if (method.name.startsWith("addInt")) {
                    StringBuilder opcodes = new StringBuilder();
                    for (AbstractInsnNode insn : method.instructions.toArray()) {
                        if (insn.getOpcode() >= 0) opcodes.append(insn.getOpcode()).append(',');
                    }
                    shapes.add(opcodes.toString());
                }
            }
            check("three distinct inline MBA shapes are emitted", shapes.size() == 3,
                    "found=" + shapes.size());
            checkExpansionLimits();
        } finally {
            deleteTree(dir);
        }
        System.out.printf("%n[mba-emitter] %d checks, %d failures%n", checks, failures);
        if (failures != 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static void addMethod(ClassNode owner, String name, String descriptor,
                                  boolean wide, int shape) {
        MethodNode method = new MethodNode(ACC_PUBLIC | ACC_STATIC, name, descriptor, null, null);
        method.instructions.add(new VarInsnNode(wide ? LLOAD : ILOAD, 0));
        method.instructions.add(new VarInsnNode(wide ? LLOAD : ILOAD, wide ? 2 : 1));
        AbstractInsnNode addition = new InsnNode(wide ? LADD : IADD);
        method.instructions.add(addition);
        method.instructions.add(new InsnNode(wide ? LRETURN : IRETURN));
        method.maxStack = 4;
        method.maxLocals = wide ? 4 : 2;
        owner.methods.add(method);

        Random fixed = new Random() {
            @Override
            public int nextInt(int bound) {
                return shape;
            }
        };
        boolean replaced = new MbaEmitter(method, fixed).replace(addition);
        if (!replaced) throw new AssertionError("addition was not replaced for " + name);
    }

    private static void checkBoundaries(Class<?> fixture) throws Exception {
        int[] ints = {Integer.MIN_VALUE, Integer.MAX_VALUE, -1, 0, 1, 0x55555555, (int) 0xAAAAAAAAL};
        long[] longs = {Long.MIN_VALUE, Long.MAX_VALUE, -1L, 0L, 1L, 0x5555555555555555L,
                0xAAAAAAAAAAAAAAAAL};
        for (int shape = 0; shape < 3; shape++) {
            Method intMethod = fixture.getMethod("addInt" + shape, int.class, int.class);
            Method longMethod = fixture.getMethod("addLong" + shape, long.class, long.class);
            boolean intsOk = true;
            boolean longsOk = true;
            for (int left : ints) {
                for (int right : ints) {
                    intsOk &= (int) intMethod.invoke(null, left, right) == left + right;
                }
            }
            for (long left : longs) {
                for (long right : longs) {
                    longsOk &= (long) longMethod.invoke(null, left, right) == left + right;
                }
            }
            check("int identity " + shape + " preserves wrapping boundaries", intsOk);
            check("long identity " + shape + " preserves wrapping boundaries", longsOk);
        }
    }

    private static void checkRandomInputs(Class<?> fixture) throws Exception {
        Random random = new Random(0x4D4241L);
        for (int shape = 0; shape < 3; shape++) {
            Method intMethod = fixture.getMethod("addInt" + shape, int.class, int.class);
            Method longMethod = fixture.getMethod("addLong" + shape, long.class, long.class);
            boolean intsOk = true;
            boolean longsOk = true;
            for (int i = 0; i < 500; i++) {
                int left = random.nextInt();
                int right = random.nextInt();
                long wideLeft = random.nextLong();
                long wideRight = random.nextLong();
                intsOk &= (int) intMethod.invoke(null, left, right) == left + right;
                longsOk &= (long) longMethod.invoke(null, wideLeft, wideRight) == wideLeft + wideRight;
            }
            check("int identity " + shape + " preserves random inputs", intsOk);
            check("long identity " + shape + " preserves random inputs", longsOk);
        }
    }

    private static void checkExpansionLimits() {
        MethodNode capped = new MethodNode(ACC_PUBLIC | ACC_STATIC, "capped", "(II)I", null, null);
        AbstractInsnNode[] additions = new AbstractInsnNode[100];
        for (int i = 0; i < additions.length; i++) {
            capped.instructions.add(new VarInsnNode(ILOAD, 0));
            capped.instructions.add(new VarInsnNode(ILOAD, 1));
            additions[i] = new InsnNode(IADD);
            capped.instructions.add(additions[i]);
        }
        capped.instructions.add(new InsnNode(IRETURN));
        capped.maxLocals = 2;
        capped.maxStack = 2;

        MbaEmitter emitter = new MbaEmitter(capped, new Random(7));
        int replaced = 0;
        for (AbstractInsnNode addition : additions) {
            if (emitter.replace(addition)) replaced++;
        }
        check("per-method MBA replacement count is capped", replaced == 64, "replaced=" + replaced);
        check("capped method remains below the instruction ceiling",
                capped.instructions.size() < MbaEmitter.MAX_METHOD_INSTRUCTIONS,
                "instructions=" + capped.instructions.size());

        // The boundary method is built so that the replacement lands exactly on the
        // instruction ceiling. The growth budget and the ceiling are the emitter's own
        // constants, so the test never hard-codes the shape of the emitted identity.
        int overhead = 4; // ILOAD, ILOAD, IADD, IRETURN
        int boundaryNops = MbaEmitter.MAX_METHOD_INSTRUCTIONS
                - MbaEmitter.MAX_EXPANSION_GROWTH - overhead;
        MethodNode boundary = new MethodNode(ACC_PUBLIC | ACC_STATIC, "boundary", "(II)I", null, null);
        for (int i = 0; i < boundaryNops; i++) boundary.instructions.add(new InsnNode(NOP));
        boundary.instructions.add(new VarInsnNode(ILOAD, 0));
        boundary.instructions.add(new VarInsnNode(ILOAD, 1));
        AbstractInsnNode boundaryAddition = new InsnNode(IADD);
        boundary.instructions.add(boundaryAddition);
        boundary.instructions.add(new InsnNode(IRETURN));
        boundary.maxLocals = 2;
        boundary.maxStack = 2;
        Random xorShape = new Random() {
            @Override
            public int nextInt(int bound) {
                return 1;
            }
        };
        check("MBA expansion may reach the instruction ceiling exactly",
                new MbaEmitter(boundary, xorShape).replace(boundaryAddition)
                        && boundary.instructions.size() == MbaEmitter.MAX_METHOD_INSTRUCTIONS
                        && boundary.maxLocals == 5);

        MethodNode oversized = new MethodNode(ACC_PUBLIC | ACC_STATIC, "oversized", "(II)I", null, null);
        for (int i = 0; i < boundaryNops + 1; i++) oversized.instructions.add(new InsnNode(NOP));
        oversized.instructions.add(new VarInsnNode(ILOAD, 0));
        oversized.instructions.add(new VarInsnNode(ILOAD, 1));
        AbstractInsnNode oversizedAddition = new InsnNode(IADD);
        oversized.instructions.add(oversizedAddition);
        oversized.instructions.add(new InsnNode(IRETURN));
        oversized.maxLocals = 2;
        oversized.maxStack = 2;
        int oversizedSize = oversized.instructions.size();
        check("MBA expansion is rejected before exceeding the instruction ceiling",
                !new MbaEmitter(oversized, new Random(7)).replace(oversizedAddition)
                        && oversized.instructions.size() == oversizedSize
                        && oversized.maxLocals == 2);
    }

    private static boolean callsMbaHelper(MethodNode method) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && call.owner.equals("com/aegisj/rt/CipherKit")
                    && call.name.startsWith("mbaAdd")) {
                return true;
            }
        }
        return false;
    }

    private static void deleteTree(Path root) throws Exception {
        try (var paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void check(String name, boolean passed) {
        check(name, passed, null);
    }

    private static void check(String name, boolean passed, String detail) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + name);
        } else {
            failures++;
            System.out.println("[FAIL] " + name + (detail == null ? "" : ": " + detail));
        }
    }
}
