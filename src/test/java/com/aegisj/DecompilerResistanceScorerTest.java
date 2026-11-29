package com.aegisj;

import com.aegisj.verify.DecompilerResistanceScorer;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

/** Plain-Java regression for application-scoped decompiler-resistance scoring. */
public final class DecompilerResistanceScorerTest implements Opcodes {

    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    private static final String POLY = "com/aegisj/rt/PolymorphicDecoder";
    private static final String STATEFUL = "com/aegisj/rt/StatefulDecoder";
    private static final String DIGEST_INSTALLER = "xx1uj2bzlamzn0m";
    private static final Handle POLY_BSM = new Handle(H_INVOKESTATIC, POLY, "siteBootstrap",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                    + "Ljava/lang/invoke/MethodType;Ljava/lang/String;)"
                    + "Ljava/lang/invoke/CallSite;", false);

    private static int checks;
    private static int failures;

    private DecompilerResistanceScorerTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-scorer-");
        Map<String, byte[]> noisy = new LinkedHashMap<>();
        noisy.put("sample/Protected", protectedClass("sample/Protected", "opaque"));
        addNoise(noisy);

        check("opaque decoder sites count and support classes do not dilute score",
                DecompilerResistanceScorer.score(writeJar(work.resolve("opaque.jar"), noisy)) == 90);
        check("legacy decryptor calls still count",
                DecompilerResistanceScorer.score(writeJar(work.resolve("legacy.jar"),
                        Map.of("sample/Protected", protectedClass("sample/Protected", "legacy")))) == 90);
        check("stateful decoder calls count",
                DecompilerResistanceScorer.score(writeJar(work.resolve("stateful.jar"),
                        Map.of("sample/Protected", protectedClass("sample/Protected", "stateful")))) == 90);

        Map<String, byte[]> supportOnly = new LinkedHashMap<>();
        for (String name : new String[]{"com/aegisj/rt/Noise", "com/aegisj/gen/Noise",
                "com/aegisj/decoy/Noise", "com/aegisj/emitted/general/Noise",
                "com/acme/runtime/Noise", "p/s1234/Noise", "p/1234/Noise", DIGEST_INSTALLER}) {
            supportOnly.put(name, protectedClass(name, "opaque"));
        }
        check("runtime, generated decoys and digest installer are not application signals",
                DecompilerResistanceScorer.score(writeJar(work.resolve("support.jar"), supportOnly)) == 0);

        check("stripped debug information alone earns only its own component",
                DecompilerResistanceScorer.score(writeJar(work.resolve("stripped.jar"),
                        Map.of("sample/Plain", plainClass("sample/Plain", false)))) == 20);

        Path packed = writeJar(work.resolve("packed.jar"),
                Map.of("sample/Plain", plainClass("sample/Plain", false)));
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(packed))) {
            out.putNextEntry(new JarEntry("sample/Plain.class"));
            out.write(plainClass("sample/Plain", false));
            out.closeEntry();
            out.putNextEntry(new JarEntry("aegisj-payload/sample/Other.class"));
            out.write("encrypted".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        check("encrypted payload fraction still blends with static signals",
                DecompilerResistanceScorer.score(packed) == 60);

        System.out.printf("%n[scorer-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static byte[] protectedClass(String name, String decryptor) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        writer.visit(V21, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
        writer.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null).visitEnd();
        emitFlow(writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "flow", "()V", null, null));
        emitDispatcher(writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "dispatch", "()V", null, null));
        emitDecryptor(writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "secret",
                "()Ljava/lang/String;", null, null), decryptor);
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static void emitFlow(MethodVisitor method) {
        method.visitCode();
        Label first = new Label();
        Label second = new Label();
        Label third = new Label();
        method.visitJumpInsn(GOTO, first);
        method.visitLabel(first);
        method.visitJumpInsn(GOTO, second);
        method.visitLabel(second);
        method.visitJumpInsn(GOTO, third);
        method.visitLabel(third);
        method.visitInsn(RETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void emitDispatcher(MethodVisitor method) {
        method.visitCode();
        Label fallback = new Label();
        Label[] labels = new Label[7];
        for (int i = 0; i < labels.length; i++) labels[i] = new Label();
        method.visitInsn(ICONST_0);
        method.visitLookupSwitchInsn(fallback, new int[]{1, 2, 3, 4, 5, 6, 7}, labels);
        method.visitLabel(fallback);
        method.visitInsn(RETURN);
        for (Label label : labels) {
            method.visitLabel(label);
            method.visitInsn(RETURN);
        }
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void emitDecryptor(MethodVisitor method, String kind) {
        method.visitCode();
        switch (kind) {
            case "opaque" -> method.visitInvokeDynamicInsn("secret", "()Ljava/lang/String;",
                    POLY_BSM, "authenticated-envelope");
            case "legacy" -> {
                method.visitLdcInsn("owner");
                method.visitLdcInsn("token");
                method.visitMethodInsn(INVOKESTATIC, RUNTIME, "s",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
            }
            case "stateful" -> {
                method.visitLdcInsn("owner");
                method.visitLdcInsn("token");
                method.visitMethodInsn(INVOKESTATIC, STATEFUL, "decode",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
            }
            default -> throw new IllegalArgumentException(kind);
        }
        method.visitInsn(POP);
        method.visitInsn(ACONST_NULL);
        method.visitInsn(ARETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static byte[] plainClass(String name, boolean debug) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        writer.visit(V21, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
        MethodVisitor method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "plain", "()V", null, null);
        method.visitCode();
        if (debug) {
            Label start = new Label();
            method.visitLabel(start);
            method.visitLineNumber(1, start);
        }
        method.visitInsn(RETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static void addNoise(Map<String, byte[]> classes) {
        for (String name : new String[]{"com/aegisj/rt/Noise", "com/aegisj/gen/Noise",
                "com/aegisj/decoy/Noise", "com/aegisj/emitted/general/Noise",
                "com/acme/runtime/Noise", "p/s1234/Noise", "p/1234/Noise", DIGEST_INSTALLER}) {
            ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
            writer.visit(V21, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
            for (int i = 0; i < 12; i++) {
                MethodVisitor method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC,
                        "noise" + i, "()V", null, null);
                method.visitCode();
                Label start = new Label();
                method.visitLabel(start);
                method.visitLineNumber(i + 1, start);
                method.visitInsn(RETURN);
                method.visitMaxs(0, 0);
                method.visitEnd();
            }
            writer.visitEnd();
            classes.put(name, writer.toByteArray());
        }
    }

    private static Path writeJar(Path path, Map<String, byte[]> classes) throws IOException {
        try (OutputStream file = Files.newOutputStream(path);
             JarOutputStream jar = new JarOutputStream(file)) {
            for (Map.Entry<String, byte[]> entry : classes.entrySet()) {
                jar.putNextEntry(new JarEntry(entry.getKey() + ".class"));
                jar.write(entry.getValue());
                jar.closeEntry();
            }
        }
        return path;
    }

    private static void check(String description, boolean passed) {
        checks++;
        if (!passed) failures++;
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
    }
}
