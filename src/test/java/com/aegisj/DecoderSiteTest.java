package com.aegisj;

import com.aegisj.rt.AegisRuntime;
import com.aegisj.rt.CipherKit;
import com.aegisj.rt.PolymorphicDecoder;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.lang.reflect.Field;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class DecoderSiteTest implements Opcodes {

    private static final long SEED = 0x4A1E2F3C5D6B7A89L;
    private static final String APP_INTERNAL = "sitefixture/SiteSample";
    private static final String APP_BINARY = "sitefixture.SiteSample";
    private static final String OTHER_INTERNAL = "sitefixture/OtherSample";
    private static final String POLY = "com/aegisj/rt/PolymorphicDecoder";
    private static final Handle BSM = new Handle(H_INVOKESTATIC, POLY, "siteBootstrap",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                    + "Ljava/lang/invoke/MethodType;Ljava/lang/String;)Ljava/lang/invoke/CallSite;", false);
    private static final String[] PLAINTEXT = {
            "site-alpha", "site-bravo", "site-charlie", "site-delta", "site-echo"
    };
    private static final String[] METHODS = {"a", "b", "c", "d", "e"};

    private static int checks;
    private static int failures;

    private DecoderSiteTest() {
    }

    public static void main(String[] args) throws Exception {
        setRuntimeSeed(SEED);
        clearSiteState();

        Map<String, String> tokens = new LinkedHashMap<>();
        Map<String, String> envelopes = new LinkedHashMap<>();
        for (int i = 0; i < METHODS.length; i++) {
            String token = token(PLAINTEXT[i], APP_INTERNAL, i, i, 0x1234 + i);
            tokens.put(METHODS[i], token);
            envelopes.put(METHODS[i], PolymorphicDecoder.encodeSite(
                    token, APP_INTERNAL, i, variantForShape(i), 0x1234 + i, SEED));
        }

        String badSequenceToken = CipherKit.encryptString("wrong-owner", SEED,
                "wrong/Owner", CipherKit.TIER_STRONG);
        String badSequenceEnvelope = PolymorphicDecoder.encodeSite(
                badSequenceToken, APP_INTERNAL, 0, "E", 0, SEED);
        String validSequenceEnvelope = PolymorphicDecoder.encodeSite(
                token("sequence-zero", APP_INTERNAL, 0, 5, 0),
                APP_INTERNAL, 0, "E", 0, SEED);
        String tamperedEnvelope = tamper(tokens.get("a"));
        String invalidEnvelope = "not-base64";

        Map<String, byte[]> definitions = new LinkedHashMap<>();
        definitions.put(APP_INTERNAL, applicationClass(envelopes, badSequenceEnvelope,
                validSequenceEnvelope, tamperedEnvelope, invalidEnvelope));
        definitions.put(OTHER_INTERNAL, copiedClass(OTHER_INTERNAL, envelopes.get("a")));
        ByteLoader loader = new ByteLoader(definitions);
        Class<?> sample = Class.forName(APP_BINARY, true, loader);
        Class<?> other = Class.forName(OTHER_INTERNAL.replace('/', '.'), true, loader);

        for (int i = 0; i < METHODS.length; i++) {
            String actual = (String) sample.getMethod(METHODS[i]).invoke(null);
            check("opaque site " + METHODS[i] + " decrypts on a real JVM",
                    PLAINTEXT[i].equals(actual), "actual=" + actual);
        }

        check("tampered envelope returns POISON", PolymorphicDecoder.POISON.equals(
                sample.getMethod("tampered").invoke(null)));
        check("envelope copied to another caller returns POISON", PolymorphicDecoder.POISON.equals(
                other.getMethod("copied").invoke(null)));
        check("malformed envelope returns POISON", PolymorphicDecoder.POISON.equals(
                sample.getMethod("invalid").invoke(null)));

        ByteLoader sameNameLoader = new ByteLoader(Map.of(
                APP_INTERNAL, copiedClass(APP_INTERNAL, envelopes.get("a"))));
        Class<?> sameName = Class.forName(APP_BINARY, true, sameNameLoader);
        check("an already-bound envelope cannot be reused by a same-named class in another loader",
                PolymorphicDecoder.POISON.equals(sameName.getMethod("copied").invoke(null)));

        Class<?> hidden = (Class<?>) sample.getMethod("defineHidden", byte[].class)
                .invoke(null, (Object) definitions.get(APP_INTERNAL));
        check("hidden copy is defined through defineHiddenClass", hidden.isHidden());
        Object hiddenValue = hidden.getMethod("a").invoke(null);
        check("hidden copy decrypts an envelope shared with its normal host",
                PLAINTEXT[0].equals(hiddenValue), "hidden=" + hidden.getName() + " actual=" + hiddenValue);
        check("normal host still decrypts after its hidden copy binds the same envelope",
                PLAINTEXT[0].equals(sample.getMethod("a").invoke(null)));
        check("hidden binding does not broaden the envelope to another class loader",
                PolymorphicDecoder.POISON.equals(sameName.getMethod("copied").invoke(null)));

        check("shape E supports arbitrary runtime call order", "sequence-one".equals(
                sample.getMethod("s1").invoke(null)));
        check("failed shape-E authentication returns POISON", PolymorphicDecoder.POISON.equals(
                sample.getMethod("badSeq").invoke(null)));
        check("shape-E ordinal zero still decrypts after rejected calls", "sequence-zero".equals(
                sample.getMethod("s0").invoke(null)));
        check("shape-E ordinal two decrypts without a static-order prerequisite", "sequence-two".equals(
                sample.getMethod("s2").invoke(null)));
        check("shape-E constants remain usable on repeated legitimate calls", "sequence-two".equals(
                sample.getMethod("s2").invoke(null)));
        check("oversized envelopes are rejected before class-file serialization",
                PolymorphicDecoder.encodeSite("x".repeat(50_000), APP_INTERNAL, 0, "A", 0, SEED)
                        == null);
        check("a bootstrap simple-name impostor is not trusted", !bootstrapImpostorTrusted());

        checkApplicationShape(definitions.get(APP_INTERNAL), tokens);
        finish();
    }

    private static String token(String plain, String caller, int ordinal, int shape, int dummy) {
        int effectiveOrdinal = shape == 2 ? ordinal ^ (dummy * 0x9E3779B1) : ordinal;
        String variant = variantForShape(shape);
        String owner = CipherKit.polymorphicOwner(caller, effectiveOrdinal, variant, SEED);
        return CipherKit.encryptString(plain, SEED, owner, CipherKit.TIER_STRONG);
    }

    private static String variantForShape(int shape) {
        return switch (shape) {
            case 0 -> "A";
            case 1 -> "B";
            case 2 -> "C";
            case 3 -> "D0";
            case 4 -> "D1";
            case 5 -> "E";
            default -> throw new IllegalArgumentException("shape");
        };
    }

    private static String tamper(String token) {
        String envelope = PolymorphicDecoder.encodeSite(token, APP_INTERNAL, 0, "A", 0, SEED);
        byte[] raw = Base64.getUrlDecoder().decode(envelope);
        raw[raw.length - 1] ^= 0x01;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    private static byte[] applicationClass(Map<String, String> envelopes,
                                           String badSequenceEnvelope,
                                           String validSequenceEnvelope,
                                           String tamperedEnvelope,
                                           String invalidEnvelope) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(V21, ACC_PUBLIC | ACC_SUPER, APP_INTERNAL, null, "java/lang/Object", null);
        emitConstructor(cw);
        for (int i = 0; i < METHODS.length; i++) {
            emitSite(cw, METHODS[i], envelopes.get(METHODS[i]));
        }
        emitSite(cw, "badSeq", badSequenceEnvelope);
        emitSite(cw, "s0", validSequenceEnvelope);
        emitSite(cw, "s1", PolymorphicDecoder.encodeSite(
                token("sequence-one", APP_INTERNAL, 1, 5, 0), APP_INTERNAL, 1, "E", 0, SEED));
        emitSite(cw, "s2", PolymorphicDecoder.encodeSite(
                token("sequence-two", APP_INTERNAL, 2, 5, 0), APP_INTERNAL, 2, "E", 0, SEED));
        emitSite(cw, "tampered", tamperedEnvelope);
        emitSite(cw, "invalid", invalidEnvelope);
        emitHiddenDefiner(cw);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] copiedClass(String internalName, String envelope) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(V21, ACC_PUBLIC | ACC_SUPER, internalName, null, "java/lang/Object", null);
        emitConstructor(cw);
        emitSite(cw, "copied", envelope);
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static boolean bootstrapImpostorTrusted() throws Exception {
        String internalName = "sitefixture/AegisBootstrap";
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(V21, ACC_PUBLIC | ACC_SUPER, internalName, null, "java/lang/Object", null);
        emitConstructor(cw);
        MethodVisitor trusted = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "trusted", "()Z", null, null);
        trusted.visitCode();
        trusted.visitLdcInsn(Type.getObjectType("com/aegisj/rt/CipherKit"));
        trusted.visitMethodInsn(INVOKESTATIC, "com/aegisj/rt/CipherKit", "trustedCallerContext",
                "(Ljava/lang/Class;)Z", false);
        trusted.visitInsn(IRETURN);
        trusted.visitMaxs(0, 0);
        trusted.visitEnd();
        cw.visitEnd();

        Field strict = AegisRuntime.class.getDeclaredField("aegisj$strict");
        strict.setAccessible(true);
        boolean previous = strict.getBoolean(null);
        strict.setBoolean(null, true);
        try {
            Class<?> impostor = Class.forName(internalName.replace('/', '.'), true,
                    new ByteLoader(Map.of(internalName, cw.toByteArray())));
            return Boolean.TRUE.equals(impostor.getMethod("trusted").invoke(null));
        } finally {
            strict.setBoolean(null, previous);
        }
    }

    private static void emitConstructor(ClassWriter cw) {
        MethodVisitor ctor = cw.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(ALOAD, 0);
        ctor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();
    }

    private static void emitHiddenDefiner(ClassWriter cw) {
        MethodVisitor method = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "defineHidden",
                "([B)Ljava/lang/Class;", null, null);
        method.visitCode();
        method.visitMethodInsn(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        method.visitVarInsn(ALOAD, 0);
        method.visitInsn(ICONST_1);
        method.visitInsn(ICONST_1);
        method.visitTypeInsn(ANEWARRAY, "java/lang/invoke/MethodHandles$Lookup$ClassOption");
        method.visitInsn(DUP);
        method.visitInsn(ICONST_0);
        method.visitFieldInsn(GETSTATIC, "java/lang/invoke/MethodHandles$Lookup$ClassOption",
                "NESTMATE", "Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;");
        method.visitInsn(AASTORE);
        method.visitMethodInsn(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "defineHiddenClass",
                "([BZ[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;",
                false);
        method.visitMethodInsn(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "lookupClass", "()Ljava/lang/Class;", false);
        method.visitInsn(ARETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void emitSite(ClassWriter cw, String methodName, String envelope) {
        MethodVisitor method = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, methodName,
                "()Ljava/lang/String;", null, null);
        method.visitCode();
        method.visitInvokeDynamicInsn("x" + Integer.toHexString(methodName.hashCode()),
                "()Ljava/lang/String;", BSM, envelope);
        method.visitInsn(ARETURN);
        method.visitMaxs(0, 0);
        method.visitEnd();
    }

    private static void checkApplicationShape(byte[] bytes, Map<String, String> tokens) {
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        boolean rawToken = false;
        boolean legacyRoute = false;
        int siteCount = 0;
        boolean descriptorsHidden = true;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String value
                        && tokens.containsValue(value)) rawToken = true;
                if (insn instanceof MethodInsnNode call && POLY.equals(call.owner)
                        && List.of("direct", "sequence", "helper", "reflective")
                        .contains(call.name)) legacyRoute = true;
                if (insn instanceof InvokeDynamicInsnNode indy) {
                    siteCount++;
                    if (!"()Ljava/lang/String;".equals(indy.desc)
                            || !BSM.equals(indy.bsm)
                            || indy.bsmArgs.length != 1
                            || !(indy.bsmArgs[0] instanceof String envelope)
                            || tokens.containsValue(envelope)) descriptorsHidden = false;
                }
            }
        }
        check("application methods contain no raw token LDC", !rawToken);
        check("application methods contain no legacy route-shaped call", !legacyRoute);
        check("every decoder call is one no-argument opaque invokedynamic",
                siteCount == 11 && descriptorsHidden, "sites=" + siteCount);
    }

    private static void setRuntimeSeed(long seed) throws Exception {
        Field field = AegisRuntime.class.getDeclaredField("aegisj$protectionSeed");
        field.setAccessible(true);
        field.setLong(null, seed);
    }

    private static void clearSiteState() throws Exception {
        for (String name : List.of("SITE_SEQ", "SITE_CALLERS")) {
            try {
                Field field = PolymorphicDecoder.class.getDeclaredField(name);
                field.setAccessible(true);
                ((Map<?, ?>) field.get(null)).clear();
            } catch (NoSuchFieldException ignored) {
            }
        }
    }

    private static final class ByteLoader extends ClassLoader {
        private final Map<String, byte[]> definitions;

        ByteLoader(Map<String, byte[]> definitions) {
            super(DecoderSiteTest.class.getClassLoader());
            this.definitions = definitions;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] bytes = definitions.get(name.replace('.', '/'));
            if (bytes == null) throw new ClassNotFoundException(name);
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null) System.out.println("[decoder-site] detail: " + detail);
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static void finish() {
        System.out.printf("%n[decoder-site] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
