package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.List;

import static com.aegisj.patchemit.EmitSupport.*;

/** Real shapes for the ZKM-27 specific patches of plan.md 3.4. */
public final class ZkmEmitters implements PatchEmitter {

    private static final List<String> IDS = List.of(
            "ZKM27-01", "ZKM27-02", "ZKM27-03", "ZKM27-04", "ZKM27-05", "ZKM27-06",
            "ZKM27-07", "ZKM27-08", "ZKM27-09", "ZKM27-10", "ZKM27-11", "ZKM27-12",
            "ZKM27-13", "ZKM27-14", "ZKM27-15", "ZKM27-16");

    @Override
    public List<String> ids() {
        return IDS;
    }

    @Override
    public void emit(String id, PassContext ctx) {
        switch (id) {
            case "ZKM27-01" -> nonzeroIv(ctx);
            case "ZKM27-02" -> biasedMemberSwitch(ctx);
            case "ZKM27-03" -> runtimeCipherName(ctx);
            case "ZKM27-04" -> binaryOpaquePredicate(ctx);
            case "ZKM27-05" -> exceptionIdentity(ctx);
            case "ZKM27-06" -> parameterUnpack(ctx);
            case "ZKM27-07" -> stateClasses(ctx);
            case "ZKM27-08" -> residualIsland(ctx);
            case "ZKM27-09" -> xorStringKeys(ctx);
            case "ZKM27-10" -> xorIntLong(ctx);
            case "ZKM27-11" -> callSiteMorphing(ctx);
            case "ZKM27-12" -> hiddenClosure(ctx);
            case "ZKM27-13" -> fakeChangelog(ctx);
            case "ZKM27-14" -> branchFlattening(ctx);
            case "ZKM27-15" -> desDirectString(ctx);
            case "ZKM27-16" -> desNoPadding(ctx);
            default -> throw new IllegalArgumentException("Unknown ZKM-27 patch: " + id);
        }
    }

    private static ClassNode simple(String name, PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zkm/" + name);
        addConstructor(cn);
        addTo(ctx, cn);
        return cn;
    }

    /** #1: IV derived from SHA-256(long key), never the zero IV the offline DES evaluator assumes. */
    private static void nonzeroIv(PassContext ctx) {
        ClassNode cn = simple("Z01NonzeroIvDes", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "IV", "[B", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                ldc(0x5DEECE66DL), invoke(INVOKESTATIC, cn.name, "ivFromKey", "(J)[B"),
                field(PUTSTATIC, cn.name, "IV", "[B"), insn(RETURN)));
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "ivFromKey", "(J)[B", list(
                ldc("SHA-256"), invoke(INVOKESTATIC, "java/security/MessageDigest", "getInstance",
                        "(Ljava/lang/String;)Ljava/security/MessageDigest;"), var(ASTORE, 2),
                var(LLOAD, 0), invoke(INVOKESTATIC, "java/lang/Long", "toString", "(J)Ljava/lang/String;"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "getBytes", "()[B"), var(ASTORE, 3),
                var(ALOAD, 2), var(ALOAD, 3),
                invoke(INVOKEVIRTUAL, "java/security/MessageDigest", "digest", "([B)[B"),
                insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "algorithm", "()Ljavax/crypto/Cipher;", list(
                ldc("DES/CBC/"), ldc("PKCS5Padding"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;"),
                insn(ACONST_NULL),
                invoke(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                        "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/crypto/Cipher;"),
                insn(ARETURN)));
    }

    /** #2: 63-case TABLESWITCH with lowValue=1, dummy bsmArgs, and a 4-arg BSM descriptor. */
    private static void biasedMemberSwitch(PassContext ctx) {
        ClassNode cn = simple("Z02BiasedMemberIndy", ctx);
        String bsmDesc = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                + "Ljava/lang/invoke/MethodType;Ljava/lang/Object;)Ljava/lang/invoke/CallSite;";
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "bsm", bsmDesc, list(
                type(NEW, "java/lang/invoke/ConstantCallSite"), insn(DUP),
                ldc(org.objectweb.asm.Type.getType("Ljava/lang/String;")),
                ldc("biased"),
                invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "constant",
                        "(Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/invoke/MethodHandle;"),
                invoke(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite", "<init>",
                        "(Ljava/lang/invoke/MethodHandle;)V"), insn(ARETURN)));

        LabelNode dflt = label();
        LabelNode end = label();
        LabelNode[] cases = new LabelNode[63];
        InsnList body = list();
        for (int i = 0; i < cases.length; i++) {
            cases[i] = label();
            body.add(cases[i]);
            body.add(pushInt(i));
            body.add(jump(GOTO, end));
        }
        // prepend switch after building the case blocks
        InsnList switchPrefix = list(var(ILOAD, 0), tableSwitch(1, 63, dflt, cases));
        switchPrefix.add(dflt);
        switchPrefix.add(pushInt(-1));
        switchPrefix.add(jump(GOTO, end));
        switchPrefix.add(body);
        switchPrefix.add(end);
        switchPrefix.add(insn(IRETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "resolve", "(I)I", switchPrefix);

        org.objectweb.asm.Handle bsm = new org.objectweb.asm.Handle(
                H_INVOKESTATIC, cn.name, "bsm", bsmDesc, false);
        MethodNode indy = new MethodNode(ACC_PUBLIC | ACC_STATIC, "member", "()Ljava/lang/String;", null, null);
        indy.instructions.add(new InvokeDynamicInsnNode("member", "()Ljava/lang/String;", bsm, "dummy-bsm-arg"));
        indy.instructions.add(insn(ARETURN));
        cn.methods.add(indy);
        addTo(ctx, cn);
    }

    /** #3: algorithm assembled at runtime + getInstance(String, Provider). */
    private static void runtimeCipherName(PassContext ctx) {
        ClassNode cn = simple("Z03RuntimeCipherName", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "cipher", "()Ljavax/crypto/Cipher;", list(
                ldc("DES/CBC/"), ldc("PKCS5Padding"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;"),
                var(ASTORE, 0), var(ALOAD, 0), insn(ACONST_NULL),
                invoke(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                        "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/crypto/Cipher;"),
                insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "noPaddingCipher", "()Ljavax/crypto/Cipher;", list(
                ldc("DES/CBC/"), ldc("NoPadding"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;"),
                insn(ACONST_NULL),
                invoke(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                        "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/crypto/Cipher;"),
                insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** #29: IFGT/IFLE guards with doubled DUP;PUTSTATIC;PUTSTATIC writes. */
    private static void binaryOpaquePredicate(PassContext ctx) {
        ClassNode cn = simple("Z04BinaryOpaque", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "GUARD", "I", 0);
        LabelNode positive = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "guard", "()I", list(
                insn(ICONST_1), insn(DUP), field(PUTSTATIC, cn.name, "GUARD", "I"),
                field(PUTSTATIC, cn.name, "GUARD", "I"),
                field(GETSTATIC, cn.name, "GUARD", "I"), jump(IFGT, positive),
                insn(ICONST_0), insn(IRETURN),
                positive, insn(ICONST_1), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** #30: DUP;POP inserted before ARETURN in a static identity helper. */
    private static void exceptionIdentity(PassContext ctx) {
        ClassNode cn = simple("Z05ExceptionIdentity", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "identity",
                "(Ljava/lang/Throwable;)Ljava/lang/Throwable;", list(
                        var(ALOAD, 0), insn(DUP), insn(POP), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dummyHandler", "()V", list(
                type(NEW, "java/lang/RuntimeException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V"),
                insn(DUP), insn(POP), insn(ATHROW)));
        addTo(ctx, cn);
    }

    /** #31: leading dummy array element, helper boxing instead of valueOf, and DUP_X2. */
    private static void parameterUnpack(PassContext ctx) {
        ClassNode cn = simple("Z06ParameterUnpack", ctx);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "boxString", "(Ljava/lang/String;)Ljava/lang/String;",
                list(var(ALOAD, 0), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "unpack",
                "([Ljava/lang/Object;)Ljava/lang/String;", list(
                        var(ALOAD, 0), insn(DUP), insn(ICONST_1), insn(AALOAD),
                        type(CHECKCAST, "java/lang/String"), var(ASTORE, 1), insn(POP),
                        var(ALOAD, 0), insn(ICONST_1), insn(AALOAD),
                        type(CHECKCAST, "java/lang/String"),
                        invoke(INVOKESTATIC, cn.name, "boxString", "(Ljava/lang/String;)Ljava/lang/String;"),
                        insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dupX2Trap", "(II)V", list(
                var(ILOAD, 0), var(ILOAD, 1), insn(ICONST_0), insn(DUP_X2),
                insn(POP), insn(POP), insn(POP), insn(POP), insn(RETURN)));
        addTo(ctx, cn);
    }

    /** #5: fake ZKM state classes x/y/c and x/y/d with glyph methods and skewed permutations. */
    private static void stateClasses(PassContext ctx) {
        for (String[] spec : List.of(new String[]{"c", "64"}, new String[]{"d", "32"})) {
            ClassNode cn = newClass("x/y/" + spec[0]);
            addConstructor(cn);
            addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "PERM", "[I", null);
            int length = Integer.parseInt(spec[1]);
            InsnList clinit = list(pushInt(length), intInsn(NEWARRAY, T_INT), var(ASTORE, 0));
            for (int i = 0; i < length; i++) {
                clinit.add(var(ALOAD, 0));
                clinit.add(pushInt(i));
                clinit.add(pushInt((i * 17 + 3) & 0xFF));
                clinit.add(insn(IASTORE));
            }
            clinit.add(var(ALOAD, 0));
            clinit.add(field(PUTSTATIC, cn.name, "PERM", "[I"));
            clinit.add(insn(RETURN));
            addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);
            for (String glyph : List.of("a0", "a1", "b0", "c0", "d0", "d1", "d2", "b")) {
                addMethod(cn, ACC_PUBLIC | ACC_STATIC, glyph, "(J)J",
                        list(var(LLOAD, 0), insn(LRETURN)));
            }
            addTo(ctx, cn);
        }
    }

    /** #35: a NOP between the two long operands breaks the exact 6-insn residual sequence. */
    private static void residualIsland(PassContext ctx) {
        ClassNode cn = simple("Z08ResidualIsland", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "consume", "(JI)V", list(
                insn(ICONST_0), var(LLOAD, 0), insn(NOP), ldc(0x123456789ABCDEFL),
                insn(LXOR), insn(POP2), insn(POP), insn(RETURN)));
        addTo(ctx, cn);
    }

    /** #1 XOR strings: keys in a static [I, rotated >>>5|<<3, biased slot formula. */
    private static void xorStringKeys(PassContext ctx) {
        ClassNode cn = simple("Z09XorStringKeys", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "KEYS", "[I", null);
        InsnList clinit = list(pushInt(7), intInsn(NEWARRAY, T_INT), var(ASTORE, 0));
        for (int i = 0; i < 7; i++) {
            clinit.add(var(ALOAD, 0));
            clinit.add(pushInt(i));
            clinit.add(pushInt(11 + i * 3));
            clinit.add(insn(IASTORE));
        }
        clinit.add(var(ALOAD, 0));
        clinit.add(field(PUTSTATIC, cn.name, "KEYS", "[I"));
        clinit.add(insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "mix", "(II)I", list(
                var(ILOAD, 0), pushInt(5), insn(IUSHR),
                var(ILOAD, 0), pushInt(3), insn(ISHL), insn(IOR),
                var(ILOAD, 1), insn(IADD), pushInt(0x3FFF), insn(IAND),
                pushInt(17), insn(IADD), pushInt(0xFFFF), insn(IAND), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** #2 XOR int/long: two-stage L2I masking and a [Long table instead of [J. */
    private static void xorIntLong(PassContext ctx) {
        ClassNode cn = simple("Z10XorIntLong", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "TABLE", "[Ljava/lang/Long;", null);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decode", "(IJ)I", list(
                var(ILOAD, 0), var(LLOAD, 1), ldc(0x3FFFL), insn(LAND), insn(L2I),
                pushInt(0x3FFF), insn(IAND), insn(IXOR),
                field(GETSTATIC, cn.name, "TABLE", "[Ljava/lang/Long;"), insn(SWAP),
                insn(AALOAD), type(CHECKCAST, "java/lang/Long"),
                invoke(INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J"),
                insn(L2I), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** #41: MutableCallSite/SwitchPoint morphing with a custom CallSite subclass. */
    private static void callSiteMorphing(PassContext ctx) {
        ClassNode cn = simple("Z11CallSiteMorphing", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "SITE", "Ljava/lang/invoke/MutableCallSite;", null);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POINT", "Ljava/lang/invoke/SwitchPoint;", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                type(NEW, "java/lang/invoke/MutableCallSite"), insn(DUP),
                field(GETSTATIC, "java/lang/Integer", "TYPE", "Ljava/lang/Class;"), insn(ICONST_0),
                type(ANEWARRAY, "java/lang/Class"),
                invoke(INVOKESTATIC, "java/lang/invoke/MethodType", "methodType",
                        "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/invoke/MethodType;"),
                invoke(INVOKESPECIAL, "java/lang/invoke/MutableCallSite", "<init>",
                        "(Ljava/lang/invoke/MethodType;)V"),
                field(PUTSTATIC, cn.name, "SITE", "Ljava/lang/invoke/MutableCallSite;"),
                type(NEW, "java/lang/invoke/SwitchPoint"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/invoke/SwitchPoint", "<init>", "()V"),
                field(PUTSTATIC, cn.name, "POINT", "Ljava/lang/invoke/SwitchPoint;"),
                insn(RETURN)));

        ClassNode custom = newClass(ROOT + "zkm/Z11CustomCallSite");
        custom.superName = "java/lang/invoke/MutableCallSite";
        addMethod(custom, ACC_PUBLIC, "<init>", "(Ljava/lang/invoke/MethodType;)V", list(
                var(ALOAD, 0), var(ALOAD, 1),
                invoke(INVOKESPECIAL, "java/lang/invoke/MutableCallSite", "<init>",
                        "(Ljava/lang/invoke/MethodType;)V"), insn(RETURN)));
        addMethod(custom, ACC_PUBLIC, "morph", "()V", list(insn(RETURN)));
        addTo(ctx, custom);
        addTo(ctx, cn);
    }

    /** #42: hidden-class payload with encrypted-at-rest bytes and a custom loader entry point. */
    private static void hiddenClosure(PassContext ctx) {
        ClassNode cn = simple("Z12HiddenClosure", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "PAYLOAD", "[B", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                pushInt(16), intInsn(NEWARRAY, T_BYTE), field(PUTSTATIC, cn.name, "PAYLOAD", "[B"),
                insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "definePayload",
                "(Ljava/lang/invoke/MethodHandles$Lookup;)Ljava/lang/Class;", list(
                        var(ALOAD, 0), field(GETSTATIC, cn.name, "PAYLOAD", "[B"),
                        insn(ICONST_0), insn(ICONST_0),
                        type(ANEWARRAY, "java/lang/invoke/MethodHandles$Lookup$ClassOption"),
                        invoke(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "defineHiddenClass",
                                "([BZ[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)"
                                        + "Ljava/lang/invoke/MethodHandles$Lookup;"),
                        insn(POP), insn(ACONST_NULL), insn(ARETURN)));
        addTo(ctx, cn);
        resource(ctx, "META-INF/aegisj/zkm/Z12.enc", "aGV4LWNsb3N1cmUtcGF5bG9hZA==");
    }

    /** #47: a noise changelog makes ZkmChangeLogRenamer recover meaningless names. */
    private static void fakeChangelog(PassContext ctx) {
        StringBuilder sb = new StringBuilder("# upstream changelog\n");
        for (int i = 0; i < 64; i++) {
            sb.append("noise").append(i).append(" -> ").append("noise").append((i * 7 + 3) % 64).append('\n');
        }
        resource(ctx, "ChangeLog.txt", sb.toString());
    }

    /** #32: branch-based flattening survives the 12-round fixed point. */
    private static void branchFlattening(PassContext ctx) {
        ClassNode cn = simple("Z14BranchFlattening", ctx);
        LabelNode dflt = label();
        LabelNode[] cases = {label(), label(), label()};
        InsnList body = list(insn(ICONST_0), var(ISTORE, 1),
                var(ILOAD, 0), lookupSwitch(dflt, new int[]{1, 2, 3}, cases));
        for (int i = 0; i < cases.length; i++) {
            body.add(cases[i]);
            body.add(pushInt(100 + i));
            body.add(var(ISTORE, 1));
            body.add(jump(GOTO, dflt));
        }
        body.add(dflt);
        body.add(var(ILOAD, 1));
        body.add(insn(IRETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dispatch", "(I)I", body);
        addTo(ctx, cn);
    }

    /** #15-22: nonzero IV, builder-built algorithm string, hand-written byte->char loop. */
    private static void desDirectString(PassContext ctx) {
        ClassNode cn = simple("Z15DesDirectString", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "CIPHERTEXT", "[B", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                pushInt(8), intInsn(NEWARRAY, T_BYTE), field(PUTSTATIC, cn.name, "CIPHERTEXT", "[B"),
                insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "cipher", "()Ljavax/crypto/Cipher;", list(
                ldc("DES/CBC/"), ldc("PKCS5Padding"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;"),
                insn(ACONST_NULL),
                invoke(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                        "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/crypto/Cipher;"),
                insn(ARETURN)));
        LabelNode loop = label();
        LabelNode end = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "bytesToChars", "([B)[C", list(
                var(ALOAD, 0), insn(ARRAYLENGTH), intInsn(NEWARRAY, T_CHAR), var(ASTORE, 1),
                insn(ICONST_0), var(ISTORE, 2),
                loop, var(ILOAD, 2), var(ALOAD, 0), insn(ARRAYLENGTH), jump(IF_ICMPGE, end),
                var(ALOAD, 1), var(ILOAD, 2), var(ALOAD, 0), var(ILOAD, 2),
                insn(BALOAD), insn(I2C), insn(CASTORE),
                iinc(2, 1), jump(GOTO, loop),
                end, var(ALOAD, 1), insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** #24-28: two literal longs, mask/LXOR/LSTORE and a second static write. */
    private static void desNoPadding(PassContext ctx) {
        ClassNode cn = simple("Z16DesNoPadding", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "KEY", "J", null);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "STATE", "J", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                ldc(0x123456789ABCDEFL),
                field(PUTSTATIC, cn.name, "KEY", "J"),
                ldc(0x0FEDCBA987654321L),
                field(PUTSTATIC, cn.name, "STATE", "J"),
                insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decode", "(J)J", list(
                field(GETSTATIC, cn.name, "KEY", "J"), var(LLOAD, 0),
                ldc(0x3FFFL), insn(LAND), insn(LXOR), var(LSTORE, 2),
                var(LLOAD, 2), field(PUTSTATIC, cn.name, "STATE", "J"),
                var(LLOAD, 2), insn(LRETURN)));
        addTo(ctx, cn);
    }
}
