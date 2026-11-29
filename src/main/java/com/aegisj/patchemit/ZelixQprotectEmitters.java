package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import java.util.List;

import static com.aegisj.patchemit.EmitSupport.*;

/** Real bytecode shapes for plan.md 3.2 (Allatori, Zelix KlassMaster and qProtect). */
public final class ZelixQprotectEmitters implements PatchEmitter {

    private static final List<String> IDS = List.of(
            "A1", "Z4", "Z5", "Z6", "Z9", "ZS", "Q6", "Q7", "Q9", "Q10", "QS14");

    @Override
    public List<String> ids() {
        return IDS;
    }

    @Override
    public void emit(String id, PassContext ctx) {
        switch (id) {
            case "A1" -> emitA1(ctx);
            case "Z4" -> emitZ4(ctx);
            case "Z5" -> emitZ5(ctx);
            case "Z6" -> emitZ6(ctx);
            case "Z9" -> emitZ9(ctx);
            case "ZS" -> emitZS(ctx);
            case "Q6" -> emitQ6(ctx);
            case "Q7" -> emitQ7(ctx);
            case "Q9" -> emitQ9(ctx);
            case "Q10" -> {
                emitQ10(ctx, true);
                emitQ10(ctx, false);
            }
            case "QS14" -> emitQs14(ctx);
            default -> throw new IllegalArgumentException("Unknown Zelix/qProtect patch: " + id);
        }
    }

    /** A1: (String)String decryptor with String.length(), POP;ISTORE key selection, decoy BIPUSH. */
    private static void emitA1(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/A1AllatoriString");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "SALT", "Ljava/lang/String;", "per-class-salt");
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "decrypt", "(Ljava/lang/String;)Ljava/lang/String;", list(
                var(ALOAD, 0), invoke(INVOKEVIRTUAL, "java/lang/String", "length", "()I"), var(ISTORE, 1),
                pushInt(8), pushInt(42), pushInt(127), insn(POP), var(ISTORE, 2),
                var(ALOAD, 0), var(ILOAD, 2), invoke(INVOKEVIRTUAL, "java/lang/String", "charAt", "(I)C"),
                pushInt(31), insn(IXOR), insn(I2C),
                invoke(INVOKESTATIC, "java/lang/String", "valueOf", "(C)Ljava/lang/String;"), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "read", "()Ljava/lang/String;", list(
                ldc("a1-ct"), invoke(INVOKESTATIC, cn.name, "decrypt",
                        "(Ljava/lang/String;)Ljava/lang/String;"), insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** Z4: a 2-insn ALOAD;ARETURN identity helper and a handler INVOKESTATIC(identity);ATHROW. */
    private static void emitZ4(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Z4IdentityCatch");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "identity",
                "(Ljava/lang/Throwable;)Ljava/lang/Throwable;", list(var(ALOAD, 0), insn(ARETURN)));
        LabelNode start = label();
        LabelNode end = label();
        LabelNode handler = label();
        LabelNode done = label();
        MethodNode guarded = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "guarded", "()V", list(
                start, type(NEW, "java/lang/IllegalStateException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/IllegalStateException", "<init>", "()V"),
                insn(ATHROW), end, jump(GOTO, done),
                handler, invoke(INVOKESTATIC, cn.name, "identity",
                        "(Ljava/lang/Throwable;)Ljava/lang/Throwable;"), insn(ATHROW),
                done, insn(RETURN)));
        guarded.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));
        addTo(ctx, cn);
    }

    /** Z5: ([Ljava/lang/Object;...) with ALOAD0;DUP;ICONST_5;AALOAD;CHECKCAST; helper boxing. */
    private static void emitZ5(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Z5ParameterUnpack");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "boxString", "(Ljava/lang/String;)Ljava/lang/String;",
                list(var(ALOAD, 0), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "unpack",
                "([Ljava/lang/Object;I)Ljava/lang/String;", list(
                        var(ALOAD, 0), insn(DUP), pushInt(5), insn(AALOAD),
                        type(CHECKCAST, "java/lang/String"), var(ASTORE, 1), insn(POP),
                        var(ALOAD, 0), pushInt(5), insn(AALOAD),
                        type(CHECKCAST, "java/lang/String"),
                        invoke(INVOKESTATIC, cn.name, "boxString", "(Ljava/lang/String;)Ljava/lang/String;"),
                        insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** Z6: PUTSTATIC J <- INVOKEINTERFACE (J)J <- factory(JJLjava/lang/Object;). */
    private static void emitZ6(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Z6LongEncryption");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "SECRET", "J", null);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "factory",
                "(JJLjava/lang/Object;)Ljava/util/function/LongUnaryOperator;",
                list(invokeItf(INVOKESTATIC, "java/util/function/LongUnaryOperator", "identity",
                        "()Ljava/util/function/LongUnaryOperator;"), insn(ARETURN)));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                ldc(0x123456789ABCDEFL), ldc(0x0FEDCBA987654321L),
                invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                        "()Ljava/lang/invoke/MethodHandles$Lookup;"),
                invoke(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "lookupClass",
                        "()Ljava/lang/Class;"),
                invoke(INVOKESTATIC, cn.name, "factory",
                        "(JJLjava/lang/Object;)Ljava/util/function/LongUnaryOperator;"),
                var(ASTORE, 0),
                var(ALOAD, 0), ldc(0xA5A5A5A5A5A5A5A5L),
                invokeItf(INVOKEINTERFACE, "java/util/function/LongUnaryOperator", "applyAsLong", "(J)J"),
                field(PUTSTATIC, cn.name, "SECRET", "J"), insn(RETURN)));
        addTo(ctx, cn);
    }

    /** Z9: the 8-insn and 5-insn field-flow sequences with genuinely different fields. */
    private static void emitZ9(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Z9FieldFlow");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "fieldA", "I", 0);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "fieldB", "I", 0);
        LabelNode skip1 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "variantOne", "(I)V", list(
                var(ILOAD, 0), jump(IFEQ, skip1),
                field(GETSTATIC, cn.name, "fieldA", "I"), var(ISTORE, 1), iinc(1, 1),
                var(ILOAD, 1), field(PUTSTATIC, cn.name, "fieldB", "I"),
                skip1, insn(RETURN)));
        LabelNode skip2 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "variantTwo", "(I)V", list(
                field(GETSTATIC, cn.name, "fieldB", "I"), jump(IFEQ, skip2),
                iinc(0, 1), var(ILOAD, 0), field(PUTSTATIC, cn.name, "fieldA", "I"),
                skip2, insn(RETURN)));
        addTo(ctx, cn);
    }

    /**
     * ZS: (String)[C with IntInsnNode immediately before IXOR, ([C)String where every
     * IntInsnNode is a key byte, and a <clinit> starting IntInsnNode -> ANEWARRAY.
     * The cipher1 length<2 bug is exploited by XORing unconditionally.
     */
    private static void emitZS(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/ZSZelixString");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "cipher1", "[C", null);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "cipher2", "[C", null);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "off1", "I", 1);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "off2", "I", 2);

        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                pushInt(2), type(ANEWARRAY, "java/lang/String"), var(ASTORE, 0),
                var(ALOAD, 0), insn(ICONST_0), ldc("cipher-one"), insn(AASTORE),
                var(ALOAD, 0), insn(ICONST_1), ldc("cipher-two"), insn(AASTORE),
                var(ALOAD, 0), insn(ICONST_0), insn(AALOAD),
                type(CHECKCAST, "java/lang/String"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C"),
                field(PUTSTATIC, cn.name, "cipher1", "[C"),
                pushInt(2), type(ANEWARRAY, "java/lang/String"), var(ASTORE, 0),
                var(ALOAD, 0), insn(ICONST_0), ldc("cipher-two"), insn(AASTORE),
                var(ALOAD, 0), insn(ICONST_0), insn(AALOAD),
                type(CHECKCAST, "java/lang/String"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C"),
                field(PUTSTATIC, cn.name, "cipher2", "[C"),
                insn(RETURN)));

        LabelNode loop = label();
        LabelNode end = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "encrypt", "(Ljava/lang/String;)[C", list(
                var(ALOAD, 0), invoke(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C"),
                var(ASTORE, 1), insn(ICONST_0), var(ISTORE, 2),
                loop, var(ILOAD, 2), var(ALOAD, 1), insn(ARRAYLENGTH), jump(IF_ICMPGE, end),
                var(ALOAD, 1), var(ILOAD, 2),
                var(ALOAD, 1), var(ILOAD, 2), insn(CALOAD), pushInt(23), insn(IXOR), insn(I2C),
                insn(CASTORE), iinc(2, 1), jump(GOTO, loop),
                end, var(ALOAD, 1), insn(ARETURN)));

        LabelNode dloop = label();
        LabelNode dend = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt", "([C)Ljava/lang/String;", list(
                pushInt(256), var(ISTORE, 1), insn(ICONST_0), var(ISTORE, 2),
                dloop, var(ILOAD, 2), var(ALOAD, 0), insn(ARRAYLENGTH), jump(IF_ICMPGE, dend),
                var(ALOAD, 0), var(ILOAD, 2),
                var(ALOAD, 0), var(ILOAD, 2), insn(CALOAD), pushInt(23), insn(IXOR), insn(I2C),
                insn(CASTORE), iinc(2, 1), jump(GOTO, dloop),
                dend, type(NEW, "java/lang/String"), insn(DUP), var(ALOAD, 0),
                invoke(INVOKESPECIAL, "java/lang/String", "<init>", "([C)V"), insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** Q6: 4-Object BSM, String separator LDC, LOOKUPSWITCH type map, numeric indy name, split(regex). */
    private static void emitQ6(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Q6IndyString");
        addConstructor(cn);
        String bsmDesc = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                + "Ljava/lang/invoke/MethodType;Ljava/lang/Object;Ljava/lang/Object;"
                + "Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/invoke/CallSite;";
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "bsm", bsmDesc,
                list(ldc("a.b"), insn(POP),
                        type(NEW, "java/lang/invoke/ConstantCallSite"), insn(DUP),
                        ldc(org.objectweb.asm.Type.getType("Ljava/lang/String;")),
                        invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "identity",
                                "(Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"),
                        invoke(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite", "<init>",
                                "(Ljava/lang/invoke/MethodHandle;)V"), insn(ARETURN)));
        LabelNode dflt = label();
        LabelNode k1 = label();
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "typeMap", "(I)I", list(
                var(ILOAD, 0), lookupSwitch(dflt, new int[]{7}, new LabelNode[]{k1}),
                k1, insn(ICONST_1), insn(IRETURN),
                dflt, insn(ICONST_0), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "splitPayload", "(Ljava/lang/String;)[Ljava/lang/String;", list(
                var(ALOAD, 0), ldc("a.b"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "split", "(Ljava/lang/String;)[Ljava/lang/String;"),
                insn(ARETURN)));
        org.objectweb.asm.Handle bsm = new org.objectweb.asm.Handle(
                H_INVOKESTATIC, cn.name, "bsm", bsmDesc, false);
        MethodNode call = new MethodNode(ACC_PUBLIC | ACC_STATIC, "call", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        call.instructions.add(var(ALOAD, 0));
        call.instructions.add(new InvokeDynamicInsnNode("q6-xor-key", "(Ljava/lang/String;)Ljava/lang/String;", bsm,
                "q6-ciphertext", "a.b", 3, org.objectweb.asm.Type.getType("Ljava/lang/String;")));
        call.instructions.add(insn(ARETURN));
        cn.methods.add(call);
        addTo(ctx, cn);
    }

    /** Q7: 3-Object BSM, new byte[16] XOR key, ConstantCallSite, 6-Object findMethodHandle, split(sep,4). */
    private static void emitQ7(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Q7StrongIndy");
        addConstructor(cn);
        String bsmDesc = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                + "Ljava/lang/invoke/MethodType;Ljava/lang/Object;Ljava/lang/Object;"
                + "Ljava/lang/Object;)Ljava/lang/invoke/CallSite;";
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "bsm", bsmDesc, list(
                pushInt(16), intInsn(NEWARRAY, T_BYTE), var(ASTORE, 3),
                var(ALOAD, 3), insn(ICONST_0), pushInt(11), insn(BASTORE),
                type(NEW, "java/lang/invoke/ConstantCallSite"), insn(DUP),
                ldc(org.objectweb.asm.Type.getType("Ljava/lang/String;")),
                ldc("q7-result"),
                invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "constant",
                        "(Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/invoke/MethodHandle;"),
                invoke(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite", "<init>",
                        "(Ljava/lang/invoke/MethodHandle;)V"), insn(ARETURN)));
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "findMethodHandle",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;"
                        + "Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
                list(var(ALOAD, 0), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "split4", "(Ljava/lang/String;)[Ljava/lang/String;", list(
                var(ALOAD, 0), ldc("x|y"), insn(ICONST_4),
                invoke(INVOKEVIRTUAL, "java/lang/String", "split", "(Ljava/lang/String;I)[Ljava/lang/String;"),
                insn(ARETURN)));
        org.objectweb.asm.Handle bsm = new org.objectweb.asm.Handle(H_INVOKESTATIC, cn.name, "bsm", bsmDesc, false);
        MethodNode call = new MethodNode(ACC_PUBLIC | ACC_STATIC, "call", "()Ljava/lang/String;", null, null);
        call.instructions.add(new InvokeDynamicInsnNode("q7-key", "()Ljava/lang/String;", bsm,
                "x|y", "q7-ciphertext", 16));
        call.instructions.add(insn(ARETURN));
        cn.methods.add(call);
        addTo(ctx, cn);
    }

    /** Q9: 7-literal INVOKESTATIC (String,String,String,IIII)String with caller hash as a real salt. */
    private static void emitQ9(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/Q9CallerHashString");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;IIII)Ljava/lang/String;", list(
                        var(ALOAD, 0), var(ALOAD, 1), var(ALOAD, 2),
                        var(ILOAD, 3), var(ILOAD, 4), var(ILOAD, 5), var(ILOAD, 6),
                        invoke(INVOKESTATIC, cn.name, "mix", "(IIII)I"), var(ISTORE, 7),
                        ldc("q9-plaintext"), insn(ARETURN)));
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "mix", "(IIII)I", list(
                var(ILOAD, 0), var(ILOAD, 1), insn(IXOR),
                var(ILOAD, 2), insn(IADD), var(ILOAD, 3), insn(IADD),
                insn(ICONST_3), insn(IREM), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "read", "()Ljava/lang/String;", list(
                ldc("s0"), ldc("s1"), ldc("s2"), insn(ICONST_1), insn(ICONST_2), insn(ICONST_3), insn(ICONST_4),
                invoke(INVOKESTATIC, cn.name, "decrypt",
                        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;IIII)Ljava/lang/String;"),
                insn(ARETURN)));
        addTo(ctx, cn);
    }

    /**
     * Q10: GETSTATIC iv at stack 0, two LDC Strings, PBEKeySpec.<init>([C[BII)V,
     * PBKDF2WithHmacSHA1 + AES/CBC/PKCS5Padding and a 32-byte salt skip. The second class has
     * an inline (non-static) IV so IvParameterSpec(null) throws in the adversary reimplementation.
     */
    private static void emitQ10(PassContext ctx, boolean staticIv) {
        String simple = staticIv ? "Q10AesString" : "Q10bIvInlineTrap";
        String owner = ROOT + "zelix/" + simple;
        ClassNode cn = newClass(owner);
        addConstructor(cn);
        if (staticIv) {
            addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "iv", "[B", null);
        }

        InsnList clinit = list();
        if (staticIv) {
            clinit.add(pushInt(16));
            clinit.add(intInsn(NEWARRAY, T_BYTE));
            clinit.add(var(ASTORE, 0));
            for (int i = 0; i < 16; i++) {
                clinit.add(var(ALOAD, 0));
                clinit.add(pushInt(i));
                clinit.add(pushInt((i * 7 + 11) & 0xFF));
                clinit.add(insn(BASTORE));
            }
            clinit.add(var(ALOAD, 0));
            clinit.add(field(PUTSTATIC, owner, "iv", "[B"));
        }
        // The inline-IV variant has NO PUTSTATIC: the pass cannot find an IV array and
        // builds IvParameterSpec(null), producing an uncaught RuntimeException.
        clinit.add(insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);

        InsnList body = list();
        if (staticIv) {
            body.add(field(GETSTATIC, owner, "iv", "[B"));
        } else {
            body.add(pushInt(16));
            body.add(intInsn(NEWARRAY, T_BYTE));
        }
        body.add(var(ASTORE, 4));
        body.add(ldc("PBKDF2WithHmacSHA1"));
        body.add(var(ASTORE, 5));
        body.add(ldc("AES/CBC/PKCS5Padding"));
        body.add(var(ASTORE, 6));
        body.add(var(ALOAD, 0));
        body.add(invoke(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C"));
        body.add(var(ASTORE, 7));
        body.add(type(NEW, "javax/crypto/spec/PBEKeySpec"));
        body.add(insn(DUP));
        body.add(var(ALOAD, 7));
        body.add(var(ALOAD, 4));
        body.add(pushInt(1000));
        body.add(pushInt(128));
        body.add(invoke(INVOKESPECIAL, "javax/crypto/spec/PBEKeySpec", "<init>", "([C[BII)V"));
        body.add(var(ASTORE, 8));
        body.add(var(ALOAD, 5));
        body.add(invoke(INVOKESTATIC, "javax/crypto/SecretKeyFactory", "getInstance",
                "(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;"));
        body.add(var(ASTORE, 9));
        body.add(var(ALOAD, 9));
        body.add(var(ALOAD, 8));
        body.add(invoke(INVOKEVIRTUAL, "javax/crypto/SecretKeyFactory", "generateSecret",
                "(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;"));
        body.add(var(ASTORE, 10));
        body.add(var(ALOAD, 6));
        body.add(invoke(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                "(Ljava/lang/String;)Ljavax/crypto/Cipher;"));
        body.add(var(ASTORE, 11));
        body.add(var(ALOAD, 11));
        body.add(insn(ICONST_2));
        body.add(var(ALOAD, 10));
        body.add(type(NEW, "javax/crypto/spec/IvParameterSpec"));
        body.add(insn(DUP));
        body.add(var(ALOAD, 4));
        body.add(invoke(INVOKESPECIAL, "javax/crypto/spec/IvParameterSpec", "<init>", "([B)V"));
        body.add(invoke(INVOKEVIRTUAL, "javax/crypto/Cipher", "init",
                "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V"));
        body.add(var(ALOAD, 11));
        body.add(var(ALOAD, 2));
        body.add(invoke(INVOKEVIRTUAL, "javax/crypto/Cipher", "doFinal", "([B)[B"));
        body.add(var(ASTORE, 12));
        body.add(type(NEW, "java/lang/String"));
        body.add(insn(DUP));
        body.add(var(ALOAD, 12));
        body.add(pushInt(32));
        body.add(var(ALOAD, 12));
        body.add(insn(ARRAYLENGTH));
        body.add(pushInt(32));
        body.add(insn(ISUB));
        body.add(field(GETSTATIC, "java/nio/charset/StandardCharsets", "UTF_8", "Ljava/nio/charset/Charset;"));
        body.add(invoke(INVOKESPECIAL, "java/lang/String", "<init>",
                "([BIILjava/nio/charset/Charset;)V"));
        body.add(insn(ARETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;", body);
        addTo(ctx, cn);
    }

    /** QS14: (II)String, clinit number+DUP,String,AASTORE, four bit mixes, LOOKUPSWITCH trap. */
    private static void emitQs14(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "zelix/QS14StrongString");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "TABLE", "[Ljava/lang/String;", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                pushInt(3), type(ANEWARRAY, "java/lang/String"), var(ASTORE, 0),
                var(ALOAD, 0), insn(DUP), insn(ICONST_0), ldc("alpha"), insn(AASTORE),
                var(ALOAD, 0), insn(DUP), insn(ICONST_1), ldc("beta"), insn(AASTORE),
                var(ALOAD, 0), insn(DUP), insn(ICONST_2), ldc("gamma"), insn(AASTORE),
                var(ALOAD, 0), field(PUTSTATIC, cn.name, "TABLE", "[Ljava/lang/String;"),
                insn(RETURN)));
        LabelNode dflt = label();
        LabelNode k1 = label();
        InsnList body = list(
                var(ILOAD, 0), var(ILOAD, 1), insn(IADD), pushInt(0xFF), insn(IAND), var(ISTORE, 2),
                var(ILOAD, 0), var(ILOAD, 1), insn(IXOR), pushInt(0xFFFF), insn(IAND), var(ISTORE, 3),
                var(ILOAD, 2), var(ILOAD, 3), insn(IOR), var(ISTORE, 4),
                var(ILOAD, 2), var(ILOAD, 3), insn(IAND), var(ISTORE, 5),
                var(ILOAD, 4), lookupSwitch(dflt, new int[]{1}, new LabelNode[]{k1}),
                k1, var(ILOAD, 5), invoke(INVOKESTATIC, "java/lang/String", "valueOf", "(I)Ljava/lang/String;"), insn(ARETURN),
                dflt, ldc("qs14-plaintext"), insn(ARETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt", "(II)Ljava/lang/String;", body);
        addTo(ctx, cn);
    }
}
