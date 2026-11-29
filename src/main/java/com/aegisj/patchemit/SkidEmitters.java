package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import java.util.List;
import java.util.Locale;

import static com.aegisj.patchemit.EmitSupport.*;

/** Real bytecode shapes for plan.md 3.1 (C17 is documented as BLOCKED in PatchCatalog). */
public final class SkidEmitters implements PatchEmitter {

    private static final List<String> IDS = List.of(
            "C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10",
            "C11", "C12", "C13", "C14", "C15", "C16", "C18");

    @Override
    public List<String> ids() {
        return IDS;
    }

    @Override
    public void emit(String id, PassContext ctx) {
        switch (id) {
            case "C1" -> emitC1(ctx);
            case "C2" -> emitC2(ctx);
            case "C3" -> emitSkidShape(ctx, 1, true);
            case "C5" -> emitSkidShape(ctx, 2, false);
            case "C4" -> emitC4(ctx);
            case "C6" -> emitC6(ctx);
            case "C7" -> emitC7(ctx);
            case "C8" -> emitC8(ctx);
            case "C9" -> emitC9(ctx);
            case "C10" -> emitC10(ctx);
            case "C11" -> emitC11(ctx);
            case "C12" -> emitC12(ctx);
            case "C13" -> emitC13(ctx);
            case "C14" -> emitC14(ctx);
            case "C15" -> emitC15(ctx);
            case "C16" -> emitC16(ctx);
            case "C18" -> emitC18(ctx);
            default -> throw new IllegalArgumentException("Unknown Skidfuscator patch: " + id);
        }
    }

    /** C1: NEW,DUP,LDC long,Random.<init>(J)V,INVOKEVIRTUAL Random.* — nextGaussian is the trap. */
    private static void emitC1(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C1RandomTrap");
        addConstructor(cn);
        LabelNode skip = label();
        LabelNode end = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "roll", "()I", list(
                type(NEW, "java/util/Random"), insn(DUP), ldc(0x5DEECE66DL),
                invoke(INVOKESPECIAL, "java/util/Random", "<init>", "(J)V"),
                invoke(INVOKEVIRTUAL, "java/util/Random", "nextGaussian", "()D"),
                insn(DCONST_0), insn(DCMPL), jump(IFLE, skip),
                insn(ICONST_1), jump(GOTO, end),
                skip, insn(ICONST_0), end, insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "bounded", "(I)I", list(
                type(NEW, "java/util/Random"), insn(DUP), ldc(0x5DEECE66DL),
                invoke(INVOKESPECIAL, "java/util/Random", "<init>", "(J)V"),
                var(ILOAD, 0), invoke(INVOKEVIRTUAL, "java/util/Random", "nextInt", "(I)I"),
                insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** C2: NEW,DUP,INVOKESPECIAL,ASTORE,ALOAD,ATHROW plus a live handler that reads getMessage(). */
    private static void emitC2(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C2FakeThrow");
        addConstructor(cn);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "fakeThrow", "()V", list(
                type(NEW, "java/lang/RuntimeException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V"),
                var(ASTORE, 0), var(ALOAD, 0), insn(ATHROW)));

        LabelNode start = label();
        LabelNode end = label();
        LabelNode handler = label();
        LabelNode done = label();
        MethodNode guarded = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "guarded", "()V", list(
                start,
                insn(ICONST_0), var(ISTORE, 1),
                end, jump(GOTO, done),
                handler, var(ASTORE, 2),
                var(ALOAD, 2), invoke(INVOKEVIRTUAL, "java/lang/Throwable", "getMessage", "()Ljava/lang/String;"),
                insn(POP), insn(RETURN),
                done, insn(RETURN)));
        guarded.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/RuntimeException"));
        addTo(ctx, cn);
    }

    /**
     * C3/C5: a 33-character class with 2-3 (I)I methods with 16-character names, literal 31,
     * a nothing_to_see_here array, private transient int fields and 4-insn (II)I helpers.
     * The second class is the decoy WITHOUT 31 that poisons findFirst().get().
     */
    private static void emitSkidShape(PassContext ctx, int ordinal, boolean withLiteral31) {
        String name = ROOT + "skid/C35" + String.format(Locale.ROOT, "%06d", ordinal);
        if (name.length() != 33) {
            throw new IllegalStateException("Skid shape class name must be 33 chars, got " + name.length());
        }
        ClassNode cn = newClass(name);
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "nothing_to_see_here", "[I", null);
        addField(cn, ACC_PRIVATE | ACC_TRANSIENT, "fieldOne", "I", 17);
        addField(cn, ACC_PRIVATE | ACC_TRANSIENT, "fieldTwo", "I", 29);

        InsnList first = list(var(ILOAD, 0));
        if (withLiteral31) {
            first.add(pushInt(31));
        } else {
            // Decoy: compute 31 without ever emitting the literal 31.
            first.add(pushInt(32));
            first.add(insn(ICONST_1));
            first.add(insn(ISUB));
        }
        first.add(insn(IAND));
        first.add(insn(IRETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "nothingToSeeHere", "(I)I", first);

        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "obfuscatedAlpha1", "(I)I", list(
                var(ILOAD, 0), var(ILOAD, 0), insn(IXOR), insn(IRETURN)));
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "mixAndXorValues0", "(II)I", list(
                var(ILOAD, 0), var(ILOAD, 1), insn(IXOR), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** C4: 10-char name, desc ending I)Ljava/lang/String;, 24 math ops, ByteBuffer.wrap chain. */
    private static void emitC4(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C4SkidString");
        addConstructor(cn);
        InsnList body = list(
                var(ALOAD, 0), invoke(INVOKEVIRTUAL, "java/lang/String", "getBytes", "()[B"),
                invoke(INVOKESTATIC, "java/nio/ByteBuffer", "wrap", "([B)Ljava/nio/ByteBuffer;"),
                invoke(INVOKEVIRTUAL, "java/nio/ByteBuffer", "asCharBuffer", "()Ljava/nio/CharBuffer;"),
                invoke(INVOKEVIRTUAL, "java/lang/Object", "toString", "()Ljava/lang/String;"),
                var(ASTORE, 3),
                var(ILOAD, 1), var(ISTORE, 4));
        for (int i = 0; i < 24; i++) {
            body.add(var(ILOAD, 4));
            body.add(pushInt(7));
            body.add(insn(IXOR));
            body.add(var(ISTORE, 4));
        }
        body.add(var(ALOAD, 3));
        body.add(insn(ARETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decipherX1",
                "(Ljava/lang/String;I)Ljava/lang/String;", body);
        addTo(ctx, cn);
    }

    /** C6: ILOAD,ICONST_1,IAND,IFEQ; LDC int salt; last-param XOR with a trailing dummy param. */
    private static void emitC6(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C6SaltingTrap");
        addConstructor(cn);
        LabelNode skip = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "salted", "(I)I", list(
                var(ILOAD, 0), insn(ICONST_1), insn(IAND), jump(IFEQ, skip),
                var(ILOAD, 0), ldc(0x2A), insn(IXOR), insn(IRETURN),
                skip, var(ILOAD, 0), insn(IRETURN)));
        // Appending a dummy parameter means getLastParameterSlot() salts the wrong slot.
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "saltedWithDummy", "(II)I", list(
                var(ILOAD, 0), var(ILOAD, 1), insn(IXOR), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** C7: clinit toCharArray + DUP,LDC,SWAP,LDC,CALOAD,CASTORE, two switches, class-name key. */
    private static void emitC7(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C7CompatString");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "TABLE", "[C", null);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "SALT", "I", 17);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "WORDS", "[Ljava/lang/String;", null);

        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                ldc("key"), invoke(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C"),
                var(ASTORE, 0),
                var(ALOAD, 0), insn(DUP), ldc(2), insn(SWAP), ldc(0),
                insn(CALOAD), pushInt(3), insn(IXOR), insn(I2C), insn(CASTORE),
                var(ALOAD, 0), field(PUTSTATIC, cn.name, "TABLE", "[C"),
                pushInt(2), type(ANEWARRAY, "java/lang/String"), var(ASTORE, 1),
                var(ALOAD, 1), insn(ICONST_0), ldc("alpha"), insn(AASTORE),
                var(ALOAD, 1), insn(ICONST_1), ldc("beta"), insn(AASTORE),
                var(ALOAD, 1), field(PUTSTATIC, cn.name, "WORDS", "[Ljava/lang/String;"),
                insn(RETURN)));

        LabelNode dflt = label();
        LabelNode c0 = label();
        LabelNode c1 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dispatchLookup", "(I)I", list(
                var(ILOAD, 0), lookupSwitch(dflt, new int[]{1, 2}, new LabelNode[]{c0, c1}),
                c0, insn(ICONST_3), insn(IRETURN),
                c1, insn(ICONST_5), insn(IRETURN),
                dflt, insn(ICONST_0), insn(IRETURN)));
        LabelNode tDefault = label();
        LabelNode t0 = label();
        LabelNode t1 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dispatchTable", "(I)I", list(
                var(ILOAD, 0), tableSwitch(0, 1, tDefault, t0, t1),
                t0, pushInt(7), insn(IRETURN),
                t1, pushInt(9), insn(IRETURN),
                tDefault, insn(ICONST_M1), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "keyAt", "(I)I", list(
                ldc(cn.name), invoke(INVOKEVIRTUAL, "java/lang/String", "length", "()I"),
                var(ILOAD, 0), insn(IREM), var(ISTORE, 1),
                ldc(cn.name), var(ILOAD, 1), invoke(INVOKEVIRTUAL, "java/lang/String", "charAt", "(I)C"),
                field(GETSTATIC, cn.name, "SALT", "I"), insn(IXOR), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** C8: flow obfuscation with if/switch and NO try/catch blocks. */
    private static void emitC8(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C8NoTryCatchFlow");
        addConstructor(cn);
        LabelNode other = label();
        LabelNode done = label();
        LabelNode dflt = label();
        LabelNode caseA = label();
        LabelNode caseB = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "branch", "(I)I", list(
                var(ILOAD, 0), jump(IFEQ, other),
                var(ILOAD, 0), lookupSwitch(dflt, new int[]{1, 2}, new LabelNode[]{caseA, caseB}),
                caseA, insn(ICONST_1), insn(IRETURN),
                caseB, insn(ICONST_2), insn(IRETURN),
                dflt, insn(ICONST_0), jump(GOTO, done),
                other, insn(ICONST_0),
                done, insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** C9: LDC String + INVOKESTATIC (String)String; decryptor contains IXOR,LDC int,IXOR. */
    private static void emitC9(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C9GuardString");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "decrypt", "(Ljava/lang/String;)Ljava/lang/String;", list(
                var(ALOAD, 0), insn(ICONST_0), invoke(INVOKEVIRTUAL, "java/lang/String", "charAt", "(I)C"),
                ldc(0x2A), insn(IXOR), ldc(0x7F), insn(IXOR), insn(I2C),
                invoke(INVOKESTATIC, "java/lang/String", "valueOf", "(C)Ljava/lang/String;"),
                insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "read", "()Ljava/lang/String;", list(
                ldc("c9-ciphertext"), invoke(INVOKESTATIC, cn.name, "decrypt",
                        "(Ljava/lang/String;)Ljava/lang/String;"), insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** C10: ICONST_0,LOOKUPSWITCH; GETSTATIC I/Z with NO PUTSTATIC; ILOAD,IFEQ; ILOAD,TABLESWITCH. */
    private static void emitC10(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C10GuardFlow");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "deadFlag", "I", 0);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "deadFlagZ", "Z", Boolean.FALSE);
        LabelNode dflt = label();
        LabelNode k1 = label();
        LabelNode k2 = label();
        LabelNode skip = label();
        LabelNode tDefault = label();
        LabelNode t0 = label();
        LabelNode t1 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "branch", "()I", list(
                insn(ICONST_0), lookupSwitch(dflt, new int[]{1, 2}, new LabelNode[]{k1, k2}),
                k1, field(GETSTATIC, cn.name, "deadFlag", "I"), var(ISTORE, 0), jump(GOTO, skip),
                k2, field(GETSTATIC, cn.name, "deadFlagZ", "Z"), var(ISTORE, 0), jump(GOTO, skip),
                dflt, insn(ICONST_0), var(ISTORE, 0),
                skip, var(ILOAD, 0), jump(IFEQ, tDefault),
                var(ILOAD, 0), tableSwitch(0, 1, tDefault, t0, t1),
                t0, insn(ICONST_4), insn(IRETURN),
                t1, pushInt(8), insn(IRETURN),
                tDefault, insn(ICONST_0), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** C11: clinit LDC size,LDC T_LONG,PUTSTATIC; GETSTATIC,LDC idx,LDC long,LASTORE/LALOAD. */
    private static void emitC11(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C11GuardNumber");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "TABLE", "[J", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                ldc(8), intInsn(NEWARRAY, T_LONG), field(PUTSTATIC, cn.name, "TABLE", "[J"),
                insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "store", "(IJ)V", list(
                field(GETSTATIC, cn.name, "TABLE", "[J"), var(ILOAD, 0), var(LLOAD, 1),
                insn(LASTORE), insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "load", "(I)J", list(
                field(GETSTATIC, cn.name, "TABLE", "[J"), var(ILOAD, 0),
                insn(LALOAD), insn(LRETURN)));
        addTo(ctx, cn);
    }

    /** C12: exactly (String,String)String with getBytes,digest,LDC "AES",SecretKeySpec. */
    private static void emitC12(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C12Sb27String");
        addConstructor(cn);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", list(
                        var(ALOAD, 0), invoke(INVOKEVIRTUAL, "java/lang/String", "getBytes", "()[B"),
                        var(ASTORE, 2),
                        ldc("AES"), invoke(INVOKESTATIC, "java/security/MessageDigest", "getInstance",
                                "(Ljava/lang/String;)Ljava/security/MessageDigest;"),
                        var(ALOAD, 2), invoke(INVOKEVIRTUAL, "java/security/MessageDigest", "digest",
                                "([B)[B"), var(ASTORE, 3),
                        type(NEW, "javax/crypto/spec/SecretKeySpec"), insn(DUP),
                        var(ALOAD, 3), ldc("AES"),
                        invoke(INVOKESPECIAL, "javax/crypto/spec/SecretKeySpec", "<init>", "([BLjava/lang/String;)V"),
                        insn(POP),
                        ldc("sb27-plaintext"), insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** C13: private static ()V builder with AASTORE and an indy whose name is numeric. */
    private static void emitC13(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C13NumericIndy");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "CALL_INFO", "[Ljava/lang/Object;", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                pushInt(2), type(ANEWARRAY, "java/lang/Object"), field(PUTSTATIC, cn.name, "CALL_INFO", "[Ljava/lang/Object;"),
                field(GETSTATIC, cn.name, "CALL_INFO", "[Ljava/lang/Object;"), insn(ICONST_0), ldc(7),
                invoke(INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;"), insn(AASTORE),
                field(GETSTATIC, cn.name, "CALL_INFO", "[Ljava/lang/Object;"), insn(ICONST_1), ldc("owner:name:desc:I"), insn(AASTORE),
                insn(RETURN)));
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "buildCallInfo", "()V", list(
                field(GETSTATIC, cn.name, "CALL_INFO", "[Ljava/lang/Object;"), ldc(0),
                ldc("Ljava/lang/String;"), insn(AASTORE), insn(RETURN)));

        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "bsm",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/CallSite;", list(
                        ldc(org.objectweb.asm.Type.getType("Ljava/lang/String;")), ldc("indydrapped"),
                        invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "constant",
                                "(Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/invoke/MethodHandle;"),
                        var(ASTORE, 3),
                        type(NEW, "java/lang/invoke/ConstantCallSite"), insn(DUP), var(ALOAD, 3),
                        invoke(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite", "<init>",
                                "(Ljava/lang/invoke/MethodHandle;)V"), insn(ARETURN)));

        MethodNode indyCall = new MethodNode(ACC_PUBLIC | ACC_STATIC, "callIt", "()Ljava/lang/String;", null, null);
        org.objectweb.asm.Handle bsm = new org.objectweb.asm.Handle(H_INVOKESTATIC, cn.name, "bsm",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/CallSite;", false);
        indyCall.instructions.add(new org.objectweb.asm.tree.InvokeDynamicInsnNode(
                "12345", "()Ljava/lang/String;", bsm));
        indyCall.instructions.add(insn(ARETURN));
        cn.methods.add(indyCall);
        addTo(ctx, cn);
    }

    /** C14: (String)String LDC+invokestatic; decryptor INVOKESTATIC,LDC Type,INVOKEINTERFACE. */
    private static void emitC14(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C14Hp888String");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "decrypt", "(Ljava/lang/String;)Ljava/lang/String;", list(
                var(ALOAD, 0), ldc("java/lang/String"),
                invoke(INVOKESTATIC, "java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;"),
                var(ASTORE, 1),
                var(ALOAD, 1), ldc("getName"), ldc(0), type(ANEWARRAY, "java/lang/Class"),
                invoke(INVOKEVIRTUAL, "java/lang/Class", "getMethod",
                        "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"),
                invokeItf(INVOKEINTERFACE, "java/lang/reflect/Member", "getName", "()Ljava/lang/String;"),
                insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "read", "()Ljava/lang/String;", list(
                ldc("hp888-ct"), invoke(INVOKESTATIC, cn.name, "decrypt",
                        "(Ljava/lang/String;)Ljava/lang/String;"), insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** C15: LDC String ending "==" and an encrypted resource with a decoy key after the real one. */
    private static void emitC15(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C15Hp888Packer");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "KEY", "Ljava/lang/String;", "a2V5MDEyMzQ1Ng==");
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "key", "()Ljava/lang/String;", list(
                ldc("a2V5MDEyMzQ1Ng=="), insn(ARETURN)));
        // The last "==" LDC is a decoy: HP888 picks it as the AES key and decryption throws.
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decoyKey", "()Ljava/lang/String;", list(
                ldc("ZGVjb3ktd3Jvbmc="), insn(ARETURN)));
        addTo(ctx, cn);
        resource(ctx, "META-INF/aegisj/enc/C15.payload.aes", "ZmFrZS1jaXBoZXJ0ZXh0");
    }

    /** C16: NEWARRAY<-LDC int, BASTORE triples, then INVOKESPECIAL String.<init>([B)V. */
    private static void emitC16(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C16StringBytes");
        addConstructor(cn);
        InsnList body = list(pushInt(4), intInsn(NEWARRAY, T_BYTE), var(ASTORE, 0));
        int[] bytes = {65, 69, 71, 73, 83};
        for (int i = 0; i < 4; i++) {
            body.add(var(ALOAD, 0));
            body.add(pushInt(i));
            body.add(pushInt(bytes[i]));
            body.add(insn(BASTORE));
        }
        body.add(type(NEW, "java/lang/String"));
        body.add(insn(DUP));
        body.add(var(ALOAD, 0));
        body.add(invoke(INVOKESPECIAL, "java/lang/String", "<init>", "([B)V"));
        body.add(insn(ARETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "build", "()Ljava/lang/String;", body);
        addTo(ctx, cn);
    }

    /** C18: null-caller guard that poisons the SSVM sandbox decrypter factory. */
    private static void emitC18(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "skid/C18SandboxGuard");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POISON", "Ljava/lang/Object;", null);
        LabelNode createOk = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "create",
                "(JJLjava/lang/Object;)Ljava/lang/Object;", list(
                        var(ALOAD, 4), jump(IFNONNULL, createOk),
                        field(GETSTATIC, cn.name, "POISON", "Ljava/lang/Object;"), insn(ARETURN),
                        createOk, type(NEW, "java/lang/Object"), insn(DUP),
                        invoke(INVOKESPECIAL, "java/lang/Object", "<init>", "()V"), insn(ARETURN)));
        LabelNode checkOk = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "callerCheck", "()Z", list(
                type(NEW, "java/lang/Throwable"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/Throwable", "<init>", "()V"),
                invoke(INVOKEVIRTUAL, "java/lang/Throwable", "getStackTrace", "()[Ljava/lang/StackTraceElement;"),
                insn(ARRAYLENGTH), pushInt(2), jump(IF_ICMPGE, checkOk),
                insn(ICONST_0), insn(IRETURN),
                checkOk, insn(ICONST_1), insn(IRETURN)));
        addTo(ctx, cn);
    }
}
