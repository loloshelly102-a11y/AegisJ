package com.aegisj.zkm;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import static com.aegisj.zkm.ZkmAsm.*;

/**
 * Emits real DES/CBC decryptors whose transformation string is assembled at runtime and whose
 * IV is derived from the long key. Both properties are invisible to the offline
 * ZkmDesConstantEvaluator / PKCS5 / NoPadding recognisers, which hardcode a zero IV and key on
 * an LDC of the whole JCE name.
 */
public final class DesEmitter implements Opcodes {

    public static final String OWNER = "zkm/fx/DesFixture";
    private static final long KEY = 0x5A17C9E305F7A11DL;

    private DesEmitter() {
    }

    public static ClassNode emit() {
        ClassNode cn = clazz(OWNER, "java/lang/Object");
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "KEY", "J", null, KEY));
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "IV", "[B", null, null));
        // Three static String fields: the third is written more than once so the token-flow
        // fallback in ZkmPkcs5ScalarResultDeobfuscator fails silently-wrong (no rewrite).
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "RESULT", "Ljava/lang/String;", null, null));
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "DECOY", "Ljava/lang/String;", null, null));
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "SILENT_WRONG", "Ljava/lang/String;", null, null));
        cn.methods.add(privateCtor(cn));
        cn.methods.add(clinit());
        cn.methods.add(derivedIv());
        cn.methods.add(longToBytes());
        cn.methods.add(decrypt("decryptPkcs5", false));
        cn.methods.add(decrypt("decryptNoPad", true));
        cn.methods.add(resultSink());
        return cn;
    }

    private static MethodNode clinit() {
        MethodNode mn = method(ACC_STATIC, "<clinit>", "()V");
        InsnList out = mn.instructions;
        pushLong(out, KEY);
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "KEY", "J"));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "KEY", "J"));
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "derivedIv", "(J)[B", false));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "IV", "[B"));
        pushString(out, "wrong-1");
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "SILENT_WRONG", "Ljava/lang/String;"));
        pushString(out, "wrong-2");
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "SILENT_WRONG", "Ljava/lang/String;"));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 0;
        mn.maxStack = 3;
        return mn;
    }

    /** SHA-256(long bytes)[0..8], zero bytes replaced by 0x5A, emitted as real bytecode. */
    private static MethodNode derivedIv() {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "derivedIv", "(J)[B");
        InsnList out = mn.instructions;
        pushInt(out, 8);
        out.add(new MethodInsnNode(INVOKESTATIC, "java/nio/ByteBuffer", "allocate",
                "(I)Ljava/nio/ByteBuffer;", false));
        out.add(new VarInsnNode(LLOAD, 0));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/nio/ByteBuffer", "putLong",
                "(J)Ljava/nio/ByteBuffer;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/nio/ByteBuffer", "array", "()[B", false));
        pushString(out, "SHA-256");
        out.add(new MethodInsnNode(INVOKESTATIC, "java/security/MessageDigest", "getInstance",
                "(Ljava/lang/String;)Ljava/security/MessageDigest;", false));
        out.add(new InsnNode(SWAP)); // digest(byte[]): stack must be [MessageDigest, bytes]
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/security/MessageDigest", "digest",
                "([B)[B", false));
        pushInt(out, 0);
        pushInt(out, 8);
        out.add(new MethodInsnNode(INVOKESTATIC, "java/util/Arrays", "copyOfRange",
                "([BII)[B", false));
        out.add(new VarInsnNode(ASTORE, 2));
        for (int i = 0; i < 8; i++) {
            out.add(new VarInsnNode(ALOAD, 2));
            pushInt(out, i);
            out.add(new InsnNode(DUP2));
            out.add(new InsnNode(BALOAD));
            LabelNode skip = new LabelNode();
            LabelNode done = new LabelNode();
            out.add(new JumpInsnNode(IFNE, skip));
            pushInt(out, 0x5A);
            out.add(new InsnNode(BASTORE));
            out.add(new JumpInsnNode(GOTO, done));
            out.add(skip);
            out.add(new InsnNode(POP));
            out.add(new InsnNode(POP));
            out.add(done);
        }
        out.add(new VarInsnNode(ALOAD, 2));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 3;
        mn.maxStack = 8;
        return mn;
    }

    private static MethodNode longToBytes() {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "longToBytes", "(J)[B");
        InsnList out = mn.instructions;
        pushInt(out, 8);
        out.add(new MethodInsnNode(INVOKESTATIC, "java/nio/ByteBuffer", "allocate",
                "(I)Ljava/nio/ByteBuffer;", false));
        out.add(new VarInsnNode(LLOAD, 0));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/nio/ByteBuffer", "putLong",
                "(J)Ljava/nio/ByteBuffer;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/nio/ByteBuffer", "array", "()[B", false));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 3;
        mn.maxStack = 4;
        return mn;
    }

    /**
     * Runtime-assembled algorithm: new StringBuilder("DES/CBC/").append(mode).toString(),
     * where mode itself is assembled from two fragments. Cipher.getInstance is called with a
     * Provider, so the exact one-argument descriptor the detectors key on is never present.
     */
    private static MethodNode decrypt(String name, boolean noPadding) {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, name, "([B)[B");
        InsnList out = mn.instructions;
        out.add(new TypeInsnNode(NEW, "java/lang/StringBuilder"));
        out.add(new InsnNode(DUP));
        pushString(out, "DES/CBC/");
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/StringBuilder", "<init>",
                "(Ljava/lang/String;)V", false));
        out.add(new VarInsnNode(ASTORE, 1));

        out.add(new VarInsnNode(ALOAD, 1));
        out.add(new TypeInsnNode(NEW, "java/lang/StringBuilder"));
        out.add(new InsnNode(DUP));
        pushString(out, noPadding ? "No" : "PKCS");
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/StringBuilder", "<init>",
                "(Ljava/lang/String;)V", false));
        pushString(out, noPadding ? "Padding" : "5Padding");
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "toString",
                "()Ljava/lang/String;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
                "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "toString",
                "()Ljava/lang/String;", false));
        out.add(new VarInsnNode(ASTORE, 2));

        pushString(out, "SunJCE");
        out.add(new MethodInsnNode(INVOKESTATIC, "java/security/Security", "getProvider",
                "(Ljava/lang/String;)Ljava/security/Provider;", false));
        out.add(new VarInsnNode(ALOAD, 2));
        out.add(new InsnNode(SWAP)); // getInstance(String algo, Provider provider)
        out.add(new MethodInsnNode(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/crypto/Cipher;", false));
        out.add(new VarInsnNode(ASTORE, 3));

        pushString(out, "DES");
        out.add(new MethodInsnNode(INVOKESTATIC, "javax/crypto/SecretKeyFactory", "getInstance",
                "(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;", false));
        out.add(new VarInsnNode(ASTORE, 4));
        out.add(new TypeInsnNode(NEW, "javax/crypto/spec/DESKeySpec"));
        out.add(new InsnNode(DUP));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "KEY", "J"));
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "longToBytes", "(J)[B", false));
        out.add(new MethodInsnNode(INVOKESPECIAL, "javax/crypto/spec/DESKeySpec", "<init>",
                "([B)V", false));
        out.add(new VarInsnNode(ALOAD, 4));
        out.add(new InsnNode(SWAP));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "javax/crypto/SecretKeyFactory", "generateSecret",
                "(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;", false));
        out.add(new VarInsnNode(ASTORE, 5));

        out.add(new VarInsnNode(ALOAD, 3));
        pushInt(out, 2); // javax.crypto.Cipher.DECRYPT_MODE
        out.add(new VarInsnNode(ALOAD, 5));
        out.add(new TypeInsnNode(NEW, "javax/crypto/spec/IvParameterSpec"));
        out.add(new InsnNode(DUP));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "IV", "[B"));
        out.add(new MethodInsnNode(INVOKESPECIAL, "javax/crypto/spec/IvParameterSpec", "<init>",
                "([B)V", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "javax/crypto/Cipher", "init",
                "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", false));
        out.add(new VarInsnNode(ALOAD, 3));
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "javax/crypto/Cipher", "doFinal", "([B)[B", false));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 6;
        mn.maxStack = 8;
        return mn;
    }

    /** Real result sink with a third static field written twice (silent-wrong fallback). */
    private static MethodNode resultSink() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "resultSink",
                "(Ljava/lang/String;)Ljava/lang/String;");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "RESULT", "Ljava/lang/String;"));
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "DECOY", "Ljava/lang/String;"));
        pushString(out, "silent-wrong");
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "SILENT_WRONG", "Ljava/lang/String;"));
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 1;
        mn.maxStack = 2;
        return mn;
    }
}
