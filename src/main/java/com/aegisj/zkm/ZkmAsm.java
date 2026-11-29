package com.aegisj.zkm;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Random;

/**
 * Small ASM-tree toolbox shared by the real ZKM-shape emitters.
 *
 * <p>Everything here emits bytecode directly; no emitted shape is a comment, a string marker
 * or a catalogue entry. Class versions are Java 17 and frames are computed with a writer that
 * never loads the classes being emitted (they are not on the tool's classpath).</p>
 */
public final class ZkmAsm implements Opcodes {

    private ZkmAsm() {
    }

    public static ClassNode clazz(String name, String superName) {
        ClassNode cn = new ClassNode(ASM9);
        cn.version = V17;
        cn.access = ACC_PUBLIC | ACC_FINAL | ACC_SUPER;
        cn.name = name;
        cn.superName = superName == null ? "java/lang/Object" : superName;
        return cn;
    }

    public static MethodNode method(int access, String name, String desc) {
        return new MethodNode(ASM9, access, name, desc, null, null);
    }

    /** Private constructor that only calls Object.&lt;init&gt;. */
    public static MethodNode privateCtor(ClassNode cn) {
        MethodNode ctor = method(ACC_PRIVATE, "<init>", "()V");
        ctor.instructions.add(new VarInsnNode(ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(INVOKESPECIAL, cn.superName, "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(RETURN));
        ctor.maxLocals = 1;
        ctor.maxStack = 1;
        return ctor;
    }

    public static void pushInt(InsnList out, int value) {
        if (value >= -1 && value <= 5) {
            out.add(new InsnNode(ICONST_0 + value));
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            out.add(new IntInsnNode(BIPUSH, value));
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            out.add(new IntInsnNode(SIPUSH, value));
        } else {
            out.add(new LdcInsnNode(value));
        }
    }

    public static void pushLong(InsnList out, long value) {
        if (value == 0L) out.add(new InsnNode(LCONST_0));
        else if (value == 1L) out.add(new InsnNode(LCONST_1));
        else out.add(new LdcInsnNode(value));
    }

    public static void pushString(InsnList out, String value) {
        out.add(new LdcInsnNode(value));
    }

    /** A deterministic 64-entry permutation of 0..63. */
    public static int[] permutation(long seed) {
        int[] perm = new int[64];
        for (int i = 0; i < 64; i++) perm[i] = i;
        Random rnd = new Random(seed);
        for (int i = 63; i > 0; i--) {
            int j = rnd.nextInt(i + 1);
            int tmp = perm[i];
            perm[i] = perm[j];
            perm[j] = tmp;
        }
        return perm;
    }

    /**
     * Nonzero 8-byte IV: first eight bytes of SHA-256(big-endian long key), with every zero
     * byte replaced by 0x5A. This is the exact shape ZkmDesConstantEvaluator cannot model.
     */
    public static byte[] derivedIv(long key) {
        byte[] hash;
        try {
            hash = MessageDigest.getInstance("SHA-256").digest(
                    ByteBuffer.allocate(8).putLong(key).array());
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        byte[] iv = Arrays.copyOf(hash, 8);
        for (int i = 0; i < iv.length; i++) {
            if (iv[i] == 0) iv[i] = 0x5A;
        }
        return iv;
    }

    /** Serialize with frames, without ever resolving the emitted classes through reflection. */
    public static byte[] serialize(ClassNode cn) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS) {
            @Override
            protected String getCommonSuperClass(String type1, String type2) {
                if (type1.equals(type2)) return type1;
                // Emitted classes only extend Object or JDK types; never go looking for a
                // generated class on the tool's own classpath.
                return "java/lang/Object";
            }
        };
        cn.accept(writer);
        return writer.toByteArray();
    }

    /** Convenience: append an instruction and return it (useful as a jump target). */
    public static AbstractInsnNode add(InsnList out, AbstractInsnNode node) {
        out.add(node);
        return node;
    }
}
