package com.aegisj.zkm;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import static com.aegisj.zkm.ZkmAsm.*;

/**
 * Emits the long-key state graph the ZkmLongKeyEvaluator fully models: concrete state class,
 * graph bootstrap, the exact a0/a1/b0/c0/d0/d1/d2/b method vocabulary, 64-entry int[]
 * permutations, and a key factory site with the (JJObject) factory and null owner seed.
 */
public final class LongKeyEmitter implements Opcodes {

    public static final String IFACE = "x/y/LongKeyState";
    public static final String STATE = "x/y/c";
    public static final String GRAPH = "x/y/d";
    public static final String FACTORY = "zkm/fx/LongKeyFactoryFixture";
    private static final String FACTORY_DESC =
            "(JJLjava/lang/Object;)L" + IFACE + ";";
    private static final long[] SEEDS = {
            0x1122334455667788L, 0x8877665544332211L, 0x0F1E2D3C4B5A6978L,
            0x13579BDF02468ACEL, 0x5DEECE66DL, 0xC0FFEE123456789L,
            0xABCDEF0123456789L, 0xFEDCBA9876543210L
    };

    private LongKeyEmitter() {
    }

    public static ClassNode[] emit(long seed) {
        int[] population = permutation(seed ^ 0x4C4F4E47L);
        int[] graphPerm = permutation(seed ^ 0x4752415048L);
        int[] postPerm = permutation(seed ^ 0x504F53544CL);
        int[] targetPerm = permutation(seed ^ 0x544152474554L);
        return new ClassNode[]{
                iface(), state(population, postPerm), graph(graphPerm, targetPerm), factory()
        };
    }

    // ------------------------------------------------------------------
    // x/y/LongKeyState
    // ------------------------------------------------------------------
    private static ClassNode iface() {
        ClassNode cn = ZkmAsm.clazz(IFACE, null);
        cn.access = ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT;
        MethodNode a = ZkmAsm.method(ACC_PUBLIC | ACC_ABSTRACT, "a", "(J)J");
        MethodNode chain = ZkmAsm.method(ACC_PUBLIC | ACC_ABSTRACT, "a",
                "(L" + IFACE + ";)V");
        MethodNode b = ZkmAsm.method(ACC_PUBLIC | ACC_ABSTRACT, "b", "(J)V");
        cn.methods.add(a);
        cn.methods.add(chain);
        cn.methods.add(b);
        return cn;
    }

    // ------------------------------------------------------------------
    // x/y/c  (state class)
    // ------------------------------------------------------------------
    private static ClassNode state(int[] population, int[] postPerm) {
        ClassNode cn = ZkmAsm.clazz(STATE, "java/lang/Object");
        cn.interfaces.add(IFACE);
        cn.fields.add(new FieldNode(ACC_PUBLIC | ACC_STATIC, "e", "[I", null, null));
        cn.fields.add(new FieldNode(ACC_PRIVATE, "value", "J", null, null));
        cn.methods.add(ctor());
        cn.methods.add(stateFactory());
        cn.methods.add(resolve());
        cn.methods.add(populateA0(population));
        cn.methods.add(populateA1());
        cn.methods.add(postGraphPermutation(postPerm));
        cn.methods.add(transformLong());
        cn.methods.add(chain());
        cn.methods.add(delta());
        return cn;
    }

    private static MethodNode ctor() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC, "<init>", "(J)V");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new VarInsnNode(LLOAD, 1));
        out.add(new FieldInsnNode(PUTFIELD, STATE, "value", "J"));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 3;
        mn.maxStack = 3;
        return mn;
    }

    /**
     * The exact factory descriptor the long-key pass looks for. A non-null owner is poison:
     * it throws instead of returning a usable state, and the caller/CodeSource is inspected.
     */
    private static MethodNode stateFactory() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "a", FACTORY_DESC);
        InsnList out = mn.instructions;
        // null-caller poison guard (owner is slot 4: two longs occupy 0..3)
        out.add(new VarInsnNode(ALOAD, 4));
        org.objectweb.asm.tree.LabelNode ok = new org.objectweb.asm.tree.LabelNode();
        org.objectweb.asm.tree.LabelNode ok2 = new org.objectweb.asm.tree.LabelNode();
        org.objectweb.asm.tree.LabelNode ok3 = new org.objectweb.asm.tree.LabelNode();
        out.add(new org.objectweb.asm.tree.JumpInsnNode(IFNULL, ok));
        out.add(new TypeInsnNode(NEW, "java/lang/AssertionError"));
        out.add(new InsnNode(DUP));
        ZkmAsm.pushString(out, "zkm null-caller guard");
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/AssertionError", "<init>",
                "(Ljava/lang/Object;)V", false));
        out.add(new InsnNode(ATHROW));
        out.add(ok);
        // Stack + CodeSource checks (real calls, not markers).
        out.add(new TypeInsnNode(NEW, "java/lang/Exception"));
        out.add(new InsnNode(DUP));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Exception", "<init>", "()V", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Throwable", "getStackTrace",
                "()[Ljava/lang/StackTraceElement;", false));
        out.add(new InsnNode(ARRAYLENGTH));
        ZkmAsm.pushInt(out, 1);
        out.add(new org.objectweb.asm.tree.JumpInsnNode(IF_ICMPGE, ok2));
        out.add(new InsnNode(ACONST_NULL));
        out.add(new InsnNode(ARETURN));
        out.add(ok2);
        out.add(new LdcInsnNode(org.objectweb.asm.Type.getObjectType(FACTORY)));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Class", "getProtectionDomain",
                "()Ljava/security/ProtectionDomain;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/security/ProtectionDomain",
                "getCodeSource", "()Ljava/security/CodeSource;", false));
        out.add(new org.objectweb.asm.tree.JumpInsnNode(IFNONNULL, ok3));
        out.add(new InsnNode(ACONST_NULL));
        out.add(new InsnNode(ARETURN));
        out.add(ok3);
        returnNewState(out, 0L);
        mn.maxLocals = 5;
        mn.maxStack = 6;
        return mn;
    }

    private static void returnNewState(InsnList out, long seed) {
        out.add(new TypeInsnNode(NEW, STATE));
        out.add(new InsnNode(DUP));
        ZkmAsm.pushLong(out, seed);
        out.add(new MethodInsnNode(INVOKESPECIAL, STATE, "<init>", "(J)V", false));
        out.add(new InsnNode(ARETURN));
    }

    /** STATE.c(J)LIFACE; — the evaluator's state-resolve call. */
    private static MethodNode resolve() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "c",
                "(J)L" + IFACE + ";");
        InsnList out = mn.instructions;
        out.add(new TypeInsnNode(NEW, STATE));
        out.add(new InsnNode(DUP));
        out.add(new VarInsnNode(LLOAD, 0));
        out.add(new MethodInsnNode(INVOKESPECIAL, STATE, "<init>", "(J)V", false));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 3;
        mn.maxStack = 4;
        return mn;
    }

    /** a0: 64-entry permutation + eight concrete state constructions. */
    private static MethodNode populateA0(int[] perm) {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "a0", "()V");
        InsnList out = mn.instructions;
        emitArrayInit(out, perm, true);
        for (long seed : SEEDS) {
            out.add(new TypeInsnNode(NEW, STATE));
            out.add(new InsnNode(DUP));
            ZkmAsm.pushLong(out, seed);
            out.add(new MethodInsnNode(INVOKESPECIAL, STATE, "<init>", "(J)V", false));
            out.add(new InsnNode(POP));
        }
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 1;
        mn.maxStack = 5;
        return mn;
    }

    /** a1: clone the permutation and construct eight more states. */
    private static MethodNode populateA1() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "a1", "()V");
        InsnList out = mn.instructions;
        out.add(new FieldInsnNode(GETSTATIC, STATE, "e", "[I"));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "[I", "clone", "()Ljava/lang/Object;", false));
        out.add(new TypeInsnNode(CHECKCAST, "[I"));
        out.add(new FieldInsnNode(PUTSTATIC, STATE, "e", "[I"));
        for (int i = 0; i < SEEDS.length; i++) {
            out.add(new TypeInsnNode(NEW, STATE));
            out.add(new InsnNode(DUP));
            ZkmAsm.pushLong(out, SEEDS[i] ^ 0x5A5A5A5A5A5A5A5AL);
            out.add(new MethodInsnNode(INVOKESPECIAL, STATE, "<init>", "(J)V", false));
            out.add(new InsnNode(POP));
        }
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 1;
        mn.maxStack = 4;
        return mn;
    }

    /** b(GRAPH)V: a second 64-entry global permutation, read by readMethodIntArray(). */
    private static MethodNode postGraphPermutation(int[] perm) {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "b", "(L" + GRAPH + ";)V");
        InsnList out = mn.instructions;
        emitArrayInit(out, perm, true);
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 1;
        mn.maxStack = 5;
        return mn;
    }

    private static MethodNode transformLong() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC, "a", "(J)J");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new FieldInsnNode(GETFIELD, STATE, "value", "J"));
        out.add(new VarInsnNode(LLOAD, 1));
        out.add(new InsnNode(LXOR));
        out.add(new InsnNode(LRETURN));
        mn.maxLocals = 3;
        mn.maxStack = 5;
        return mn;
    }

    private static MethodNode chain() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC, "a", "(L" + IFACE + ";)V");
        mn.instructions.add(new InsnNode(RETURN));
        mn.maxLocals = 2;
        mn.maxStack = 1;
        return mn;
    }

    private static MethodNode delta() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC, "b", "(J)V");
        mn.instructions.add(new InsnNode(RETURN));
        mn.maxLocals = 3;
        mn.maxStack = 1;
        return mn;
    }

    // ------------------------------------------------------------------
    // x/y/d  (graph bootstrap)
    // ------------------------------------------------------------------
    private static ClassNode graph(int[] graphPerm, int[] targetPerm) {
        ClassNode cn = ZkmAsm.clazz(GRAPH, "java/lang/Object");
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "perm", "[I", null, null));
        cn.methods.add(graphCtor(graphPerm));
        cn.methods.add(graphMap());
        cn.methods.add(modifyPermutation(targetPerm));
        cn.methods.add(actions("d0", 0));
        cn.methods.add(actions("d1", 1));
        cn.methods.add(actions("d2", 2));
        return cn;
    }

    private static MethodNode graphCtor(int[] perm) {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC, "<init>", "()V");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        emitArrayInit(out, perm, true);
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 1;
        mn.maxStack = 5;
        return mn;
    }

    /** b0: ConcurrentHashMap puts of two resolved states each. */
    private static MethodNode graphMap() {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "b0", "()V");
        InsnList out = mn.instructions;
        out.add(new TypeInsnNode(NEW, "java/util/concurrent/ConcurrentHashMap"));
        out.add(new InsnNode(DUP));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/util/concurrent/ConcurrentHashMap",
                "<init>", "()V", false));
        out.add(new VarInsnNode(ASTORE, 0));
        for (int i = 0; i < SEEDS.length; i += 2) {
            ZkmAsm.pushLong(out, SEEDS[i]);
            out.add(new MethodInsnNode(INVOKESTATIC, STATE, "c",
                    "(J)L" + IFACE + ";", false));
            out.add(new VarInsnNode(ASTORE, 1));
            ZkmAsm.pushLong(out, SEEDS[i + 1]);
            out.add(new MethodInsnNode(INVOKESTATIC, STATE, "c",
                    "(J)L" + IFACE + ";", false));
            out.add(new VarInsnNode(ASTORE, 2));
            out.add(new VarInsnNode(ALOAD, 0));
            out.add(new VarInsnNode(ALOAD, 1));
            out.add(new VarInsnNode(ALOAD, 2));
            out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/util/concurrent/ConcurrentHashMap",
                    "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false));
            out.add(new InsnNode(POP));
        }
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 3;
        mn.maxStack = 5;
        return mn;
    }

    /** c0: resolve a state, then write a full 64-entry permutation into its array. */
    private static MethodNode modifyPermutation(int[] perm) {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "c0", "()V");
        InsnList out = mn.instructions;
        ZkmAsm.pushLong(out, SEEDS[0]);
        out.add(new MethodInsnNode(INVOKESTATIC, STATE, "c", "(J)L" + IFACE + ";", false));
        out.add(new VarInsnNode(ASTORE, 0));
        out.add(new FieldInsnNode(GETSTATIC, STATE, "e", "[I"));
        for (int i = 0; i < 64; i++) {
            out.add(new InsnNode(DUP));
            ZkmAsm.pushInt(out, i);
            ZkmAsm.pushInt(out, perm[i]);
            out.add(new InsnNode(IASTORE));
        }
        out.add(new InsnNode(POP));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 1;
        mn.maxStack = 6;
        return mn;
    }

    /** d0/d1/d2: state chains and deltas. */
    private static MethodNode actions(String name, int variant) {
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, name, "()V");
        InsnList out = mn.instructions;
        for (int i = 0; i < 2; i++) {
            ZkmAsm.pushLong(out, SEEDS[(variant * 2 + i) % SEEDS.length]);
            out.add(new MethodInsnNode(INVOKESTATIC, STATE, "c", "(J)L" + IFACE + ";", false));
            out.add(new VarInsnNode(ASTORE, 0));
            ZkmAsm.pushLong(out, SEEDS[(variant * 2 + i + 1) % SEEDS.length]);
            out.add(new MethodInsnNode(INVOKESTATIC, STATE, "c", "(J)L" + IFACE + ";", false));
            out.add(new VarInsnNode(ASTORE, 1));
            out.add(new VarInsnNode(ALOAD, 0));
            out.add(new VarInsnNode(ALOAD, 1));
            out.add(new MethodInsnNode(INVOKEINTERFACE, IFACE, "a", "(L" + IFACE + ";)V", true));
        }
        ZkmAsm.pushLong(out, SEEDS[variant % SEEDS.length]);
        out.add(new MethodInsnNode(INVOKESTATIC, STATE, "c", "(J)L" + IFACE + ";", false));
        out.add(new VarInsnNode(ASTORE, 0));
        out.add(new VarInsnNode(ALOAD, 0));
        ZkmAsm.pushLong(out, 0x1234567887654321L + variant);
        out.add(new MethodInsnNode(INVOKEINTERFACE, IFACE, "b", "(J)V", true));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 2;
        mn.maxStack = 4;
        return mn;
    }

    // ------------------------------------------------------------------
    // reachable key site
    // ------------------------------------------------------------------
    private static ClassNode factory() {
        ClassNode cn = ZkmAsm.clazz(FACTORY, "java/lang/Object");
        cn.methods.add(ZkmAsm.privateCtor(cn));
        MethodNode mn = ZkmAsm.method(ACC_PUBLIC | ACC_STATIC, "bootstrap", "()J");
        InsnList out = mn.instructions;
        ZkmAsm.pushLong(out, SEEDS[0]);
        ZkmAsm.pushLong(out, SEEDS[1]);
        out.add(new InsnNode(ACONST_NULL));
        out.add(new MethodInsnNode(INVOKESTATIC, STATE, "a", FACTORY_DESC, false));
        ZkmAsm.pushLong(out, 0x0A0B0C0D0E0F1011L);
        out.add(new MethodInsnNode(INVOKEINTERFACE, IFACE, "a", "(J)J", true));
        out.add(new InsnNode(LRETURN));
        mn.maxLocals = 0;
        mn.maxStack = 6;
        cn.methods.add(mn);
        return cn;
    }

    private static void emitArrayInit(InsnList out, int[] values, boolean publish) {
        ZkmAsm.pushInt(out, 64);
        out.add(new IntInsnNode(NEWARRAY, T_INT));
        out.add(new VarInsnNode(ASTORE, 9));
        for (int i = 0; i < 64; i++) {
            out.add(new VarInsnNode(ALOAD, 9));
            ZkmAsm.pushInt(out, i);
            ZkmAsm.pushInt(out, values[i]);
            out.add(new InsnNode(IASTORE));
        }
        if (publish) {
            out.add(new VarInsnNode(ALOAD, 9));
            out.add(new FieldInsnNode(PUTSTATIC, STATE, "e", "[I"));
        }
    }
}
