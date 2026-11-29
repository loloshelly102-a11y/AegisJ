package com.aegisj.zkm;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import static com.aegisj.zkm.ZkmAsm.*;

/**
 * E5: opaque predicates computed by a nested arithmetic/boolean circuit rather than a single
 * comparison. The circuit below is identically zero for every int input (x^(x&lt;&lt;3))&amp;0
 * OR (x-x), then AND -1, so the branch is never taken while the bytecode contains ten
 * interleaved arithmetic and Boolean operations.
 */
public final class E5Emitter implements Opcodes {

    public static final String OWNER = "zkm/fx/E5CircuitFixture";

    private E5Emitter() {
    }

    public static ClassNode emit() {
        ClassNode cn = clazz(OWNER, "java/lang/Object");
        cn.methods.add(privateCtor(cn));
        cn.methods.add(predicate());
        cn.methods.add(probe());
        return cn;
    }

    private static MethodNode predicate() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "predicate", "(I)Z");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ILOAD, 0));
        out.add(new InsnNode(DUP));
        pushInt(out, 3);
        out.add(new InsnNode(ISHL));
        out.add(new InsnNode(IXOR));
        pushInt(out, 0);
        out.add(new InsnNode(IAND));
        out.add(new VarInsnNode(ILOAD, 0));
        out.add(new VarInsnNode(ILOAD, 0));
        out.add(new InsnNode(ISUB));
        out.add(new InsnNode(IOR));
        pushInt(out, -1);
        out.add(new InsnNode(IAND));
        // Second nested layer: (v & 7) | (v >>> 3) is still exactly zero for v == 0.
        out.add(new InsnNode(DUP));
        pushInt(out, 7);
        out.add(new InsnNode(IAND));
        out.add(new InsnNode(SWAP));
        pushInt(out, 3);
        out.add(new InsnNode(IUSHR));
        out.add(new InsnNode(IOR));
        pushInt(out, -1);
        out.add(new InsnNode(IAND));
        LabelNode dead = new LabelNode();
        out.add(new JumpInsnNode(IFNE, dead));
        pushInt(out, 1);
        out.add(new InsnNode(IRETURN));
        out.add(dead);
        pushInt(out, 0);
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 1;
        mn.maxStack = 5;
        return mn;
    }

    private static MethodNode probe() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "probe", "()Z");
        InsnList out = mn.instructions;
        pushInt(out, 7);
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "predicate", "(I)Z", false));
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 0;
        mn.maxStack = 2;
        return mn;
    }
}
