package com.aegisj.zkm;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import static com.aegisj.zkm.ZkmAsm.*;

/** Reachable bridge: a real call from application code runs every emitted fixture. */
public final class FixtureBootstrapEmitter implements Opcodes {

    public static final String OWNER = "zkm/fx/ZkmFixtureBootstrap";

    private FixtureBootstrapEmitter() {
    }

    public static ClassNode emit() {
        ClassNode cn = clazz(OWNER, "java/lang/Object");
        cn.methods.add(privateCtor(cn));
        cn.methods.add(touch());
        return cn;
    }

    private static MethodNode touch() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "touch", "()V");
        InsnList out = mn.instructions;
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        out.add(start);
        out.add(new MethodInsnNode(INVOKESTATIC, MemberIndyEmitter.OWNER, "probe",
                "()Ljava/lang/Object;", false));
        out.add(new InsnNode(POP));
        out.add(new LdcInsnNode("aegisj-zkm-shape"));
        out.add(new MethodInsnNode(INVOKESTATIC, DesEmitter.OWNER, "resultSink",
                "(Ljava/lang/String;)Ljava/lang/String;", false));
        out.add(new InsnNode(POP));
        pushInt(out, 8);
        out.add(new IntInsnNode(NEWARRAY, T_BYTE));
        out.add(new MethodInsnNode(INVOKESTATIC, DesEmitter.OWNER, "decryptPkcs5",
                "([B)[B", false));
        out.add(new InsnNode(POP));
        out.add(new MethodInsnNode(INVOKESTATIC, LongKeyEmitter.FACTORY, "bootstrap", "()J", false));
        out.add(new InsnNode(POP2));
        out.add(new MethodInsnNode(INVOKESTATIC, E3Emitter.OWNER, "probe", "()I", false));
        out.add(new InsnNode(POP));
        out.add(new MethodInsnNode(INVOKESTATIC, E4Emitter.OWNER, "probe", "()I", false));
        out.add(new InsnNode(POP));
        out.add(new MethodInsnNode(INVOKESTATIC, E5Emitter.OWNER, "probe", "()Z", false));
        out.add(new InsnNode(POP));
        out.add(end);
        out.add(new InsnNode(RETURN));
        out.add(handler);
        out.add(new InsnNode(POP));
        out.add(new InsnNode(RETURN));
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));
        mn.maxLocals = 0;
        mn.maxStack = 4;
        return mn;
    }

    /** Wire a real invokestatic from the application's main method into the emitted fixture. */
    public static boolean wireMain(ClassNode app) {
        MethodNode main = null;
        for (MethodNode mn : app.methods) {
            if ("main".equals(mn.name) && "([Ljava/lang/String;)V".equals(mn.desc)
                    && (mn.access & ACC_STATIC) != 0) {
                main = mn;
                break;
            }
        }
        if (main == null) return false;
        for (org.objectweb.asm.tree.AbstractInsnNode insn : main.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call && OWNER.equals(call.owner)) return true;
        }
        main.instructions.insert(new MethodInsnNode(INVOKESTATIC, OWNER, "touch", "()V", false));
        return true;
    }
}
