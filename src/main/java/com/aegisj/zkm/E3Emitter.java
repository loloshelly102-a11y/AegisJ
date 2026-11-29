package com.aegisj.zkm;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import static com.aegisj.zkm.ZkmAsm.*;

/** E3: generated helper calls routed through INVOKEDYNAMIC with a custom bootstrap. */
public final class E3Emitter implements Opcodes {

    public static final String OWNER = "zkm/fx/E3IndyFixture";
    private static final String BSM_DESC = "(Ljava/lang/invoke/MethodHandles$Lookup;"
            + "Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/Object;)"
            + "Ljava/lang/invoke/CallSite;";

    private E3Emitter() {
    }

    public static ClassNode emit() {
        ClassNode cn = clazz(OWNER, "java/lang/Object");
        cn.methods.add(privateCtor(cn));
        cn.methods.add(helper());
        cn.methods.add(bootstrap());
        cn.methods.add(probe());
        return cn;
    }

    private static MethodNode helper() {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "helper", "(I)I");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ILOAD, 0));
        pushInt(out, 1);
        out.add(new InsnNode(IADD));
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 1;
        mn.maxStack = 2;
        return mn;
    }

    /** Custom BSM: decode "owner::name" from static arg 0 and build a ConstantCallSite. */
    private static MethodNode bootstrap() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "bsm", BSM_DESC);
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ALOAD, 3));
        out.add(new TypeInsnNode(CHECKCAST, "java/lang/String"));
        pushString(out, "::");
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "indexOf",
                "(Ljava/lang/String;)I", false));
        out.add(new VarInsnNode(ISTORE, 4));
        out.add(new VarInsnNode(ALOAD, 3));
        out.add(new TypeInsnNode(CHECKCAST, "java/lang/String"));
        pushInt(out, 0);
        out.add(new VarInsnNode(ILOAD, 4));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "substring",
                "(II)Ljava/lang/String;", false));
        out.add(new VarInsnNode(ASTORE, 5));
        out.add(new VarInsnNode(ALOAD, 3));
        out.add(new TypeInsnNode(CHECKCAST, "java/lang/String"));
        out.add(new VarInsnNode(ILOAD, 4));
        pushInt(out, 2);
        out.add(new InsnNode(IADD));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "substring",
                "(I)Ljava/lang/String;", false));
        out.add(new VarInsnNode(ASTORE, 6));
        out.add(new VarInsnNode(ALOAD, 5));
        pushInt(out, '/');
        pushInt(out, '.');
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "replace",
                "(CC)Ljava/lang/String;", false));
        pushInt(out, 1);
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "lookupClass", "()Ljava/lang/Class;", false));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Class", "getClassLoader",
                "()Ljava/lang/ClassLoader;", false));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Class", "forName",
                "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;", false));
        out.add(new VarInsnNode(ASTORE, 7));
        out.add(new TypeInsnNode(NEW, "java/lang/invoke/ConstantCallSite"));
        out.add(new InsnNode(DUP));
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new VarInsnNode(ALOAD, 7));
        out.add(new VarInsnNode(ALOAD, 6));
        out.add(new VarInsnNode(ALOAD, 2));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "findStatic", "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/MethodHandle;", false));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite",
                "<init>", "(Ljava/lang/invoke/MethodHandle;)V", false));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 8;
        mn.maxStack = 8;
        return mn;
    }

    /** A genuine indy call site replacing the direct helper call. */
    private static MethodNode probe() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "probe", "()I");
        InsnList out = mn.instructions;
        pushInt(out, 41);
        org.objectweb.asm.Handle bsm = new org.objectweb.asm.Handle(H_INVOKESTATIC,
                OWNER, "bsm", BSM_DESC, false);
        out.add(new InvokeDynamicInsnNode("E3call", "(I)I", bsm,
                OWNER + "::helper"));
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 0;
        mn.maxStack = 4;
        return mn;
    }
}
