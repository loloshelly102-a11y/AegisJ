package com.aegisj.zkm;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import static com.aegisj.zkm.ZkmAsm.*;

/**
 * E4: a genuinely installed MutableCallSite whose target is morphed through a SwitchPoint.
 * The call site is created, guarded, invalidated, retargeted and synchronised at runtime;
 * this is not a dead marker in an unreachable block.
 */
public final class E4Emitter implements Opcodes {

    public static final String OWNER = "zkm/fx/E4CallSiteFixture";
    private static final String INT_INT = "(I)I";

    private E4Emitter() {
    }

    public static ClassNode emit() {
        ClassNode cn = clazz(OWNER, "java/lang/Object");
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "SITE",
                "Ljava/lang/invoke/MutableCallSite;", null, null));
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC, "SP",
                "Ljava/lang/invoke/SwitchPoint;", null, null));
        cn.methods.add(privateCtor(cn));
        cn.methods.add(target("targetA", 1));
        cn.methods.add(target("targetB", 2));
        cn.methods.add(install());
        cn.methods.add(morph());
        cn.methods.add(probe());
        return cn;
    }

    private static MethodNode target(String name, int delta) {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, name, INT_INT);
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ILOAD, 0));
        pushInt(out, delta);
        out.add(new InsnNode(IADD));
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 1;
        mn.maxStack = 2;
        return mn;
    }

    private static void typeOfIntInt(InsnList out) {
        // MethodType.methodType(int.class, int.class) — return Class first, then param array.
        out.add(new FieldInsnNode(GETSTATIC, "java/lang/Integer", "TYPE", "Ljava/lang/Class;"));
        pushInt(out, 1);
        out.add(new TypeInsnNode(ANEWARRAY, "java/lang/Class"));
        out.add(new InsnNode(DUP));
        pushInt(out, 0);
        out.add(new FieldInsnNode(GETSTATIC, "java/lang/Integer", "TYPE", "Ljava/lang/Class;"));
        out.add(new InsnNode(AASTORE));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/invoke/MethodType",
                "methodType", "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/invoke/MethodType;",
                false));
    }

    private static void findStaticTarget(InsnList out, String name, int slot) {
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false));
        out.add(new VarInsnNode(ASTORE, slot));
        out.add(new VarInsnNode(ALOAD, slot));
        out.add(new LdcInsnNode(Type.getObjectType(OWNER)));
        pushString(out, name);
        typeOfIntInt(out);
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "findStatic", "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/MethodHandle;", false));
    }

    /** Creates SwitchPoint + MutableCallSite and installs the guarded target. */
    private static MethodNode install() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "install", "()V");
        InsnList out = mn.instructions;
        findStaticTarget(out, "targetA", 0);
        out.add(new VarInsnNode(ASTORE, 1));
        findStaticTarget(out, "targetB", 0);
        out.add(new VarInsnNode(ASTORE, 2));

        out.add(new TypeInsnNode(NEW, "java/lang/invoke/SwitchPoint"));
        out.add(new InsnNode(DUP));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/invoke/SwitchPoint", "<init>",
                "()V", false));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "SP", "Ljava/lang/invoke/SwitchPoint;"));

        out.add(new FieldInsnNode(GETSTATIC, OWNER, "SP", "Ljava/lang/invoke/SwitchPoint;"));
        out.add(new VarInsnNode(ALOAD, 1));
        out.add(new VarInsnNode(ALOAD, 2));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/SwitchPoint", "guardWithTest",
                "(Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodHandle;)"
                        + "Ljava/lang/invoke/MethodHandle;", false));
        out.add(new VarInsnNode(ASTORE, 3));

        out.add(new TypeInsnNode(NEW, "java/lang/invoke/MutableCallSite"));
        out.add(new InsnNode(DUP));
        typeOfIntInt(out);
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/invoke/MutableCallSite", "<init>",
                "(Ljava/lang/invoke/MethodType;)V", false));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "SITE",
                "Ljava/lang/invoke/MutableCallSite;"));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "SITE",
                "Ljava/lang/invoke/MutableCallSite;"));
        out.add(new VarInsnNode(ALOAD, 3));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MutableCallSite",
                "setTarget", "(Ljava/lang/invoke/MethodHandle;)V", false));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 4;
        mn.maxStack = 7;
        return mn;
    }

    /** Invalidate the switch point, replace the target and publish it with syncAll. */
    private static MethodNode morph() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "morph", "()V");
        InsnList out = mn.instructions;
        pushInt(out, 1);
        out.add(new TypeInsnNode(ANEWARRAY, "java/lang/invoke/SwitchPoint"));
        out.add(new InsnNode(DUP));
        pushInt(out, 0);
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "SP", "Ljava/lang/invoke/SwitchPoint;"));
        out.add(new InsnNode(AASTORE));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/invoke/SwitchPoint", "invalidateAll",
                "([Ljava/lang/invoke/SwitchPoint;)V", false));

        findStaticTarget(out, "targetB", 0);
        out.add(new VarInsnNode(ASTORE, 1));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "SITE",
                "Ljava/lang/invoke/MutableCallSite;"));
        out.add(new VarInsnNode(ALOAD, 1));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MutableCallSite",
                "setTarget", "(Ljava/lang/invoke/MethodHandle;)V", false));

        pushInt(out, 1);
        out.add(new TypeInsnNode(ANEWARRAY, "java/lang/invoke/MutableCallSite"));
        out.add(new InsnNode(DUP));
        pushInt(out, 0);
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "SITE",
                "Ljava/lang/invoke/MutableCallSite;"));
        out.add(new InsnNode(AASTORE));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/invoke/MutableCallSite", "syncAll",
                "([Ljava/lang/invoke/MutableCallSite;)V", false));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 2;
        mn.maxStack = 6;
        return mn;
    }

    /** Install, morph, then call through the live call site (invokeExact). */
    private static MethodNode probe() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "probe", "()I");
        InsnList out = mn.instructions;
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "install", "()V", false));
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "morph", "()V", false));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "SITE",
                "Ljava/lang/invoke/MutableCallSite;"));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MutableCallSite",
                "getTarget", "()Ljava/lang/invoke/MethodHandle;", false));
        pushInt(out, 7);
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MethodHandle",
                "invokeExact", INT_INT, false));
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 0;
        mn.maxStack = 5;
        return mn;
    }
}

