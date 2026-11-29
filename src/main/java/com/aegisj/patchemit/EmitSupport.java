package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;

/** Small ASM building blocks shared by every patch emitter. */
public final class EmitSupport implements Opcodes {

    /** Namespace that keeps emitted fixtures out of the application's own packages. */
    public static final String ROOT = "com/aegisj/emitted/";

    private EmitSupport() {
    }

    // --- class / method / field construction -------------------------------

    public static ClassNode newClass(String internalName) {
        ClassNode cn = new ClassNode();
        cn.version = V17;
        cn.access = ACC_PUBLIC | ACC_SUPER;
        cn.name = internalName;
        cn.superName = "java/lang/Object";
        return cn;
    }

    public static void addConstructor(ClassNode cn) {
        addConstructor(cn, "java/lang/Object");
    }

    /** Constructor for a class extending a superclass other than Object. */
    public static void addConstructor(ClassNode cn, String superName) {
        InsnList body = list(
                var(ALOAD, 0),
                invoke(INVOKESPECIAL, superName, "<init>", "()V"),
                insn(RETURN));
        addMethod(cn, ACC_PUBLIC, "<init>", "()V", body);
    }

    public static MethodNode addMethod(ClassNode cn, int access, String name,
                                       String desc, InsnList body) {
        MethodNode method = new MethodNode(access, name, desc, null, null);
        method.instructions.add(body);
        cn.methods.add(method);
        return method;
    }

    public static FieldNode addField(ClassNode cn, int access, String name,
                                     String desc, Object value) {
        FieldNode field = new FieldNode(access, name, desc, null, value);
        cn.fields.add(field);
        return field;
    }

    /** Adds the class to the real workspace; idempotent so the pass can be rerun safely. */
    public static void addTo(PassContext ctx, ClassNode cn) {
        if (ctx.workspace.classes.containsKey(cn.name)) return;
        ctx.workspace.putClass(cn);
        ctx.metrics.increment("patches.emitted.classes");
    }

    public static void resource(PassContext ctx, String path, String contents) {
        ctx.workspace.resources.putIfAbsent(path, contents.getBytes(StandardCharsets.UTF_8));
        ctx.metrics.increment("patches.emitted.resources");
    }

    // --- instruction helpers ------------------------------------------------

    public static InsnList list(AbstractInsnNode... nodes) {
        InsnList list = new InsnList();
        for (AbstractInsnNode node : nodes) list.add(node);
        return list;
    }

    public static InsnNode insn(int opcode) {
        return new InsnNode(opcode);
    }

    public static IincInsnNode iinc(int local, int increment) {
        return new IincInsnNode(local, increment);
    }

    /** ICONST_n for 0..5 and -1, BIPUSH/SIPUSH otherwise. */
    public static AbstractInsnNode iconst(int value) {
        if (value >= 0 && value <= 5) return insn(ICONST_0 + value);
        if (value == -1) return insn(ICONST_M1);
        return pushInt(value);
    }

    public static LdcInsnNode ldc(Object value) {
        return new LdcInsnNode(value);
    }

    public static MethodInsnNode invoke(int opcode, String owner, String name, String desc) {
        return new MethodInsnNode(opcode, owner, name, desc, false);
    }

    public static MethodInsnNode invokeItf(int opcode, String owner, String name, String desc) {
        return new MethodInsnNode(opcode, owner, name, desc, true);
    }

    public static FieldInsnNode field(int opcode, String owner, String name, String desc) {
        return new FieldInsnNode(opcode, owner, name, desc);
    }

    public static VarInsnNode var(int opcode, int index) {
        return new VarInsnNode(opcode, index);
    }

    public static IntInsnNode intInsn(int opcode, int operand) {
        return new IntInsnNode(opcode, operand);
    }

    public static TypeInsnNode type(int opcode, String desc) {
        return new TypeInsnNode(opcode, desc);
    }

    public static JumpInsnNode jump(int opcode, LabelNode target) {
        return new JumpInsnNode(opcode, target);
    }

    public static LabelNode label() {
        return new LabelNode();
    }

    public static TableSwitchInsnNode tableSwitch(int min, int max,
                                                  LabelNode dflt, LabelNode... labels) {
        return new TableSwitchInsnNode(min, max, dflt, labels);
    }

    public static LookupSwitchInsnNode lookupSwitch(LabelNode dflt,
                                                    int[] keys, LabelNode[] labels) {
        return new LookupSwitchInsnNode(dflt, keys, labels);
    }

    /** Convenience: BIPUSH (or SIPUSH when out of byte range). */
    public static IntInsnNode pushInt(int value) {
        return new IntInsnNode(value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE ? BIPUSH : SIPUSH, value);
    }

    /** Builds the body of a simple identity/static-glyph method: load the argument and return it. */
    public static InsnList identity(int loadOpcode, int returnOpcode, int slot) {
        return list(var(loadOpcode, slot), insn(returnOpcode));
    }
}
