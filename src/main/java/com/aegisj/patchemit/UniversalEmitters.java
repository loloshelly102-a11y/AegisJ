package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LabelNode;

import java.util.List;

import static com.aegisj.patchemit.EmitSupport.*;

/** Shapes that defeat the "universal supporting passes" that all vendor pipelines reuse. */
public final class UniversalEmitters implements PatchEmitter {

    private static final List<String> IDS = List.of(
            "U-ISF", "U-NP", "U-SP", "U-LV", "U-SB", "U-JUMP", "U-ARR");

    @Override
    public List<String> ids() {
        return IDS;
    }

    @Override
    public void emit(String id, PassContext ctx) {
        switch (id) {
            case "U-ISF" -> emitWriteTwice(ctx);
            case "U-NP" -> emitRuntimeNumberPool(ctx);
            case "U-SP" -> emitRuntimeStringPool(ctx);
            case "U-LV" -> emitReusedLocal(ctx);
            case "U-SB" -> emitNonLdcStringBuilder(ctx);
            case "U-JUMP" -> emitMutableCondition(ctx);
            case "U-ARR" -> emitIndirectArray(ctx);
            default -> throw new IllegalArgumentException("Unknown universal patch: " + id);
        }
    }

    /** A target field with exactly two constant PUTSTATIC writes is never inlined. */
    private static void emitWriteTwice(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/TwiceWrittenField");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "KEY", "I", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                insn(ICONST_5), field(PUTSTATIC, cn.name, "KEY", "I"),
                pushInt(42), field(PUTSTATIC, cn.name, "KEY", "I"),
                insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "key", "()I", list(
                field(GETSTATIC, cn.name, "KEY", "I"), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** A number pool where one slot comes from a method call: the whole pool is rejected. */
    private static void emitRuntimeNumberPool(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/RuntimeNumberPool");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POOL", "[I", null);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "runtimeSlot", "()I", list(
                insn(ICONST_1), insn(IRETURN)));
        InsnList clinit = list(pushInt(4), intInsn(NEWARRAY, T_INT), var(ASTORE, 0));
        int[] values = {11, 0, 33, 44};
        for (int i = 0; i < values.length; i++) {
            clinit.add(var(ALOAD, 0));
            clinit.add(pushInt(i));
            if (i == 1) {
                clinit.add(invoke(INVOKESTATIC, cn.name, "runtimeSlot", "()I"));
            } else {
                clinit.add(pushInt(values[i]));
            }
            clinit.add(insn(IASTORE));
        }
        clinit.add(var(ALOAD, 0));
        clinit.add(field(PUTSTATIC, cn.name, "POOL", "[I"));
        clinit.add(insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);
        addTo(ctx, cn);
    }

    /** A String pool where one slot is built at runtime: the whole pool is rejected. */
    private static void emitRuntimeStringPool(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/RuntimeStringPool");
        addConstructor(cn);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POOL", "[Ljava/lang/String;", null);
        InsnList clinit = list(pushInt(3), type(ANEWARRAY, "java/lang/String"), var(ASTORE, 0));
        for (int i = 0; i < 3; i++) {
            clinit.add(var(ALOAD, 0));
            clinit.add(pushInt(i));
            if (i == 1) {
                clinit.add(type(NEW, "java/lang/String"));
                clinit.add(insn(DUP));
                clinit.add(ldc("built"));
                clinit.add(invoke(INVOKESPECIAL, "java/lang/String", "<init>", "(Ljava/lang/String;)V"));
            } else {
                clinit.add(ldc("const-" + i));
            }
            clinit.add(insn(AASTORE));
        }
        clinit.add(var(ALOAD, 0));
        clinit.add(field(PUTSTATIC, cn.name, "POOL", "[Ljava/lang/String;"));
        clinit.add(insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);
        addTo(ctx, cn);
    }

    /** A local loaded three times: no longer a single-use constant. */
    private static void emitReusedLocal(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/ReusedLocal");
        addConstructor(cn);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "scramble", "(I)I", list(
                var(ILOAD, 0), var(ISTORE, 1),
                var(ILOAD, 1), pushInt(7), insn(IXOR), var(ISTORE, 1),
                var(ILOAD, 1), pushInt(13), insn(IADD), var(ISTORE, 1),
                var(ILOAD, 1), var(ILOAD, 1), insn(IADD), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** StringBuilder with one append whose argument is a method call, not an LDC. */
    private static void emitNonLdcStringBuilder(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/NonLdcStringBuilder");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "dynamic", "()Ljava/lang/String;", list(
                ldc("dynamic"), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "build", "()Ljava/lang/String;", list(
                type(NEW, "java/lang/StringBuilder"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V"), var(ASTORE, 0),
                var(ALOAD, 0), ldc("literal-"),
                invoke(INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;"),
                insn(POP),
                var(ALOAD, 0), invoke(INVOKESTATIC, cn.name, "dynamic", "()Ljava/lang/String;"),
                invoke(INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;"),
                insn(POP),
                var(ALOAD, 0),
                invoke(INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;"),
                insn(ARETURN)));
        addTo(ctx, cn);
    }

    /** A branch condition derived from mutable static state, never frame-predictable. */
    private static void emitMutableCondition(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/MutableCondition");
        addConstructor(cn);
        addField(cn, ACC_PUBLIC | ACC_STATIC, "STATE", "I", 0);
        LabelNode other = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "choose", "()I", list(
                field(GETSTATIC, cn.name, "STATE", "I"), jump(IFEQ, other),
                insn(ICONST_1), insn(IRETURN),
                other, insn(ICONST_0), insn(IRETURN)));
        addTo(ctx, cn);
    }

    /** ARRAYLENGTH where the array is produced by a call, not by NEWARRAY. */
    private static void emitIndirectArray(PassContext ctx) {
        ClassNode cn = newClass(ROOT + "universal/IndirectArrayLength");
        addConstructor(cn);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "allocate", "()[B", list(
                pushInt(8), intInsn(NEWARRAY, T_BYTE), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "length", "()I", list(
                invoke(INVOKESTATIC, cn.name, "allocate", "()[B"),
                insn(ARRAYLENGTH), insn(IRETURN)));
        addTo(ctx, cn);
    }
}
