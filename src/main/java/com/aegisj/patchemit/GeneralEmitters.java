package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.ParameterNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import java.util.List;

import static com.aegisj.patchemit.EmitSupport.*;

/** Real shapes for the 41 general/peephole/universal passes of plan.md 3.3. */
public final class GeneralEmitters implements PatchEmitter {

    private static final List<String> IDS = List.of(
            "CGF", "CGR", "CPP", "UF", "UN",
            "#4", "#6", "#7", "#9", "#10", "#11", "#12", "#13", "#14", "#15", "#16",
            "#17", "#18", "#19", "#22", "#23", "#24", "#25", "#26", "#27", "#28", "#31",
            "#32", "#33", "#34", "#35", "#36", "#37", "#38", "#39", "#40", "#41");

    @Override
    public List<String> ids() {
        return IDS;
    }

    @Override
    public void emit(String id, PassContext ctx) {
        switch (id) {
            case "CGF" -> composedFlow(ctx);
            case "CGR" -> composedRepair(ctx);
            case "CPP" -> composedPeephole(ctx);
            case "UF" -> universalFlow(ctx);
            case "UN" -> universalNumber(ctx);
            case "#4" -> lineNumbers(ctx);
            case "#6" -> classDebugInfo(ctx);
            case "#7" -> classAnnotation(ctx);
            case "#9" -> localVariableNames(ctx);
            case "#10" -> parameterInfo(ctx);
            case "#11" -> tryCatchRemover(ctx);
            case "#12" -> signature(ctx);
            case "#13" -> knownAttribute(ctx);
            case "#14" -> deadCode(ctx);
            case "#15" -> nopClean(ctx);
            case "#16" -> unusedLabels(ctx);
            case "#17" -> uselessGotos(ctx);
            case "#18" -> uselessPop(ctx);
            case "#19" -> uselessTryCatch(ctx);
            case "#22" -> expandDups(ctx);
            case "#23" -> inlineStaticArray(ctx);
            case "#24" -> inlineLocals(ctx);
            case "#25" -> inlineStaticField(ctx);
            case "#26" -> accessRepair(ctx);
            case "#27" -> annotationFilter(ctx);
            case "#28" -> tryCatchRepair(ctx);
            case "#31" -> stringBuilder(ctx);
            case "#32" -> sourceFileName(ctx);
            case "#33" -> remapper(ctx);
            case "#34" -> recoverSynthetics(ctx);
            case "#35" -> inlinePureFunctions(ctx);
            case "#36" -> redundantJumps(ctx);
            case "#37" -> redundantSwitches(ctx);
            case "#38" -> emptyArrayLength(ctx);
            case "#39" -> inlineConstantValues(ctx);
            case "#40" -> stringPool(ctx);
            case "#41" -> numberPool(ctx);
            default -> throw new IllegalArgumentException("Unknown general patch: " + id);
        }
    }

    private static ClassNode simple(String name, PassContext ctx) {
        ClassNode cn = newClass(ROOT + "general/" + name);
        addConstructor(cn);
        addTo(ctx, cn);
        return cn;
    }

    // --- composed containers ------------------------------------------------

    private static void composedFlow(PassContext ctx) {
        ClassNode cn = simple("CGFComposedFlow", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "STATE", "I", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                insn(ICONST_1), field(PUTSTATIC, cn.name, "STATE", "I"),
                insn(ICONST_2), field(PUTSTATIC, cn.name, "STATE", "I"), insn(RETURN)));
        LabelNode dflt = label();
        LabelNode k1 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "switchOnState", "()I", list(
                field(GETSTATIC, cn.name, "STATE", "I"),
                lookupSwitch(dflt, new int[]{1}, new LabelNode[]{k1}),
                k1, insn(ICONST_1), insn(IRETURN),
                dflt, insn(ICONST_0), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "reflectiveName", "()Ljava/lang/String;", list(
                ldc("decrypt"), insn(ARETURN)));
    }

    private static void composedRepair(PassContext ctx) {
        ClassNode cn = simple("CGRClassAnnotations", ctx);
        AnnotationNode key = new AnnotationNode("Lcom/aegisj/meta/BranchKey;");
        key.values = List.of("value", "hidden-in-visible-annotation");
        cn.visibleAnnotations = List.of(key);
        LabelNode start = label();
        LabelNode handler = label();
        LabelNode end = label();
        MethodNode m = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "guarded", "()V", list(
                start, insn(ICONST_0), var(ISTORE, 0),
                type(NEW, "java/lang/RuntimeException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V"), insn(ATHROW),
                handler, end, var(ASTORE, 1), insn(RETURN)));
        m.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/RuntimeException"));
    }

    private static void composedPeephole(PassContext ctx) {
        ClassNode cn = simple("CPPReexposingGarbage", ctx);
        LabelNode nextA = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "methodA", "()V", list(
                jump(GOTO, nextA), nextA, insn(ICONST_1), insn(POP), insn(RETURN)));
        LabelNode nextB = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "methodB", "()V", list(
                jump(GOTO, nextB), nextB, insn(ICONST_2), insn(POP), insn(RETURN)));
    }

    private static void universalFlow(PassContext ctx) {
        ClassNode cn = simple("UFOrderingExploit", ctx);
        LabelNode equal = label();
        LabelNode done = label();
        LabelNode dflt = label();
        LabelNode k0 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "select", "()I", list(
                ldc("abc"), ldc("abc"), jump(IF_ACMPEQ, equal),
                insn(ICONST_0), jump(GOTO, done),
                equal, insn(ICONST_1),
                done, var(ISTORE, 0),
                var(ILOAD, 0), tableSwitch(0, 0, dflt, k0),
                k0, pushInt(7), insn(IRETURN),
                dflt, insn(ICONST_M1), insn(IRETURN)));
    }

    private static void universalNumber(PassContext ctx) {
        ClassNode cn = simple("UNArrayLength", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "lengthOfAnObjectArray", "()I", list(
                pushInt(3), type(ANEWARRAY, "java/lang/String"), insn(ARRAYLENGTH), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "lengthOfMatrix", "()I", list(
                pushInt(2), pushInt(3),
                new org.objectweb.asm.tree.MultiANewArrayInsnNode("[[I", 2),
                insn(ARRAYLENGTH), insn(IRETURN)));
    }

    // --- individual peephole passes -----------------------------------------

    private static void lineNumbers(PassContext ctx) {
        ClassNode cn = simple("P4LineNumbers", ctx);
        LabelNode start = label();
        LabelNode end = label();
        InsnList body = list(start, new org.objectweb.asm.tree.LineNumberNode(4242, start),
                insn(ICONST_1), end, new LineNumberNode(4243, end), insn(IRETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "magicLine", "()I", body);
        LabelNode mismatch = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "guard", "()Z", list(
                type(NEW, "java/lang/Throwable"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/Throwable", "<init>", "()V"),
                invoke(INVOKEVIRTUAL, "java/lang/Throwable", "getStackTrace",
                        "()[Ljava/lang/StackTraceElement;"),
                insn(ICONST_0), insn(AALOAD),
                invoke(INVOKEVIRTUAL, "java/lang/StackTraceElement", "getLineNumber", "()I"),
                pushInt(4242), jump(IF_ICMPNE, mismatch),
                insn(ICONST_1), insn(IRETURN),
                mismatch, insn(ICONST_0), insn(IRETURN)));
    }

    private static void classDebugInfo(PassContext ctx) {
        ClassNode cn = simple("P6SourceFile", ctx);
        cn.sourceFile = "A/B.java";
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "value", "()I", list(insn(ICONST_1), insn(IRETURN)));
    }

    private static void classAnnotation(PassContext ctx) {
        ClassNode cn = simple("P7VisibleKey", ctx);
        AnnotationNode a = new AnnotationNode("Lcom/aegisj/meta/Secret;");
        a.values = List.of("value", "class-level-key-survives");
        cn.visibleAnnotations = List.of(a);
    }

    private static void localVariableNames(PassContext ctx) {
        ClassNode cn = simple("P9LocalNames", ctx);
        LabelNode start = label();
        LabelNode end = label();
        org.objectweb.asm.tree.MethodNode m = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "keepLabels", "(I)I", list(
                start, var(ILOAD, 0), var(ISTORE, 1), var(ILOAD, 1), end, insn(IRETURN)));
        m.localVariables.add(new LocalVariableNode("guardedLocal", "I", null, start, end, 1));
    }

    private static void parameterInfo(PassContext ctx) {
        ClassNode cn = simple("P10ParameterNames", ctx);
        LabelNode other = label();
        org.objectweb.asm.tree.MethodNode m = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "check", "(I)Z", list(
                var(ILOAD, 0), pushInt(7), jump(IF_ICMPNE, other),
                insn(ICONST_1), insn(IRETURN),
                other, insn(ICONST_0), insn(IRETURN)));
        m.parameters = List.of(new ParameterNode("magic", 0));
    }

    private static void tryCatchRemover(PassContext ctx) {
        ClassNode cn = simple("P11CatchDerivedKey", ctx);
        LabelNode start = label();
        LabelNode end = label();
        LabelNode handler = label();
        LabelNode done = label();
        MethodNode m = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "derive", "()I", list(
                start, insn(ICONST_0), var(ISTORE, 0),
                end, jump(GOTO, done),
                handler, var(ASTORE, 1),
                var(ALOAD, 1), invoke(INVOKEVIRTUAL, "java/lang/Throwable", "hashCode", "()I"),
                var(ISTORE, 0), jump(GOTO, done),
                done, var(ILOAD, 0), insn(IRETURN)));
        m.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Exception"));
    }

    private static void signature(PassContext ctx) {
        ClassNode cn = simple("P12GenericSignature", ctx);
        cn.signature = "<T:Ljava/lang/Object;>Ljava/lang/Object;";
    }

    private static void knownAttribute(PassContext ctx) {
        ClassNode cn = simple("P13KnownAttribute", ctx);
        // RuntimeInvisibleAnnotations is a KNOWN attribute with valid structure, so
        // UnknownAttributeClean ignores it while the payload stays runtime-readable.
        AnnotationNode blob = new AnnotationNode("Lcom/aegisj/meta/SmuggledBlob;");
        blob.values = List.of("payload", "A".repeat(256));
        cn.invisibleAnnotations = List.of(blob);
    }

    private static void deadCode(PassContext ctx) {
        ClassNode cn = simple("P14OpaqueDeadCode", ctx);
        LabelNode opaque = label();
        LabelNode done = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "opaque", "()I", list(
                ldc("interned"), ldc("interned"), jump(IF_ACMPEQ, opaque),
                insn(ICONST_0), jump(GOTO, done),
                opaque, insn(ICONST_1),
                done, insn(IRETURN)));
    }

    private static void nopClean(PassContext ctx) {
        ClassNode cn = simple("P15LoadBearingNops", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "aligned", "()I", list(
                insn(NOP), insn(NOP), insn(ICONST_3), insn(NOP), insn(IRETURN)));
    }

    private static void unusedLabels(PassContext ctx) {
        ClassNode cn = simple("P16JunkLabels", ctx);
        LabelNode junk = label();
        InsnList body = list(insn(ICONST_1), junk,
                new org.objectweb.asm.tree.LineNumberNode(99, junk), insn(IRETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "method", "()I", body);
    }

    private static void uselessGotos(PassContext ctx) {
        ClassNode cn = simple("P17UselessGoto", ctx);
        LabelNode next = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "gotoNext", "()I", list(
                jump(GOTO, next), next, insn(ICONST_2), insn(IRETURN)));
    }

    private static void uselessPop(PassContext ctx) {
        ClassNode cn = simple("P18NonRemovablePop", ctx);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "producer", "()I", list(insn(ICONST_1), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "consume", "()V", list(
                invoke(INVOKESTATIC, cn.name, "producer", "()I"), insn(POP), insn(RETURN)));
    }

    private static void uselessTryCatch(PassContext ctx) {
        ClassNode cn = simple("P19HandlerPrologue", ctx);
        LabelNode start = label();
        LabelNode end = label();
        LabelNode handler = label();
        LabelNode done = label();
        MethodNode m = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "guarded", "()V", list(
                start, type(NEW, "java/lang/RuntimeException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V"), insn(ATHROW),
                end, jump(GOTO, done),
                handler, var(ASTORE, 0), var(ALOAD, 0), type(CHECKCAST, "java/lang/Exception"),
                insn(POP), insn(RETURN),
                done, insn(RETURN)));
        m.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));
    }

    private static void expandDups(PassContext ctx) {
        ClassNode cn = simple("P22DupNonConstant", ctx);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "value", "()I", list(insn(ICONST_4), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dupIt", "()I", list(
                invoke(INVOKESTATIC, cn.name, "value", "()I"), insn(DUP),
                insn(IADD), insn(IRETURN)));
    }

    private static void inlineStaticArray(PassContext ctx) {
        ClassNode cn = simple("P23NonConstantIndex", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "TABLE", "[I", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                pushInt(4), intInsn(NEWARRAY, T_INT), var(ASTORE, 0),
                var(ALOAD, 0), insn(ICONST_0), insn(ICONST_1), insn(IASTORE),
                var(ALOAD, 0), field(PUTSTATIC, cn.name, "TABLE", "[I"), insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "get", "(I)I", list(
                field(GETSTATIC, cn.name, "TABLE", "[I"), var(ILOAD, 0), insn(IALOAD), insn(IRETURN)));
    }

    private static void inlineLocals(PassContext ctx) {
        ClassNode cn = simple("P24NonMonotonicLocals", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "mix", "(I)I", list(
                var(ILOAD, 0), var(ISTORE, 5), insn(NOP),
                var(ILOAD, 5), insn(ICONST_1), insn(IADD), var(ISTORE, 2),
                var(ILOAD, 5), var(ILOAD, 2), insn(IADD), insn(IRETURN)));
    }

    private static void inlineStaticField(PassContext ctx) {
        ClassNode cn = simple("P25WrittenTwice", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "KEY", "I", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                insn(ICONST_5), field(PUTSTATIC, cn.name, "KEY", "I"),
                pushInt(99), field(PUTSTATIC, cn.name, "KEY", "I"), insn(RETURN)));
    }

    private static void accessRepair(PassContext ctx) {
        ClassNode cn = simple("P26FinalFlagMarker", ctx);
        addMethod(cn, ACC_PRIVATE | ACC_FINAL | ACC_STATIC, "lambda$secret$0", "()I", list(
                insn(ICONST_1), insn(IRETURN)));
    }

    private static void annotationFilter(PassContext ctx) {
        ClassNode cn = simple("P27WellFormedAnnotations", ctx);
        cn.visibleAnnotations = List.of(new AnnotationNode("Ljava/lang/Deprecated;"));
        AnnotationNode invisible = new AnnotationNode("Lcom/aegisj/meta/Config;");
        invisible.values = List.of("key", "value-from-annotation");
        cn.invisibleAnnotations = List.of(invisible);
    }

    private static void tryCatchRepair(PassContext ctx) {
        ClassNode cn = simple("P28HandlerBeforeEnd", ctx);
        LabelNode start = label();
        LabelNode handler = label();
        LabelNode end = label();
        LabelNode done = label();
        MethodNode m = addMethod(cn, ACC_PUBLIC | ACC_STATIC, "unusualLayout", "()V", list(
                start, insn(ICONST_0), var(ISTORE, 0),
                type(NEW, "java/lang/RuntimeException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/RuntimeException", "<init>", "()V"), insn(ATHROW),
                handler, end, var(ASTORE, 1), var(ALOAD, 1), insn(POP),
                jump(GOTO, done), done, insn(RETURN)));
        m.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/RuntimeException"));
    }

    private static void stringBuilder(PassContext ctx) {
        ClassNode cn = simple("P31StringBuilder", ctx);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "tail", "()Ljava/lang/String;", list(ldc("tail"), insn(ARETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "build", "()Ljava/lang/String;", list(
                type(NEW, "java/lang/StringBuilder"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V"), var(ASTORE, 0),
                var(ALOAD, 0), ldc("head"),
                invoke(INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;"),
                insn(POP),
                var(ALOAD, 0), invoke(INVOKESTATIC, cn.name, "tail", "()Ljava/lang/String;"),
                invoke(INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;"),
                insn(POP),
                var(ALOAD, 0), invoke(INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;"),
                insn(ARETURN)));
    }

    private static void sourceFileName(PassContext ctx) {
        ClassNode cn = simple("P32HostileSourceFile", ctx);
        cn.sourceFile = "../Escape.java";
    }

    private static void remapper(PassContext ctx) {
        ClassNode cn = simple("P33ReflectionLiterals", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "lookup", "()Ljava/lang/String;", list(
                ldc("decrypt"), insn(ARETURN)));
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "decrypt", "()Ljava/lang/String;", list(
                ldc("plaintext"), insn(ARETURN)));
    }

    private static void recoverSynthetics(PassContext ctx) {
        ClassNode cn = simple("P34LambdaNamedMethod", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "lambda$foo$0", "()Ljava/lang/String;", list(
                ldc("hidden-but-real"), insn(ARETURN)));
    }

    private static void inlinePureFunctions(PassContext ctx) {
        ClassNode cn = simple("P35ImpureThrow", ctx);
        addField(cn, ACC_PUBLIC | ACC_STATIC, "SENTINEL", "I", 0);
        LabelNode skip = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "throwOrNot", "()V", list(
                field(GETSTATIC, cn.name, "SENTINEL", "I"), jump(IFEQ, skip),
                type(NEW, "java/lang/IllegalStateException"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/IllegalStateException", "<init>", "()V"),
                insn(ATHROW),
                skip, insn(RETURN)));
    }

    private static void redundantJumps(PassContext ctx) {
        ClassNode cn = simple("P36IfaceOpaquePredicate", ctx);
        LabelNode equal = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "opaque", "()I", list(
                ldc("abc"), ldc("abc"), jump(IF_ACMPEQ, equal),
                insn(ICONST_0), insn(IRETURN),
                equal, insn(ICONST_1), insn(IRETURN)));
    }

    private static void redundantSwitches(PassContext ctx) {
        ClassNode cn = simple("P37CustomHashSwitch", ctx);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "hash", "(Ljava/lang/String;)I", list(
                var(ALOAD, 0), invoke(INVOKEVIRTUAL, "java/lang/String", "hashCode", "()I"),
                pushInt((int) 2654435761L), insn(IADD), insn(IRETURN)));
        LabelNode dflt = label();
        LabelNode k0 = label();
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dispatch", "(Ljava/lang/String;)I", list(
                var(ALOAD, 0), invoke(INVOKESTATIC, cn.name, "hash", "(Ljava/lang/String;)I"),
                lookupSwitch(dflt, new int[]{1}, new LabelNode[]{k0}),
                k0, insn(ICONST_1), insn(IRETURN),
                dflt, insn(ICONST_0), insn(IRETURN)));
    }

    private static void emptyArrayLength(PassContext ctx) {
        ClassNode cn = simple("P38AnewarrayLength", ctx);
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "length", "()I", list(
                pushInt(4), type(ANEWARRAY, "java/lang/String"), insn(ARRAYLENGTH), insn(IRETURN)));
    }

    private static void inlineConstantValues(PassContext ctx) {
        ClassNode cn = simple("P39HandleConstant", ctx);
        org.objectweb.asm.Handle handle = new org.objectweb.asm.Handle(
                H_INVOKESTATIC, cn.name, "target", "()I", false);
        addMethod(cn, ACC_PRIVATE | ACC_STATIC, "target", "()I", list(insn(ICONST_1), insn(IRETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "handleHolder", "()Ljava/lang/Object;", list(
                ldc(handle), insn(ARETURN)));
    }

    private static void stringPool(PassContext ctx) {
        ClassNode cn = simple("P40NullPoolSlot", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POOL", "[Ljava/lang/String;", null);
        InsnList clinit = list(pushInt(3), type(ANEWARRAY, "java/lang/String"), var(ASTORE, 0));
        for (int i = 0; i < 3; i++) {
            clinit.add(var(ALOAD, 0));
            clinit.add(pushInt(i));
            if (i != 1) clinit.add(ldc("slot-" + i)); else clinit.add(insn(ACONST_NULL));
            clinit.add(insn(AASTORE));
        }
        clinit.add(var(ALOAD, 0));
        clinit.add(field(PUTSTATIC, cn.name, "POOL", "[Ljava/lang/String;"));
        clinit.add(insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);
    }

    private static void numberPool(PassContext ctx) {
        ClassNode cn = simple("P41DoublePool", ctx);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POOL", "[Ljava/lang/Double;", null);
        InsnList clinit = list(pushInt(3), type(ANEWARRAY, "java/lang/Double"), var(ASTORE, 0));
        double[] values = {1.5d, 2.5d, 3.5d};
        for (int i = 0; i < values.length; i++) {
            clinit.add(var(ALOAD, 0));
            clinit.add(pushInt(i));
            if (i == 2) {
                // runtime-computed slot: makes the whole pool ineligible for inlining
                clinit.add(var(ALOAD, 0));
                clinit.add(insn(ARRAYLENGTH));
                clinit.add(insn(I2D));
            } else {
                clinit.add(ldc(values[i]));
            }
            clinit.add(invoke(INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;"));
            clinit.add(insn(AASTORE));
        }
        clinit.add(var(ALOAD, 0));
        clinit.add(field(PUTSTATIC, cn.name, "POOL", "[Ljava/lang/Double;"));
        clinit.add(insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);
    }
}
