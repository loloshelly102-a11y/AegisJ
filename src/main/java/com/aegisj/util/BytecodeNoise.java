package com.aegisj.util;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.Random;

/**
 * Plausible-but-unused bytecode used to fill synthetic carrier classes and to plant decoy
 * members. Ported from nullfuscator's {@code util/BytecodeNoise} and adapted to AegisJ's
 * naming and access-flag conventions.
 *
 * <p>Two properties matter:</p>
 * <ul>
 *   <li>every generated member is a <strong>real, verifiable</strong> method or field — a
 *       carrier class that only contained stubs would be trivially recognisable;</li>
 *   <li>no generated member is ever invoked by application code, so the shapes are pure
 *       noise for a static reader and cost nothing at run time.</li>
 * </ul>
 *
 * <p>The seven method flavours (integer mixing, predicates, string hashing, long mixing,
 * clamping, checksums, reference selection) are chosen so a decompiler emits ordinary-looking
 * Java for them: a reader cannot tell a carrier apart from a real utility class by looking at
 * a single member.</p>
 */
public final class BytecodeNoise {

    private BytecodeNoise() {
    }

    /** Adds a private no-arg constructor unless the class already declares one. */
    public static void addConstructor(ClassNode cn) {
        if (cn.methods != null) {
            for (MethodNode mn : cn.methods) {
                if ("<init>".equals(mn.name) && "()V".equals(mn.desc)) return;
            }
        }
        String superName = cn.superName != null ? cn.superName : "java/lang/Object";
        MethodNode init = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PRIVATE,
                "<init>", "()V", null, null);
        InsnList il = init.instructions;
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, superName, "<init>", "()V", false));
        il.add(new InsnNode(Opcodes.RETURN));
        init.maxStack = 1;
        init.maxLocals = 1;
        cn.methods.add(init);
    }

    /**
     * Makes a synthetic class look like an ordinary utility type: a marker interface, a
     * constructor and a few random fields and methods.
     */
    public static void decorateCarrier(ClassNode cn, Random rnd, NameSupplier names) {
        if (rnd.nextInt(100) < 35) {
            if (cn.interfaces == null) cn.interfaces = new ArrayList<>();
            String[] ifaces = {"java/io/Serializable", "java/lang/Cloneable"};
            String chosen = ifaces[rnd.nextInt(ifaces.length)];
            if (!cn.interfaces.contains(chosen)) cn.interfaces.add(chosen);
        }
        if (rnd.nextInt(100) < 60) addConstructor(cn);

        int extraFields = 1 + rnd.nextInt(3);
        for (int i = 0; i < extraFields; i++) {
            cn.fields.add(generateDecoyField(names.next(), rnd));
        }
        int extraMethods = 1 + rnd.nextInt(3);
        for (int i = 0; i < extraMethods; i++) {
            cn.methods.add(generateDecoyMethod(names.next(), rnd));
        }
    }

    /** Supplies unique identifiers for generated members. */
    @FunctionalInterface
    public interface NameSupplier {
        String next();
    }

    /** A decoy field: one of six descriptors, four access-flag combinations, random constant. */
    public static FieldNode generateDecoyField(String name, Random rnd) {
        int flavor = rnd.nextInt(6);
        String desc = switch (flavor) {
            case 0 -> "I";
            case 1 -> "J";
            case 2 -> "Z";
            case 3 -> "Ljava/lang/String;";
            case 4 -> "[B";
            default -> "Ljava/lang/Object;";
        };
        int access = switch (rnd.nextInt(4)) {
            case 0 -> Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC;
            case 1 -> Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC | Opcodes.ACC_VOLATILE;
            case 2 -> Opcodes.ACC_PROTECTED | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC;
            default -> Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC | Opcodes.ACC_TRANSIENT;
        };
        Object value = switch (flavor) {
            case 0 -> Integer.valueOf(rnd.nextInt());
            case 1 -> Long.valueOf(rnd.nextLong());
            case 2 -> Integer.valueOf(rnd.nextBoolean() ? 1 : 0);
            case 3 -> "v" + rnd.nextInt(0xffff);
            default -> null;
        };
        return new FieldNode(Opcodes.ASM9, access, name, desc, null, value);
    }

    /** A decoy method; one of seven flavours, all public static synthetic. */
    public static MethodNode generateDecoyMethod(String name, Random rnd) {
        return switch (rnd.nextInt(7)) {
            case 0 -> buildIntMathMethod(name, rnd);
            case 1 -> buildPredicateMethod(name, rnd);
            case 2 -> buildStringHashMethod(name, rnd);
            case 3 -> buildLongMathMethod(name, rnd);
            case 4 -> buildClampMethod(name, rnd);
            case 5 -> buildChecksumMethod(name, rnd);
            default -> buildObjectSelectorMethod(name, rnd);
        };
    }

    /**
     * Builds a synthetic helper method.
     *
     * <p>The method is <strong>package private</strong>, not public. A protector-generated
     * {@code public} method that is injected into a real application class enlarges the
     * class's public API surface: an analyst can diff the protected class file against the
     * original and count the extra members, which is exactly the fingerprint a blind
     * deobfuscator uses to decide which classes are application code. Package private
     * synthetic members are invisible to {@code getMethods()} and to every reflective API
     * that reports a public surface, so the protected class exposes exactly the members the
     * original class exposed.</p>
     *
     * <p>Carrier classes are synthetic in their own right, so nothing is lost by demoting
     * their helpers as well.</p>
     */
    private static MethodNode method(String name, String desc) {
        return new MethodNode(Opcodes.ASM9,
                Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                name, desc, null, null);
    }

    private static MethodNode buildIntMathMethod(String name, Random rnd) {
        MethodNode mn = method(name, "(II)I");
        InsnList il = mn.instructions;
        int k1 = rnd.nextInt(0xffff);
        int k2 = rnd.nextInt(0xffff);
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new LdcInsnNode(Integer.valueOf(k1)));
        il.add(new InsnNode(Opcodes.IXOR));
        il.add(new VarInsnNode(Opcodes.ILOAD, 1));
        il.add(new LdcInsnNode(Integer.valueOf(k2)));
        il.add(new InsnNode(Opcodes.IADD));
        il.add(new InsnNode(Opcodes.IXOR));
        il.add(new InsnNode(Opcodes.IRETURN));
        mn.maxStack = 3;
        mn.maxLocals = 2;
        return mn;
    }

    private static MethodNode buildPredicateMethod(String name, Random rnd) {
        MethodNode mn = method(name, "(I)Z");
        InsnList il = mn.instructions;
        int mask = (1 << (1 + rnd.nextInt(15))) - 1;
        LabelNode lTrue = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new LdcInsnNode(Integer.valueOf(mask)));
        il.add(new InsnNode(Opcodes.IAND));
        il.add(new JumpInsnNode(Opcodes.IFNE, lTrue));
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new InsnNode(Opcodes.IRETURN));
        il.add(lTrue);
        il.add(new InsnNode(Opcodes.ICONST_1));
        il.add(new InsnNode(Opcodes.IRETURN));
        mn.maxStack = 2;
        mn.maxLocals = 1;
        return mn;
    }

    private static MethodNode buildStringHashMethod(String name, Random rnd) {
        MethodNode mn = method(name, "(Ljava/lang/String;)I");
        InsnList il = mn.instructions;
        int seed = rnd.nextInt();
        LabelNode lNull = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new JumpInsnNode(Opcodes.IFNULL, lNull));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "hashCode", "()I", false));
        il.add(new LdcInsnNode(Integer.valueOf(seed)));
        il.add(new InsnNode(Opcodes.IXOR));
        il.add(new InsnNode(Opcodes.IRETURN));
        il.add(lNull);
        il.add(new LdcInsnNode(Integer.valueOf(seed)));
        il.add(new InsnNode(Opcodes.IRETURN));
        mn.maxStack = 2;
        mn.maxLocals = 1;
        return mn;
    }

    private static MethodNode buildLongMathMethod(String name, Random rnd) {
        MethodNode mn = method(name, "(J)J");
        InsnList il = mn.instructions;
        long k = rnd.nextLong() | 1L;
        il.add(new VarInsnNode(Opcodes.LLOAD, 0));
        il.add(new VarInsnNode(Opcodes.LLOAD, 0));
        il.add(new IntInsnNode(Opcodes.BIPUSH, 16));
        il.add(new InsnNode(Opcodes.LUSHR));
        il.add(new InsnNode(Opcodes.LXOR));
        il.add(new LdcInsnNode(Long.valueOf(k)));
        il.add(new InsnNode(Opcodes.LMUL));
        il.add(new InsnNode(Opcodes.LRETURN));
        mn.maxStack = 6;
        mn.maxLocals = 2;
        return mn;
    }

    private static MethodNode buildClampMethod(String name, Random rnd) {
        MethodNode mn = method(name, "(III)I");
        InsnList il = mn.instructions;
        LabelNode lMax = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new VarInsnNode(Opcodes.ILOAD, 1));
        il.add(new JumpInsnNode(Opcodes.IF_ICMPGE, lMax));
        il.add(new VarInsnNode(Opcodes.ILOAD, 1));
        il.add(new InsnNode(Opcodes.IRETURN));
        il.add(lMax);
        LabelNode lMin = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new VarInsnNode(Opcodes.ILOAD, 2));
        il.add(new JumpInsnNode(Opcodes.IF_ICMPLE, lMin));
        il.add(new VarInsnNode(Opcodes.ILOAD, 2));
        il.add(new InsnNode(Opcodes.IRETURN));
        il.add(lMin);
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new InsnNode(Opcodes.IRETURN));
        mn.maxStack = 2;
        mn.maxLocals = 3;
        return mn;
    }

    private static MethodNode buildChecksumMethod(String name, Random rnd) {
        MethodNode mn = method(name, "([B)I");
        InsnList il = mn.instructions;
        LabelNode lNull = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new JumpInsnNode(Opcodes.IFNULL, lNull));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new InsnNode(Opcodes.ARRAYLENGTH));
        il.add(new LdcInsnNode(Integer.valueOf(rnd.nextInt(0xffff) + 1)));
        il.add(new InsnNode(Opcodes.IMUL));
        il.add(new InsnNode(Opcodes.IRETURN));
        il.add(lNull);
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new InsnNode(Opcodes.IRETURN));
        mn.maxStack = 2;
        mn.maxLocals = 1;
        return mn;
    }

    private static MethodNode buildObjectSelectorMethod(String name, Random rnd) {
        MethodNode mn = method(name, "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
        InsnList il = mn.instructions;
        LabelNode lFirstNull = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new JumpInsnNode(Opcodes.IFNULL, lFirstNull));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new InsnNode(Opcodes.ARETURN));
        il.add(lFirstNull);
        il.add(new VarInsnNode(Opcodes.ALOAD, 1));
        il.add(new InsnNode(Opcodes.ARETURN));
        mn.maxStack = 1;
        mn.maxLocals = 2;
        return mn;
    }
}
