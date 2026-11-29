package com.aegisj.module;

import com.aegisj.util.CodeSizeEstimator;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.Objects;
import java.util.Random;

/** Inline MBA identities that emit no additions, so repeated blending is a no-op. */
public final class MbaEmitter implements Opcodes {

    private static final int MAX_REPLACEMENTS = 64;

    /**
     * The largest method size (in instructions) the emitter is willing to produce.
     *
     * <p>Public so the regression test can place a method exactly on the boundary instead
     * of hard-coding the number.</p>
     */
    public static final int MAX_METHOD_INSTRUCTIONS = 6000;

    /**
     * The largest number of instructions a single replacement can add to a method.
     *
     * <p>The replaced {@code IADD}/{@code LADD} is removed again, so the <em>net</em>
     * growth is the emitted instruction count minus one. The widest shape is the rotating
     * XOR identity: it emits 19 instructions, so it grows a method by 18. The budget must
     * be at least this value, otherwise the emitter could produce a method that is larger
     * than {@link #MAX_METHOD_INSTRUCTIONS}.</p>
     */
    public static final int MAX_EXPANSION_GROWTH = 18;

    private final MethodNode method;
    private final Random random;
    private int intScratch = -1;
    private int longScratch = -1;
    private int replacements;

    public MbaEmitter(MethodNode method, Random random) {
        this.method = Objects.requireNonNull(method, "method");
        this.random = Objects.requireNonNull(random, "random");
    }

    public boolean replace(AbstractInsnNode addition) {
        boolean wide;
        if (addition.getOpcode() == IADD) {
            wide = false;
        } else if (addition.getOpcode() == LADD) {
            wide = true;
        } else {
            return false;
        }
        // Each identity retains one intermediate while reloading both operands.
        int stackGrowth = wide ? 2 : 1;
        if (replacements >= MAX_REPLACEMENTS
                || method.instructions.size() + MAX_EXPANSION_GROWTH > MAX_METHOD_INSTRUCTIONS
                // P55: the 64 KB limit of the Code attribute is a *byte* limit. The widest
                // emitted form is six bytes per instruction, so the byte budget is checked
                // with the worst case instead of the instruction count alone.
                || !CodeSizeEstimator.fitsAfter(method, MAX_EXPANSION_GROWTH * 6)
                || method.maxStack > 65535 - stackGrowth) {
            return false;
        }

        int scratch = scratch(wide);
        if (scratch < 0) return false;
        method.maxStack += stackGrowth;

        InsnList replacement = new InsnList();
        switch (random.nextInt(3)) {
            case 0 -> emitOrAnd(replacement, wide, scratch);
            case 1 -> emitXorAndMultiply(replacement, wide, scratch);
            default -> emitSubtractComplement(replacement, wide, scratch);
        }
        method.instructions.insertBefore(addition, replacement);
        method.instructions.remove(addition);
        replacements++;
        return true;
    }

    private int scratch(boolean wide) {
        int size = wide ? 2 : 1;
        // Three slots per operand width: the two operands plus one temporary that holds
        // the AND term while both corrections are applied.
        int required = size * 3;
        if (wide) {
            if (longScratch < 0) {
                if (method.maxLocals > 65535 - required) return -1;
                longScratch = method.maxLocals;
                method.maxLocals += required;
            }
            return longScratch;
        }
        if (intScratch < 0) {
            if (method.maxLocals > 65535 - required) return -1;
            intScratch = method.maxLocals;
            method.maxLocals += required;
        }
        return intScratch;
    }

    private static void emitOrAnd(InsnList out, boolean wide, int scratch) {
        storeOperands(out, wide, scratch);
        loadOperands(out, wide, scratch);
        out.add(new InsnNode(wide ? LOR : IOR));
        loadOperands(out, wide, scratch);
        out.add(new InsnNode(wide ? LAND : IAND));
        if (wide) {
            out.add(new LdcInsnNode(-1L));
            out.add(new InsnNode(LMUL));
            out.add(new InsnNode(LSUB));
        } else {
            out.add(new InsnNode(ICONST_M1));
            out.add(new InsnNode(IMUL));
            out.add(new InsnNode(ISUB));
        }
    }

    /**
     * Emits {@code a + b} as {@code (a ^ b) - k*(a & b) + (k + 2)*(a & b)}.
     *
     * <p>The identity {@code a + b == (a ^ b) + 2*(a & b)} is textbook, and so is the
     * rearranged form {@code (a ^ b) - ((a & b) * -2)}: the constant {@code -2} is the
     * single token every MBA recogniser looks for. Blind deobfuscators scan for exactly
     * that shape and rewrite it back into an addition in one pass.</p>
     *
     * <p>Generalising the coefficient removes the tell. For any {@code k} the expression
     * {@code (a ^ b) - k*(a & b) + (k + 2)*(a & b)} still equals {@code a + b}, because the
     * two corrections differ by exactly two. The constant is drawn per call site, so the
     * recogniser can no longer learn one number that covers every site in the artifact.</p>
     *
     * <p>One extra local is needed: the AND term is kept while both corrections are
     * applied.</p>
     */
    private void emitXorAndMultiply(InsnList out, boolean wide, int scratch) {
        int k = multiplier();
        int k2 = k + 2;
        int temp = scratch + (wide ? 4 : 2);

        // t = a & b
        storeOperands(out, wide, scratch);
        loadOperands(out, wide, scratch);
        out.add(new InsnNode(wide ? LAND : IAND));
        out.add(new VarInsnNode(wide ? LSTORE : ISTORE, temp));
        // x = a ^ b
        loadOperands(out, wide, scratch);
        out.add(new InsnNode(wide ? LXOR : IXOR));
        out.add(new VarInsnNode(wide ? LSTORE : ISTORE, scratch));
        // r = x - k*t + (k + 2)*t
        out.add(new VarInsnNode(wide ? LLOAD : ILOAD, scratch));
        out.add(new VarInsnNode(wide ? LLOAD : ILOAD, temp));
        pushInt(out, wide, k);
        out.add(new InsnNode(wide ? LMUL : IMUL));
        out.add(new InsnNode(wide ? LSUB : ISUB));
        out.add(new VarInsnNode(wide ? LLOAD : ILOAD, temp));
        pushInt(out, wide, k2);
        out.add(new InsnNode(wide ? LMUL : IMUL));
        out.add(new InsnNode(wide ? LADD : IADD));
    }

    /**
     * A per-call-site correction coefficient.
     *
     * <p>Zero is excluded (the first correction would vanish and the shape would collapse
     * into the textbook {@code (a ^ b) + 2*(a & b)}), and so are {@code -2} (the textbook
     * value) and its neighbours, which would keep the recognisable small-constant
     * fingerprint.</p>
     */
    private int multiplier() {
        for (int attempt = 0; attempt < 32; attempt++) {
            int k = random.nextInt(2_000_001) - 1_000_000;
            if (k == 0 || k == -2 || k == -1 || k == 1 || k == -3 || k == 2) continue;
            return k;
        }
        return 0x5A5A5A;
    }

    /** Pushes an int or long constant. */
    private static void pushInt(InsnList out, boolean wide, int value) {
        if (wide) {
            out.add(new LdcInsnNode((long) value));
            return;
        }
        if (value >= -1 && value <= 5) {
            out.add(new InsnNode(ICONST_0 + value));
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            out.add(new IntInsnNode(BIPUSH, value));
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            out.add(new IntInsnNode(SIPUSH, value));
        } else {
            out.add(new LdcInsnNode(Integer.valueOf(value)));
        }
    }

    private static void emitSubtractComplement(InsnList out, boolean wide, int scratch) {
        storeOperands(out, wide, scratch);
        loadOperands(out, wide, scratch);
        if (wide) {
            out.add(new InsnNode(LCONST_1));
            out.add(new InsnNode(LNEG));
        } else {
            out.add(new InsnNode(ICONST_M1));
        }
        out.add(new InsnNode(wide ? LXOR : IXOR));
        out.add(new InsnNode(wide ? LSUB : ISUB));
        out.add(new InsnNode(wide ? LCONST_1 : ICONST_1));
        out.add(new InsnNode(wide ? LSUB : ISUB));
    }

    private static void storeOperands(InsnList out, boolean wide, int scratch) {
        out.add(new VarInsnNode(wide ? LSTORE : ISTORE, scratch + (wide ? 2 : 1)));
        out.add(new VarInsnNode(wide ? LSTORE : ISTORE, scratch));
    }

    private static void loadOperands(InsnList out, boolean wide, int scratch) {
        out.add(new VarInsnNode(wide ? LLOAD : ILOAD, scratch));
        out.add(new VarInsnNode(wide ? LLOAD : ILOAD, scratch + (wide ? 2 : 1)));
    }
}
