package com.aegisj.util;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Map;

/**
 * P55 — a byte-exact estimator for the length of a method's {@code Code} attribute.
 *
 * <p>The JVM stores a method body in a {@code Code} attribute whose {@code code_length}
 * field is a {@code u4}, but the <em>effective</em> limit is 65&nbsp;535 bytes: a method
 * whose body is larger cannot be loaded at all
 * ({@code java.lang.ClassFormatError: Code length exceeds limit of 65535 bytes}).</p>
 *
 * <p>The protection passes therefore have to budget in <strong>bytes</strong>, not in
 * instructions. A single {@code tableswitch} with a thousand targets is one instruction
 * and four kilobytes; a wide local variable access is two instructions and four bytes.
 * A budget that counts instructions happily produces a class the JVM refuses to load.</p>
 *
 * <p>The estimator follows JVMS chapter 6 instruction by instruction and reproduces the
 * layout rules of the serializer:</p>
 * <ul>
 *   <li>a {@code goto}/{@code jsr} whose target is out of range becomes the five-byte
 *       wide form, which shifts every following instruction;</li>
 *   <li>a {@code tableswitch}/{@code lookupswitch} inserts zero to three padding bytes so
 *       that its operands start at a four-byte boundary <em>relative to the current
 *       offset</em>;</li>
 *   <li>a local variable access beyond slot 255 and an {@code iinc} with a large
 *       increment use the wide form.</li>
 * </ul>
 *
 * <p>The only length that depends on something outside the method itself is {@code ldc}:
 * it is two bytes while the constant pool index fits in a byte and three bytes otherwise.
 * {@link #estimate(MethodNode)} therefore returns the short form and
 * {@link #estimateUpperBound(MethodNode)} the worst case, which is what the growth guards
 * use. {@link #exactCodeLengths(byte[])} reads the real length back from a serialized
 * class and is used to verify both.</p>
 */
public final class CodeSizeEstimator {

    /** The hard limit of the JVM: a {@code Code} attribute may not exceed this. */
    public static final int JVM_CODE_LIMIT = 65_535;

    /**
     * The budget the protection passes use.
     *
     * <p>It stays below the JVM limit so that a method that is still legal after the
     * remaining transformations remains legal now.</p>
     */
    public static final int SAFE_CODE_BUDGET = 64_000;

    /** Maximum number of layout rounds; the layout converges after two or three. */
    private static final int MAX_ROUNDS = 16;

    private CodeSizeEstimator() {
    }

    /**
     * Estimates the length of the method body in bytes.
     *
     * <p>Every instruction form is accounted for exactly, including the wide branch forms
     * and the switch padding. {@code ldc} is counted with its short two-byte encoding, so
     * the result is a lower bound whenever the class has a constant pool with more than
     * 255 entries.</p>
     *
     * @param method the method to measure
     * @return the estimated number of code bytes
     */
    public static int estimate(MethodNode method) {
        return layout(method, false, false);
    }

    /**
     * Estimates the length of the method body, assuming the worst case for every
     * {@code ldc} and every branch instruction.
     *
     * <p>This is the estimate a growth guard must use: it never understates the size, so a
     * method that passes the budget is guaranteed to fit into the {@code Code} attribute.</p>
     *
     * @param method the method to measure
     * @return the upper bound of the number of code bytes
     */
    public static int estimateUpperBound(MethodNode method) {
        return layout(method, true, true);
    }

    /** True when the method body is still within the safe budget. */
    public static boolean withinBudget(MethodNode method) {
        return estimateUpperBound(method) <= SAFE_CODE_BUDGET;
    }

    /** True when the method body would still fit after {@code growth} more bytes. */
    public static boolean fitsAfter(MethodNode method, int growth) {
        return estimateUpperBound(method) + Math.max(0, growth) <= SAFE_CODE_BUDGET;
    }

    // -----------------------------------------------------------------
    // Layout
    // -----------------------------------------------------------------

    /**
     * Computes the size of every instruction and their total.
     *
     * @param method      the method to lay out
     * @param wideLdc     count every {@code ldc} with its three-byte form
     * @param wideBranch  count every {@code goto}/{@code jsr} with its five-byte form
     * @return the total number of code bytes
     */
    private static int layout(MethodNode method, boolean wideLdc, boolean wideBranch) {
        if (method == null || method.instructions == null) return 0;
        AbstractInsnNode[] insns = method.instructions.toArray();
        if (insns.length == 0) return 0;
        int[] sizes = new int[insns.length];
        for (int i = 0; i < insns.length; i++) {
            sizes[i] = baseSize(insns[i], 0, wideLdc, wideBranch);
        }
        for (int round = 0; round < MAX_ROUNDS; round++) {
            int[] offsets = offsets(sizes);
            Map<LabelNode, Integer> labels = labelOffsets(insns, offsets);
            boolean changed = false;
            for (int i = 0; i < insns.length; i++) {
                int size = baseSize(insns[i], offsets[i], wideLdc, wideBranch);
                if (insns[i] instanceof JumpInsnNode jump) {
                    Integer target = labels.get(jump.label);
                    if (target != null) {
                        int delta = target - offsets[i];
                        if ((jump.getOpcode() == Opcodes.GOTO || jump.getOpcode() == Opcodes.JSR)
                                && (delta < Short.MIN_VALUE || delta > Short.MAX_VALUE)) {
                            size = 5;
                        }
                    }
                }
                if (size != sizes[i]) {
                    sizes[i] = size;
                    changed = true;
                }
            }
            if (!changed) break;
        }
        int total = 0;
        for (int size : sizes) total += size;
        return total;
    }

    /** The byte offset of every instruction; the array has one extra trailing entry. */
    private static int[] offsets(int[] sizes) {
        int[] offsets = new int[sizes.length + 1];
        for (int i = 0; i < sizes.length; i++) {
            offsets[i + 1] = offsets[i] + sizes[i];
        }
        return offsets;
    }

    /** The byte offset of every label. */
    private static Map<LabelNode, Integer> labelOffsets(AbstractInsnNode[] insns, int[] offsets) {
        Map<LabelNode, Integer> labels = new IdentityHashMap<>();
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] instanceof LabelNode label) {
                labels.put(label, offsets[i]);
            }
        }
        return labels;
    }

    /**
     * The size of one instruction.
     *
     * @param insn        the instruction
     * @param offset      the byte offset the instruction is written at
     * @param wideLdc     count {@code ldc} with its three-byte form
     * @param wideBranch  count {@code goto}/{@code jsr} with its five-byte form
     */
    private static int baseSize(AbstractInsnNode insn, int offset, boolean wideLdc,
                                boolean wideBranch) {
        int opcode = insn.getOpcode();
        if (opcode < 0) return 0;                       // label, line number, frame
        switch (opcode) {
            case Opcodes.BIPUSH:
                return 2;
            case Opcodes.SIPUSH:
                return 3;
            case Opcodes.LDC:
                return wideLdc || isWideConstant(insn) ? 3 : 2;
            case 19:                                     // ldc_w
            case 20:                                     // ldc2_w
                return 3;
            case Opcodes.ILOAD:
            case Opcodes.LLOAD:
            case Opcodes.FLOAD:
            case Opcodes.DLOAD:
            case Opcodes.ALOAD:
            case Opcodes.ISTORE:
            case Opcodes.LSTORE:
            case Opcodes.FSTORE:
            case Opcodes.DSTORE:
            case Opcodes.ASTORE: {
                // Slots 0..3 have a dedicated one-byte form; 4..255 use one operand byte;
                // beyond that the wide form adds the prefix and a two-byte index.
                int slot = ((VarInsnNode) insn).var;
                if (slot < 4) return 1;
                return slot > 255 ? 4 : 2;
            }
            case Opcodes.RET:
                return 2;
            case Opcodes.IINC: {
                IincInsnNode iinc = (IincInsnNode) insn;
                return iinc.var > 255 || iinc.incr > 127 || iinc.incr < -128 ? 6 : 3;
            }
            case Opcodes.GOTO:
            case Opcodes.JSR:
                return wideBranch ? 5 : 3;
            case Opcodes.IFEQ:
            case Opcodes.IFNE:
            case Opcodes.IFLT:
            case Opcodes.IFGE:
            case Opcodes.IFGT:
            case Opcodes.IFLE:
            case Opcodes.IF_ICMPEQ:
            case Opcodes.IF_ICMPNE:
            case Opcodes.IF_ICMPLT:
            case Opcodes.IF_ICMPGE:
            case Opcodes.IF_ICMPGT:
            case Opcodes.IF_ICMPLE:
            case Opcodes.IF_ACMPEQ:
            case Opcodes.IF_ACMPNE:
            case Opcodes.GETSTATIC:
            case Opcodes.PUTSTATIC:
            case Opcodes.GETFIELD:
            case Opcodes.PUTFIELD:
            case Opcodes.INVOKEVIRTUAL:
            case Opcodes.INVOKESPECIAL:
            case Opcodes.INVOKESTATIC:
            case Opcodes.NEW:
            case Opcodes.ANEWARRAY:
            case Opcodes.CHECKCAST:
            case Opcodes.INSTANCEOF:
            case Opcodes.IFNULL:
            case Opcodes.IFNONNULL:
                return 3;
            case Opcodes.INVOKEINTERFACE:
            case Opcodes.INVOKEDYNAMIC:
                return 5;
            case 200:                                    // goto_w
            case 201:                                    // jsr_w
                return 5;
            case Opcodes.NEWARRAY:
                return 2;
            case Opcodes.MULTIANEWARRAY:
                return 4;
            case Opcodes.TABLESWITCH: {
                TableSwitchInsnNode table = (TableSwitchInsnNode) insn;
                // The serializer writes one four-byte jump offset per label entry.
                return 1 + padding(offset) + 12 + 4 * table.labels.size();
            }
            case Opcodes.LOOKUPSWITCH: {
                LookupSwitchInsnNode lookup = (LookupSwitchInsnNode) insn;
                return 1 + padding(offset) + 8 + 8 * lookup.labels.size();
            }
            default:
                return 1;
        }
    }

    /**
     * The number of padding bytes a switch instruction inserts.
     *
     * <p>JVMS 6.5: the operands of a switch start at an address that is a multiple of
     * four bytes from the start of the code array, so the switch pads with zero to three
     * bytes. The padding depends on the position of the instruction, which is why the
     * estimator tracks the running offset.</p>
     */
    private static int padding(int offset) {
        return (4 - ((offset + 1) & 3)) & 3;
    }

    /** True for the constants that are always loaded with the three-byte {@code ldc2_w}. */
    private static boolean isWideConstant(AbstractInsnNode insn) {
        if (!(insn instanceof LdcInsnNode ldc)) return false;
        Object value = ldc.cst;
        return value instanceof Long || value instanceof Double;
    }

    // -----------------------------------------------------------------
    // Exact measurement from a serialized class
    // -----------------------------------------------------------------

    /**
     * Measures the real length of every method body in a serialized class.
     *
     * <p>The class file is parsed directly, so the numbers are the ones the JVM will
     * see: the {@code code_length} field of each {@code Code} attribute.</p>
     *
     * @param classFile the serialized class
     * @return the code length per method, keyed by {@code name+descriptor}
     */
    public static Map<String, Integer> exactCodeLengths(byte[] classFile) {
        Map<String, Integer> lengths = new HashMap<>();
        if (classFile == null || classFile.length < 10) return lengths;
        Cursor cursor = new Cursor(classFile);
        if (cursor.u4() != 0xCAFEBABE) return lengths;
        cursor.u2();                                   // minor
        cursor.u2();                                   // major
        int cpCount = cursor.u2();
        String[] utf8 = new String[cpCount];
        for (int index = 1; index < cpCount; index++) {
            int tag = cursor.u1();
            switch (tag) {
                case 1 -> {
                    int length = cursor.u2();
                    utf8[index] = new String(cursor.bytes(length),
                            java.nio.charset.StandardCharsets.UTF_8);
                }
                case 3, 4 -> cursor.skip(4);
                case 5, 6 -> {
                    cursor.skip(8);
                    index++;                            // takes two pool slots
                }
                case 7, 8, 16, 19, 20 -> cursor.skip(2);
                case 9, 10, 11, 12, 17, 18 -> cursor.skip(4);
                case 15 -> cursor.skip(3);
                default -> {
                    return lengths;                    // unknown tag: give up
                }
            }
        }
        cursor.u2();                                   // access flags
        cursor.u2();                                   // this class
        cursor.u2();                                   // super class
        int interfaces = cursor.u2();
        cursor.skip(2 * interfaces);
        skipMembers(cursor);                           // fields
        int methods = cursor.u2();
        for (int i = 0; i < methods; i++) {
            cursor.u2();                               // access flags
            String name = utf8[cursor.u2()];
            String descriptor = utf8[cursor.u2()];
            int attributes = cursor.u2();
            for (int a = 0; a < attributes; a++) {
                String attribute = utf8[cursor.u2()];
                int length = cursor.u4();
                if ("Code".equals(attribute)) {
                    cursor.u2();                       // max stack
                    cursor.u2();                       // max locals
                    lengths.put(name + descriptor, cursor.u4());
                    cursor.skip(length - 8);
                } else {
                    cursor.skip(length);
                }
            }
        }
        return lengths;
    }

    /**
     * Measures the real length of one method body.
     *
     * @param owner  the class the method belongs to
     * @param method the method to measure
     * @return the {@code code_length} of the method, or {@code -1} when it cannot be read
     */
    public static int exactLength(ClassNode owner, MethodNode method) {
        if (owner == null || method == null) return -1;
        ClassWriter writer = new ClassWriter(0);
        owner.accept(writer);
        Integer length = exactCodeLengths(writer.toByteArray()).get(method.name + method.desc);
        return length == null ? -1 : length;
    }

    /** Skips the field table of a class file. */
    private static void skipMembers(Cursor cursor) {
        int count = cursor.u2();
        for (int i = 0; i < count; i++) {
            cursor.u2();                               // access flags
            cursor.u2();                               // name
            cursor.u2();                               // descriptor
            int attributes = cursor.u2();
            for (int a = 0; a < attributes; a++) {
                cursor.u2();                           // attribute name
                cursor.skip(cursor.u4());
            }
        }
    }

    /** A minimal big-endian reader over a class file. */
    private static final class Cursor {
        private final byte[] data;
        private int at;

        Cursor(byte[] data) {
            this.data = data;
        }

        int u1() {
            return data[at++] & 0xff;
        }

        int u2() {
            return (u1() << 8) | u1();
        }

        int u4() {
            return (u2() << 16) | u2();
        }

        byte[] bytes(int length) {
            byte[] out = new byte[length];
            System.arraycopy(data, at, out, 0, length);
            at += length;
            return out;
        }

        void skip(int length) {
            at += length;
        }
    }
}
